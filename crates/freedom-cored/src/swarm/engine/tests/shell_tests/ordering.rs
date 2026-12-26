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

mod explore;
mod feed_rule;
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

    fn known(&self) -> bool {
        self.file.known()
    }

    fn reload(&mut self, grants: &Mutex<SwarmStore>, wall_ms: u64) -> bool {
        self.file.reload(grants, wall_ms)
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

/// The event loop's `method` through `vault`, as the loop runs it for
/// `context`: what it sends. Every page grant the tests make goes through
/// here, so a page's grant that turns its feed or signing rule on is
/// checked exactly as it commits (design 0015, "The rule's signer";
/// Codex's third look at #753): the flag, and the signer the loop read
/// before the call, in memory and in the file read back, or this panics
/// before the caller goes on. What the loop sent, its change reports in
/// their order included, is returned as it was.
fn loop_request(
    vault: &Mutex<Vault>,
    method: &str,
    params: &serde_json::Value,
    context: &Context,
) -> Vec<Out> {
    let (out, granted) = loop_request_granted(vault, method, params, context);
    if let Some(granted) = granted
        && let Err(why) = granted_matches(&granted)
    {
        panic!(
            "{}'s {} rule, just turned on by the page: {why}",
            granted.site,
            granted.flag.name()
        );
    }
    out
}

/// [`loop_request`], the grant it checks handed back instead (for the
/// explorer, which reports it with its seed): what the loop sent, and for
/// a page's grant that turned its feed or signing rule on, what it was
/// turned on for and what it committed, captured the moment the loop
/// answered ([`Granted`]).
fn loop_request_granted(
    vault: &Mutex<Vault>,
    method: &str,
    params: &serde_json::Value,
    context: &Context,
) -> (Vec<Out>, Option<Granted>) {
    let Some((site, flag)) = rule_grant(method, params, context) else {
        return (loop_request_unchecked(vault, method, params, context), None);
    };
    // The expectation, read before the call.
    let bound = bound_now(vault, &site);
    let out = loop_request_unchecked(vault, method, params, context);
    if !granted_answer(&out) {
        return (out, None);
    }
    let (grants, file) = vault.lock().unwrap().swarm_grants();
    let memory = grants.lock().unwrap().entry(&site).cloned();
    let file = file.expect("the grants moved to a file");
    let dir = file.path.parent().expect("the grants' directory");
    let mut file = reloaded(dir).entry(&site).cloned();
    if let Some(tamper) = TAMPER_FILE.with(|tamper| tamper.borrow_mut().take()) {
        tamper(&mut file);
    }
    let granted = Granted {
        site,
        flag,
        bound,
        memory,
        file,
    };
    (out, Some(granted))
}

thread_local! {
    /// A test's change to the next checked grant's file snapshot, and to
    /// nothing else: the exact check's negative control
    /// ([`tamper_next_grant_file`]).
    static TAMPER_FILE: std::cell::RefCell<Option<FileTamper>> =
        const { std::cell::RefCell::new(None) };
}

/// A change to a checked grant's file snapshot.
type FileTamper = Box<dyn FnOnce(&mut Option<fc_json::JsValue>)>;

/// The next page grant of a feed or signing rule this thread checks sees
/// its file snapshot changed by `tamper` (the file itself untouched): a
/// negative control of the exact check.
fn tamper_next_grant_file(tamper: impl FnOnce(&mut Option<fc_json::JsValue>) + 'static) {
    TAMPER_FILE.with(|slot| *slot.borrow_mut() = Some(Box::new(tamper)));
}

/// A page's `approval.grant` that turns a rule a signer binds on (feeds or
/// signing): its site and the flag.
fn rule_grant(
    method: &str,
    params: &serde_json::Value,
    context: &Context,
) -> Option<(String, SwarmFlag)> {
    let change = &params["change"];
    if method != "approval.grant" || params["store"] != "swarm" || change["op"] != "flag" {
        return None;
    }
    let flag = SwarmFlag::from_name(change["flag"].as_str()?)?;
    fc_approval::stores::signer_field(flag)?;
    let site = match change.get("key") {
        Some(key) => key.as_str()?.to_owned(),
        None => context.page.as_ref()?.origin.clone(),
    };
    Some((site, flag))
}

/// Whether the loop answered a grant with its entry: no error, and a grant
/// made (`result.grant` not null).
fn granted_answer(out: &[Out]) -> bool {
    let mut granted = false;
    for out in out {
        if let Out::Send(payload) = out {
            let sent: serde_json::Value = serde_json::from_slice(payload).unwrap();
            if sent.get("error").is_some() {
                return false;
            }
            if sent["type"] == "response" && !sent["result"]["grant"].is_null() {
                granted = true;
            }
        }
    }
    granted
}

/// The event loop's `method` through `vault`, as the loop runs it for
/// `context`, unchecked: what it sends.
fn loop_request_unchecked(
    vault: &Mutex<Vault>,
    method: &str,
    params: &serde_json::Value,
    context: &Context,
) -> Vec<Out> {
    vault
        .lock()
        .unwrap()
        .request(1, method, Some(&params.to_string()), context)
}

/// A page's feed or signing rule turned on, captured the moment the
/// loop answered it, before anything else ran (inside a hook, before the
/// enclosing operation went on): the signer the loop read for it before
/// the call, and the site's entry in memory and in the file read back.
#[derive(Debug, Clone)]
struct Granted {
    site: String,
    flag: SwarmFlag,
    /// [`bound_now`]'s, read before the grant.
    bound: Option<Option<[u8; 20]>>,
    memory: Option<fc_json::JsValue>,
    file: Option<fc_json::JsValue>,
}

/// Whether a granted rule's entries, in memory and on disk, hold what the
/// grant promised (design 0015, "The rule's signer"): the flag on, and the
/// signer field exactly the owner the loop read, or an explicit `null` for
/// none; where main writes the feed store (`bound` `None`) the flag alone.
fn granted_matches(granted: &Granted) -> Result<(), String> {
    let field = fc_approval::stores::signer_field(granted.flag)
        .ok_or_else(|| "a rule no signer binds".to_owned())?;
    for (entry, read) in [(&granted.memory, "memory"), (&granted.file, "the file")] {
        let Some(entry) = entry else {
            return Err(format!("no entry in {read}"));
        };
        if entry
            .get("autoApprove")
            .and_then(|rules| rules.get(granted.flag.name()))
            != Some(&fc_json::JsValue::Bool(true))
        {
            return Err(format!("the {} rule is off in {read}", granted.flag.name()));
        }
        let want = match granted.bound {
            None => continue,
            Some(Some(owner)) => fc_json::JsValue::string(fc_approval::stores::signer_text(&owner)),
            Some(None) => fc_json::JsValue::Null,
        };
        match entry.get(field) {
            Some(value) if *value == want => {}
            other => {
                return Err(format!(
                    "{field} is {other:?} in {read}, the grant promised {want:?}"
                ));
            }
        }
    }
    Ok(())
}

/// The signer the loop binds `site`'s feed or signing rule to as it turns
/// it on now
/// (design 0015, "The rule's signer"), read as the loop reads it: the
/// published key's owner from the vault, none where the site has no key
/// or the feed store isn't read; `None` where main writes the feed store
/// (the rule written as the reference writes it, with no signer).
fn bound_now(vault: &Mutex<Vault>, site: &str) -> Option<Option<[u8; 20]>> {
    use crate::grants::SiteSigner;
    let vault = vault.lock().unwrap();
    let (ledger, _) = vault.swarm_shared();
    match ledger.signer(site) {
        SiteSigner::NotMoved => None,
        SiteSigner::Unknown | SiteSigner::None => Some(None),
        SiteSigner::Key(key) => Some(vault.swarm_owner(key).ok().flatten()),
    }
}

/// What the loop sent for `method`: it succeeded; the user's Swarm changes
/// it reports.
fn changes_of(out: Vec<Out>, method: &str) -> Vec<SwarmChange> {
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

    fn known(&self) -> bool {
        self.inner.known()
    }

    fn reload(&mut self, grants: &Mutex<SwarmStore>, wall_ms: u64) -> bool {
        self.inner.reload(grants, wall_ms)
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
        .load(
            &fc_swarm_provider::stores::manifests::FileRead::Bytes(records.as_bytes().to_vec()),
            || fc_swarm_provider::stores::manifests::FileRead::Missing,
        )
        .unwrap();
    shared.manifests_read();
    // As the thread's load publishes the stores (and their sites' signers,
    // design 0015's "The rule's signer").
    shared.publish_stores();
    Engine::new(Bounds::default(), shared, true)
}

/// The event loop's vault, its Swarm grants moved to a file under `dir`,
/// and the swarm thread's engine over them.
struct World {
    /// The event loop's vault, shared so a test can run the loop's own
    /// path between two of the swarm thread's steps.
    vault: Arc<Mutex<Vault>>,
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
            vault: Arc::new(Mutex::new(vault)),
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
        changes_of(loop_request(&self.vault, method, params, context), method)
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
        let out = loop_request(&self.vault, method, params, context);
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

    /// The event loop's real `method` with `params` from `context`, run
    /// just before the swarm thread's next write of the Swarm grants: a
    /// user's change that comes between a decision and its write (D17).
    /// The changes it reports are kept in `reported`, unsent.
    fn loop_before_the_next_grants_write(
        &mut self,
        method: &'static str,
        params: serde_json::Value,
        context: Context,
        reported: &Arc<Mutex<Vec<SwarmChange>>>,
    ) {
        let (vault, reported) = (Arc::clone(&self.vault), Arc::clone(reported));
        let before = move || {
            let out = loop_request(&vault, method, &params, &context);
            reported.lock().unwrap().extend(changes_of(out, method));
        };
        let shared = self.engine.shared_mut();
        let inner = shared.grants_writer.take().unwrap();
        shared.grants_writer = Some(Box::new(Interleaving {
            inner,
            before: Some(Box::new(before)),
        }));
    }

    /// The vault's ledger and owed revokes.
    fn shared(&self) -> (crate::grants::SiteLedger, crate::grants::OwedRevokes) {
        self.vault.lock().unwrap().swarm_shared()
    }

    /// A `swarm.manifest` request `params` from main, accepted by the event
    /// loop as `serve` accepts it, numbered then (D17): its number, to
    /// deliver later ([`World::deliver`]).
    fn accept(&self) -> Option<u64> {
        let (ledger, _) = self.shared();
        crate::swarm::thread::admission(&ledger, ops::MANIFEST)
    }

    /// Request `id`, accepted as `admitted`, reaching the swarm thread out
    /// of the mailbox: its answer's text, once written.
    fn deliver(&mut self, id: u64, params: &str, admitted: Option<u64>) -> String {
        self.engine
            .op_numbered(
                &mut self.io,
                0,
                id,
                ops::MANIFEST,
                Some(params),
                ops::Caller::Shell,
                admitted,
            )
            .unwrap();
        let text = result_of(self.io.answer_of(id));
        self.engine.written(&mut self.io, 0, id).unwrap();
        text
    }

    /// A request of `method` from main, accepted by the event loop as
    /// `serve` accepts it ([`World::accept`]).
    fn accept_for(&self, method: &str) -> Option<u64> {
        let (ledger, _) = self.shared();
        crate::swarm::thread::admission(&ledger, method)
    }

    /// Request `id` of `method`, accepted as `admitted`, reaching the swarm
    /// thread out of the mailbox, its vault asks answered: its answer's
    /// text, once written.
    fn deliver_to(
        &mut self,
        id: u64,
        method: &'static str,
        params: &str,
        admitted: Option<u64>,
    ) -> String {
        self.deliver_as(id, method, params, admitted, ops::Caller::Shell)
    }

    /// [`World::deliver_to`], from `caller`.
    fn deliver_as(
        &mut self,
        id: u64,
        method: &'static str,
        params: &str,
        admitted: Option<u64>,
        caller: ops::Caller,
    ) -> String {
        self.engine
            .op_numbered(&mut self.io, 0, id, method, Some(params), caller, admitted)
            .unwrap();
        while let Some((tag, ask)) = self.io.vaults.pop() {
            let answer = match ask {
                VaultAsk::Owner(_) => VaultAnswer::Event(Event::Owner(Ok(Some([0x22; 20])))),
                VaultAsk::Accounts => VaultAnswer::Accounts(Ok(Vec::new())),
                other => panic!("{other:?}"),
            };
            self.engine.vaulted(&mut self.io, 0, tag, answer).unwrap();
        }
        let text = result_of(self.io.answer_of(id));
        self.engine.written(&mut self.io, 0, id).unwrap();
        text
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
    world.io.fail_saves_from = Some(world.io.manifest_saves.len() + 1);
    let disconnect = format!(r#"{{"op":"disconnect","origin":{{"string":"{b}"}}}}"#);
    let text = world.manifest_op(2, &disconnect, ops::Caller::Chrome);
    assert!(text.contains("ENOSPC"), "B is told: {text}");
    assert!(world.journal_waits());
    world.io.fail_saves_from = None;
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
    world.io.fail_saves_from = Some(world.io.manifest_saves.len() + 1);
    let disconnect = format!(r#"{{"op":"disconnect","origin":{{"string":"{SITE_BZZ}"}}}}"#);
    let text = world.manifest_op(1, &disconnect, ops::Caller::Chrome);
    assert!(text.contains("ENOSPC"), "{text}");
    world.io.fail_saves_from = None;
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
/// page connects again, the rule off. A detach's journal save then fails
/// (the user's signing rule off: nothing waits, the file as it was), and
/// the file can't be read:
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
    let saves = world.io.manifest_saves.len();
    let changes = world.approve(
        "approval.revoke",
        &revoke(SITE_BZZ, serde_json::json!({ "flag": "signing" })),
        &Context::chrome(),
    );
    world.send(changes);
    world.io.fail_manifests = false;
    assert_eq!(
        world.io.manifest_saves.len(),
        saves,
        "the journal never reached the file"
    );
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
    world.io.fail_saves_from = Some(world.io.manifest_saves.len() + 1);
    let disconnect = format!(r#"{{"op":"disconnect","origin":{{"string":"{SITE_BZZ}"}}}}"#);
    world.manifest_op(1, &disconnect, ops::Caller::Chrome);
    world.io.fail_saves_from = None;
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
    grants.swarm_owed().owe(SITE_BZZ, 0);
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
    grants.swarm_owed().owe(SITE_BZZ, 0);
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
    world.io.fail_saves_from = Some(world.io.manifest_saves.len() + 1);
    let disconnect = format!(r#"{{"op":"disconnect","origin":{{"string":"{b}"}}}}"#);
    let text = world.manifest_op(2, &disconnect, ops::Caller::Chrome);
    assert!(text.contains("ENOSPC"), "{text}");
    world.io.fail_saves_from = None;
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
/// journal waits. The replay decides to write the rule again; the user's
/// off, the event loop's own `approval.revoke`, comes between that and the
/// write, answered as written; the write is checked against it under the
/// same lock, and leaves the rule off. Memory and the file the next start
/// reads both hold it off before the user's change reaches the swarm
/// thread: no detach repairs it, as none ran.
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
    let admitted = world.accept();
    let text = world.deliver(2, &decide_params(&token), admitted);
    world.io.fail_saves_from = None;
    assert!(text.contains("ENOSPC"), "{text}");
    assert!(world.journal_waits());
    assert!(
        world.file().flag(SITE_BZZ, SwarmFlag::Publish),
        "written before the commit"
    );
    let reported = Arc::new(Mutex::new(Vec::new()));
    world.loop_before_the_next_grants_write(
        "approval.revoke",
        revoke(SITE_BZZ, serde_json::json!({ "flag": "publish" })),
        Context::chrome(),
        &reported,
    );
    let text = world.manifest_op(3, &get_params("https://b.example"), ops::Caller::Shell);
    assert_eq!(text, r#"{"result_typed":{"null":true}}"#);
    assert!(!world.journal_waits(), "replayed and committed");
    assert_eq!(reported.lock().unwrap().len(), 1, "the user's off, unsent");
    for (store, read) in [(world.memory(), "memory"), (world.file(), "the file")] {
        assert!(store.entry(SITE_BZZ).is_some(), "in {read}");
        assert!(
            !store.flag(SITE_BZZ, SwarmFlag::Publish),
            "the user's off, in {read}"
        );
    }
}

/// Codex's third review, finding 1, at the dispatch boundary: the event
/// loop accepts main's `decide` of a publish-and-messaging manifest, which
/// waits in the swarm thread's mailbox; the loop then writes the user's
/// change, answers it and reports it. The decision is numbered as the loop
/// accepted it, so it comes before the change: a publish rule off and
/// messaging revoke, a disconnect, or a page's replacement connect leaves
/// none of what it would turn on standing, in memory or in the file, before
/// the change reaches the swarm thread. After a replacement connect (no
/// detach follows) the record lets go of what it skipped, and the same
/// manifest asks again.
#[test]
fn second_1_a_decision_waiting_in_the_mailbox_yields_to_the_loops_change() {
    for change in ["offs", "disconnect", "replace"] {
        let mut world = World::new(r#"{"version":1,"records":{}}"#, FeedStore::empty());
        let site = page(SITE_BZZ);
        let connect = grant(serde_json::json!({ "op": "connect" }));
        world.approve("approval.grant", &connect, &site);
        let token = consent_token(&mut world.engine, &mut world.io, CHAT_MANIFEST);
        let admitted = world.accept();
        let mut reported = Vec::new();
        match change {
            "offs" => {
                for (method, params, context) in [
                    (
                        "approval.grant",
                        grant(serde_json::json!({ "op": "messaging" })),
                        site.clone(),
                    ),
                    (
                        "approval.revoke",
                        revoke(SITE_BZZ, serde_json::json!({ "flag": "publish" })),
                        Context::chrome(),
                    ),
                    (
                        "approval.revoke",
                        revoke(SITE_BZZ, serde_json::json!("messaging")),
                        Context::chrome(),
                    ),
                ] {
                    reported.extend(world.approve(method, &params, &context));
                }
            }
            "disconnect" => reported.extend(world.approve(
                "approval.revoke",
                &revoke(SITE_BZZ, serde_json::json!("grant")),
                &Context::chrome(),
            )),
            _ => reported.extend(world.approve("approval.grant", &connect, &site)),
        }
        let text = world.deliver(2, &decide_params(&token), admitted);
        assert!(
            text.contains(r#"["allowed",{"boolean":true}]"#),
            "{change}: {text}"
        );
        for (store, read) in [(world.memory(), "memory"), (world.file(), "the file")] {
            assert_eq!(
                store.entry(SITE_BZZ).is_some(),
                change != "disconnect",
                "{change}, in {read}"
            );
            assert!(
                !store.flag(SITE_BZZ, SwarmFlag::Publish),
                "{change}, in {read}"
            );
            assert!(!store.has_messaging(SITE_BZZ), "{change}, in {read}");
            assert!(
                !store.flag(SITE_BZZ, SwarmFlag::Messaging),
                "{change}, in {read}"
            );
        }
        world.send(reported);
        if change == "replace" {
            let fetch = world.check_out(4);
            let text = world.fetched(4, fetch, Some(CHAT_MANIFEST));
            assert!(
                text.contains(r#"["kind",{"string":"consent"}]"#),
                "asked again: {text}"
            );
        }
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

/// Codex's second and third reviews, finding 4: only the feed store's
/// owner pays a debt, and only on evidence. A disconnect's debt left by a
/// crash; then a start that moves the grants but not the feed store: the
/// thread holds no feed store, so the debt stays on disk, and the loop's
/// own disconnects (its real approval path) record theirs, left for the
/// feed store's owner too, as main may not revoke them. A start that moves
/// the feed store but loads it without knowing it is the file's (a load
/// that left the file where it is) pays nothing. A start that moves the
/// feed store, the grants moved or not, revokes them, and pays them.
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
    drop((engine, grants));
    let mut vault = crate::vault::tests::unlocked();
    vault.configure_grants(root.clone(), vec![StoreKind::Swarm]);
    let b = page("https://b.example");
    let request =
        |vault: &mut Vault, method: &str, params: serde_json::Value, context: &Context| {
            vault.request(1, method, Some(&params.to_string()), context)
        };
    request(
        &mut vault,
        "approval.grant",
        grant(serde_json::json!({ "op": "connect" })),
        &b,
    );
    request(
        &mut vault,
        "approval.revoke",
        revoke("https://b.example", serde_json::json!("grant")),
        &Context::chrome(),
    );
    assert_eq!(
        owed_in(&root),
        [SITE_BZZ.to_owned(), "https://b.example".to_owned()],
        "recorded, for the feed store's owner"
    );
    drop(vault);
    // The feed store moved, its load not known to be the file's.
    let mut grants = Grants::new();
    grants.configure(root.clone(), vec![StoreKind::Swarm], 0);
    let (mut engine, io) = started(&mut grants, site_feeds(), false, true);
    assert!(io.feed_texts.is_empty(), "nothing revoked on no evidence");
    assert_eq!(owed_in(&root).len(), 2, "nothing paid on no evidence");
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
    assert!(
        owed_in(&root).is_empty(),
        "paid, b's with no grant to revoke"
    );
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
    let (_, owed) = world.shared();
    owed.fail(true, false, false);
    world.io.fail_feeds = true;
    let out = world.vault.lock().unwrap().request(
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
        grants.write_swarm(SITE_BZZ, crate::grants::Reach::Widens(None), false, |s| {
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
/// failing), its connect the file can't take. Another site's op replays
/// it: the connect, and every later enable, skipped, its record letting go
/// of them; another site's disconnect goes through, on disk. Once there is
/// room, the same manifest asks for consent again.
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
    // Another site's op replays it, the file full: the connect skipped.
    let text = world.manifest_op(3, &get_params("https://s1.example"), ops::Caller::Shell);
    assert_eq!(text, r#"{"result_typed":{"null":true}}"#);
    assert!(!world.journal_waits());
    assert!(world.file().entry(SITE_BZZ).is_none());
    // Another site's disconnect goes through, on disk.
    let disconnect = r#"{"op":"disconnect","origin":{"string":"https://s0.example"}}"#;
    let text = world.manifest_op(5, disconnect, ops::Caller::Chrome);
    assert_eq!(text, r#"{"result_typed":{"boolean":true}}"#);
    assert!(
        world.file().entry("https://s0.example").is_none(),
        "on disk"
    );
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

// --- Codex's third review of #704 (f524bd9) -----------------------------------

/// `SITE_BZZ` and `https://b.example`, each on the Bee wallet with its feed
/// grant given: `b` the healthy control.
fn two_granted() -> FeedStore {
    two_sites(true, true)
}

/// `SITE_BZZ` and `https://b.example`, each on the Bee wallet, their feed
/// grants given or not.
fn two_sites(a: bool, b: bool) -> FeedStore {
    let entry = |key: &str, granted: bool| {
        format!(
            r#""{key}":{{"activeIdentityId":"bee-wallet","identities":{{"bee-wallet":{{"id":"bee-wallet","mode":"bee-wallet","publisherKeyIndex":null,"walletIndex":null,"label":"Bee","createdAt":1,"lastUsedAt":null}}}},"feedGranted":{granted},"grantedAt":1,"feeds":{{}}}}"#
        )
    };
    let text = format!(
        r#"{{"version":2,"nextPublisherKeyIndex":0,"origins":{{{},{}}}}}"#,
        entry(SITE_BZZ, a),
        entry("https://b.example", b)
    );
    FeedStore::load(Some(text.as_bytes()), 0, |_| false).store
}

/// Codex's third review, finding 2: an allow of a feeds manifest for a
/// connected site (its feed grant written, only its commit failing) waits;
/// the user disconnects the site through the chrome's `swarm.manifest`
/// (owing its feed revoke, numbered in the ledger), and that disconnect's
/// transaction replays the older allow first. The allow's feed grant
/// yields to the later disconnect: it never pays the debt the disconnect
/// recorded, and never turns the grant back on. After a restart without
/// any detach, the site has no feed access.
#[test]
fn third_2_an_older_feed_enable_never_pays_a_later_disconnects_debt() {
    let key = JsString::from(SITE_BZZ);
    let mut world = World::new(r#"{"version":1,"records":{}}"#, site_feeds_granted(false));
    world.approve(
        "approval.grant",
        &grant(serde_json::json!({ "op": "connect" })),
        &page(SITE_BZZ),
    );
    let token = consent_token(&mut world.engine, &mut world.io, FEEDS_MANIFEST);
    world.io.fail_saves_from = Some(world.io.manifest_saves.len() + 1);
    let admitted = world.accept();
    let text = world.deliver(2, &decide_params(&token), admitted);
    world.io.fail_saves_from = None;
    assert!(text.contains("ENOSPC"), "{text}");
    assert!(
        world
            .engine
            .shared_mut()
            .keeper
            .store()
            .has_feed_grant(&key)
    );
    let disconnect = format!(r#"{{"op":"disconnect","origin":{{"string":"{SITE_BZZ}"}}}}"#);
    let admitted = world.accept();
    let writes = world.io.feed_texts.len();
    let text = world.deliver(3, &disconnect, admitted);
    assert_eq!(text, r#"{"result_typed":{"boolean":true}}"#);
    assert!(!world.journal_waits());
    // Never turned back on, even for a moment, by the replay (Codex's
    // fourth review): every feed write since the disconnect came has it
    // off.
    for text in &world.io.feed_texts[writes..] {
        let written = FeedStore::load(Some(text.as_bytes()), 0, |_| false).store;
        assert!(!written.feed_granted_on_file(&key), "{text}");
    }
    assert!(
        !world
            .engine
            .shared_mut()
            .keeper
            .store()
            .feed_granted_on_file(&key)
    );
    let feeds = durable_feeds(&world.io, &site_feeds_granted(false));
    assert!(!feeds.feed_granted_on_file(&key));
    world.approve(
        "approval.grant",
        &grant(serde_json::json!({ "op": "connect" })),
        &page(SITE_BZZ),
    );
    let (mut engine, _, _) = restart(&world, feeds);
    assert!(
        !engine.shared_mut().keeper.store().has_feed_grant(&key),
        "no feed access"
    );
}

/// Codex's third review, finding 2: a first contact's allow connects the
/// site and only its commit fails; the user disconnects the site through
/// the chrome's `swarm.manifest`, numbered in the ledger, whose transaction
/// replays the older allow first: its connect yields to the later
/// disconnect, in memory and in the file.
#[test]
fn third_2_a_manifest_disconnect_outranks_an_older_allows_replay() {
    let mut world = World::new(r#"{"version":1,"records":{}}"#, FeedStore::empty());
    let token = consent_token(&mut world.engine, &mut world.io, MANIFEST);
    world.io.fail_saves_from = Some(world.io.manifest_saves.len() + 1);
    let admitted = world.accept();
    world.deliver(2, &decide_params(&token), admitted);
    world.io.fail_saves_from = None;
    assert!(world.journal_waits());
    assert!(
        world.memory().entry(SITE_BZZ).is_some(),
        "connected by the allow"
    );
    let disconnect = format!(r#"{{"op":"disconnect","origin":{{"string":"{SITE_BZZ}"}}}}"#);
    let admitted = world.accept();
    let text = world.deliver(3, &disconnect, admitted);
    assert_eq!(text, r#"{"result_typed":{"boolean":true}}"#);
    assert!(!world.journal_waits());
    for (store, read) in [(world.memory(), "memory"), (world.file(), "the file")] {
        assert!(store.entry(SITE_BZZ).is_none(), "in {read}");
        assert!(!store.flag(SITE_BZZ, SwarmFlag::Publish), "in {read}");
    }
}

/// Codex's third review, finding 2: the user's manifest disconnect is
/// numbered as it takes the site's access back. A first contact's allow
/// connects the site and only its commit fails; the user disconnects it
/// through the chrome's `swarm.manifest`, which takes the connection back
/// and then can't save either. When the older allow's journal is replayed
/// (the timer), its connect yields to the later disconnect, in memory and
/// in the file.
#[test]
fn third_2_a_manifest_disconnect_is_numbered_before_its_transaction() {
    let mut world = World::new(r#"{"version":1,"records":{}}"#, FeedStore::empty());
    let token = consent_token(&mut world.engine, &mut world.io, MANIFEST);
    world.io.fail_saves_from = Some(world.io.manifest_saves.len() + 1);
    let admitted = world.accept();
    world.deliver(2, &decide_params(&token), admitted);
    assert!(
        world.memory().entry(SITE_BZZ).is_some(),
        "connected by the allow"
    );
    world.io.fail_saves_from = Some(world.io.manifest_saves.len());
    let disconnect = format!(r#"{{"op":"disconnect","origin":{{"string":"{SITE_BZZ}"}}}}"#);
    let admitted = world.accept();
    world.deliver(3, &disconnect, admitted);
    assert!(world.file().entry(SITE_BZZ).is_none(), "taken back");
    assert!(world.journal_waits());
    world.io.fail_saves_from = None;
    let due = world.engine.next_due().expect("a replay planned");
    world.engine.tick(&mut world.io, due).unwrap();
    assert!(!world.journal_waits());
    for (store, read) in [(world.memory(), "memory"), (world.file(), "the file")] {
        assert!(store.entry(SITE_BZZ).is_none(), "in {read}");
    }
}

/// Codex's third review, finding 3: the feed store loaded without knowing
/// it is the file's (a v1 file whose migration's write failed: empty in
/// memory, the old grant still in the file). The chrome's feed revoke and
/// the user's manifest disconnect each answer success; neither loses its
/// revoke, which is owed. The next healthy start revokes the old grant, so
/// a reconnect has no feed access; the unrelated granted site keeps its.
#[test]
fn third_3_an_unknown_feed_load_owes_every_revoke() {
    let key = JsString::from(SITE_BZZ);
    let b = JsString::from("https://b.example");
    for request in ["revoke-feed-access", "disconnect"] {
        let mut world = World::new(r#"{"version":1,"records":{}}"#, FeedStore::empty());
        world.engine.shared_mut().keeper = Keeper::with_evidence(FeedStore::empty(), false);
        world.approve(
            "approval.grant",
            &grant(serde_json::json!({ "op": "connect" })),
            &page(SITE_BZZ),
        );
        let text = match request {
            "revoke-feed-access" => {
                let revoke_feeds =
                    format!(r#"{{"op":"revoke-feed-access","origin":{{"string":"{SITE_BZZ}"}}}}"#);
                identities_op(&mut world, 1, &revoke_feeds, ops::Caller::Chrome)
            }
            _ => {
                let disconnect =
                    format!(r#"{{"op":"disconnect","origin":{{"string":"{SITE_BZZ}"}}}}"#);
                let admitted = world.accept();
                world.deliver(1, &disconnect, admitted)
            }
        };
        assert_eq!(text, r#"{"result_typed":{"boolean":true}}"#, "{request}");
        assert_eq!(owed_on_disk(&world), [SITE_BZZ], "{request}: owed");
        if request == "disconnect" {
            world.approve(
                "approval.grant",
                &grant(serde_json::json!({ "op": "connect" })),
                &page(SITE_BZZ),
            );
        }
        let (mut engine, io, _) = restart(&world, two_granted());
        let after = durable_feeds(&io, &two_granted());
        assert!(!after.feed_granted_on_file(&key), "{request}: revoked");
        assert!(
            !engine.shared_mut().keeper.store().has_feed_grant(&key),
            "{request}"
        );
        assert!(
            after.feed_granted_on_file(&b),
            "{request}: the control keeps its"
        );
        assert!(owed_on_disk(&world).is_empty(), "{request}: paid");
    }
}

/// Codex's third review, finding 3: the feed store not known at the start
/// is read again on the debts' timer; once it is known, the debts owed
/// while it wasn't are paid on it.
#[test]
fn third_3_an_unknown_feed_store_is_read_again() {
    let mut world = World::new(r#"{"version":1,"records":{}}"#, FeedStore::empty());
    world.engine.shared_mut().keeper = Keeper::with_evidence(FeedStore::empty(), false);
    let revoke_feeds =
        format!(r#"{{"op":"revoke-feed-access","origin":{{"string":"{SITE_BZZ}"}}}}"#);
    identities_op(&mut world, 1, &revoke_feeds, ops::Caller::Chrome);
    assert_eq!(owed_on_disk(&world), [SITE_BZZ]);
    world.io.reloads = Some(site_feeds());
    let due = world.engine.next_due().expect("a read planned");
    world.engine.tick(&mut world.io, due).unwrap();
    assert!(world.engine.shared_mut().keeper.known());
    let key = JsString::from(SITE_BZZ);
    assert!(
        !world
            .engine
            .shared_mut()
            .keeper
            .store()
            .feed_granted_on_file(&key)
    );
    assert!(owed_on_disk(&world).is_empty(), "paid once known");
}

/// Codex's third review, finding 4: a start that moves the feed store but
/// not the grants (main's `swarm-permissions.json` connects A), with a
/// disconnect's journal of A waiting. B's feed revoke goes through, and
/// its detach, which would replay A's journal, leaves it: the thread can't
/// write A's connection off (its handle of the grants is empty, so the
/// replay would skip it and commit the journal away). The next start that
/// moves both replays it, and A's connection goes from the file.
#[test]
fn third_4_a_feed_only_start_keeps_a_journals_removals() {
    let a_journal = format!(
        r#"{{"version":1,"records":{{}},"pending":{{"origin":"{SITE_BZZ}","record":null,"operations":[{{"projection":"feedGrant","enabled":false}},{{"projection":"connection","enabled":false}}]}}}}"#
    );
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(
        dir.path().join("swarm-permissions.json"),
        permissions_of(0).replace(
            "{}",
            &format!(r#"{{"{SITE_BZZ}":{{"origin":"{SITE_BZZ}","connectedAt":1,"lastUsed":1}}}}"#),
        ),
    )
    .unwrap();
    // Main writes the grants: the thread's handle of them is empty.
    let mut grants = Grants::new();
    grants.configure(dir.path().to_owned(), Vec::new(), 0);
    grants.configure_feed_owner();
    let mut shared = Shared::new(grants.swarm_handle(), Bindings::default());
    shared.stores_moved = true;
    (shared.ledger, shared.owed) = grants.swarm_shared();
    shared.keeper = Keeper::new(two_granted());
    shared
        .manifests
        .load(
            &fc_swarm_provider::stores::manifests::FileRead::Bytes(a_journal.as_bytes().to_vec()),
            || fc_swarm_provider::stores::manifests::FileRead::Missing,
        )
        .unwrap();
    shared.manifests_read();
    let mut engine = Engine::new(Bounds::default(), shared, false);
    let mut io = Fake::default();
    engine.begin(&mut io, 0);
    let b = "https://b.example";
    let revoke_feeds = format!(r#"{{"op":"revoke-feed-access","origin":{{"string":"{b}"}}}}"#);
    engine
        .op(
            &mut io,
            0,
            1,
            ops::IDENTITIES,
            Some(&revoke_feeds),
            ops::Caller::Chrome,
        )
        .unwrap();
    assert_eq!(
        result_of(io.answer_of(1)),
        r#"{"result_typed":{"boolean":true}}"#
    );
    assert!(
        !engine
            .shared_mut()
            .keeper
            .store()
            .feed_granted_on_file(&JsString::from(b))
    );
    assert!(
        io.manifest_saves.is_empty(),
        "A's journal not committed away"
    );
    assert_eq!(
        engine
            .shared_mut()
            .manifests
            .journal_origin()
            .map(|o| o.as_str().to_owned()),
        Some(SITE_BZZ.to_owned())
    );
    // The full start, the grants read from their file.
    let mut grants = Grants::new();
    grants.configure(dir.path().to_owned(), vec![StoreKind::Swarm], 0);
    assert!(grants.view::<SwarmStore>(0).entry(SITE_BZZ).is_some());
    let refused = Arc::new(AtomicBool::new(false));
    let mut engine = engine_over(parts_of(&mut grants), &a_journal, two_granted(), &refused);
    let mut io = Fake {
        reads_saves: true,
        ..Fake::default()
    };
    engine.begin(&mut io, 0);
    engine.tick(&mut io, 1_000).unwrap();
    assert!(
        reloaded(dir.path()).entry(SITE_BZZ).is_none(),
        "A's connection gone"
    );
}

/// A debt record for `site` at its canonical path under `root`, whose
/// contents don't parse.
fn malformed_debt(root: &std::path::Path, site: &str) {
    let dir = root.join(crate::grants::OWED_REVOKES_DIR);
    std::fs::create_dir_all(&dir).unwrap();
    let name = format!(
        "{}.json",
        fc_swarm_provider::stores::feeds::site_digest(site)
    );
    std::fs::write(dir.join(name), b"{ not a debt").unwrap();
}

/// The debt files under `root`, parsed or not.
fn debt_files(root: &std::path::Path) -> usize {
    std::fs::read_dir(root.join(crate::grants::OWED_REVOKES_DIR))
        .map(|entries| {
            entries
                .filter_map(Result::ok)
                .filter(|e| e.file_name().to_string_lossy().ends_with(".json"))
                .count()
        })
        .unwrap_or(0)
}

/// Codex's third review, finding 5 (the old limit 7): a debt whose record
/// doesn't parse is owed by its file's name, its key's digest. The site
/// whose key matches has no feed access; its old grant is revoked, and the
/// record removed only once that revoke is written durably (a write whose
/// flush fails keeps it); the healthy unrelated site keeps its grant.
#[test]
fn third_5_an_unparsed_debt_withholds_and_revokes_its_site() {
    let key = JsString::from(SITE_BZZ);
    let b = JsString::from("https://b.example");
    let world = World::new(r#"{"version":1,"records":{}}"#, FeedStore::empty());
    malformed_debt(world.dir.path(), SITE_BZZ);
    let mut grants = Grants::new();
    grants.configure(world.dir.path().to_owned(), vec![StoreKind::Swarm], 0);
    let refused = Arc::new(AtomicBool::new(false));
    let mut engine = engine_over(
        parts_of(&mut grants),
        r#"{"version":1,"records":{}}"#,
        two_granted(),
        &refused,
    );
    engine.shared_mut().sync();
    assert!(
        !engine.shared_mut().keeper.store().has_feed_grant(&key),
        "withheld"
    );
    assert!(
        engine.shared_mut().keeper.store().has_feed_grant(&b),
        "the control"
    );
    let mut io = Fake {
        feeds_not_durable: true,
        ..Fake::default()
    };
    engine.begin(&mut io, 0);
    assert!(
        !engine
            .shared_mut()
            .keeper
            .store()
            .feed_granted_on_file(&key),
        "revoked"
    );
    assert_eq!(
        debt_files(world.dir.path()),
        1,
        "kept: the revoke may not last"
    );
    io.feeds_not_durable = false;
    let due = engine.next_due().unwrap();
    engine.tick(&mut io, due).unwrap();
    assert_eq!(debt_files(world.dir.path()), 0, "removed once durable");
    let after = durable_feeds(&io, &two_granted());
    assert!(!after.feed_granted_on_file(&key));
    assert!(after.feed_granted_on_file(&b));
}

/// Codex's third review, finding 5: an unparsed debt whose name matches no
/// key is kept while the feed store isn't known to be the file's, the
/// sites withheld by it nowhere, and removed once a known store shows no
/// grant it could name.
#[test]
fn third_5_an_unparsed_debt_matching_nothing_goes_once_the_store_is_known() {
    let world = World::new(r#"{"version":1,"records":{}}"#, FeedStore::empty());
    malformed_debt(world.dir.path(), "https://gone.example");
    let mut grants = Grants::new();
    grants.configure(world.dir.path().to_owned(), vec![StoreKind::Swarm], 0);
    let (mut engine, mut io) = started(&mut grants, site_feeds(), false, true);
    assert_eq!(debt_files(world.dir.path()), 1, "kept on no evidence");
    io.reloads = Some(site_feeds());
    let due = engine.next_due().expect("a read planned");
    engine.tick(&mut io, due).unwrap();
    assert_eq!(debt_files(world.dir.path()), 0, "nothing to revoke");
    assert!(
        engine
            .shared_mut()
            .keeper
            .store()
            .has_feed_grant(&JsString::from(SITE_BZZ))
    );
}

/// `swarm-permissions.json` of `SITE_BZZ` alone, its five rules on, padded
/// to exactly 4 MiB.
fn permissions_at_the_bound() -> String {
    let file = |pad: usize| {
        format!(
            r#"{{"{SITE_BZZ}":{{"origin":"{SITE_BZZ}","connectedAt":1,"lastUsed":1,"autoApprove":{{"publish":true,"feeds":true,"signing":true,"messaging":true,"storage":true}},"pad":"{}"}}}}"#,
            "x".repeat(pad)
        )
    };
    let probe = SwarmStore::load(file(0).as_bytes())
        .unwrap()
        .text()
        .unwrap()
        .len();
    let text = SwarmStore::load(file(fc_approval::stores::MAX_FILE_BYTES - probe).as_bytes())
        .unwrap()
        .text()
        .unwrap();
    assert_eq!(text.len(), fc_approval::stores::MAX_FILE_BYTES);
    text
}

/// Codex's third review, finding 6, capacity: the permissions file at its
/// bound after the user turned two rules off. A feeds allow writes the
/// feed grant, but its rule doesn't fit: the caller hears `store_full`, and
/// the record lets go of the rule, while the manifest keeps owning the
/// grant it made. A later manifest that asks only for publish removes the
/// feeds capability with its grant: the user had none of their own.
#[test]
fn third_6_a_partial_allow_keeps_owning_what_it_made() {
    let key = JsString::from(SITE_BZZ);
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(
        dir.path().join("swarm-permissions.json"),
        permissions_at_the_bound(),
    )
    .unwrap();
    let mut world = World::in_dir(
        dir,
        r#"{"version":1,"records":{}}"#,
        site_feeds_granted(false),
    );
    for flag in ["feeds", "publish"] {
        let changes = world.approve(
            "approval.revoke",
            &revoke(SITE_BZZ, serde_json::json!({ "flag": flag })),
            &Context::chrome(),
        );
        world.send(changes);
    }
    let token = consent_token(&mut world.engine, &mut world.io, FEEDS_MANIFEST);
    let text = world.manifest_op(2, &decide_params(&token), ops::Caller::Shell);
    assert!(text.contains("store_full"), "{text}");
    assert!(
        world
            .engine
            .shared_mut()
            .keeper
            .store()
            .has_feed_grant(&key),
        "the grant made"
    );
    assert!(
        !world.memory().flag(SITE_BZZ, SwarmFlag::Feeds),
        "the rule didn't fit"
    );
    let fetch = world.check_out(3);
    world.fetched(3, fetch, Some(MANIFEST));
    assert!(
        !world
            .engine
            .shared_mut()
            .keeper
            .store()
            .feed_granted_on_file(&key),
        "taken back with the feeds capability"
    );
    assert!(!durable_feeds(&world.io, &site_feeds_granted(false)).feed_granted_on_file(&key));
}

/// Codex's third review, finding 6, a crash after a write: a publish allow
/// wrote its rule and only its commit failed; the process dies. The next
/// start replays the journal it didn't save, which turns nothing on, but
/// the rule it finds on was the manifest's own: the record keeps owning it,
/// so a later manifest that no longer asks for publish takes it back.
#[test]
fn third_6_a_crashed_allows_write_stays_the_manifests() {
    let mut world = World::new(r#"{"version":1,"records":{}}"#, FeedStore::empty());
    world.approve(
        "approval.grant",
        &grant(serde_json::json!({ "op": "connect" })),
        &page(SITE_BZZ),
    );
    let token = consent_token(&mut world.engine, &mut world.io, MANIFEST);
    world.io.fail_saves_from = Some(world.io.manifest_saves.len() + 1);
    world.manifest_op(2, &decide_params(&token), ops::Caller::Shell);
    let journal = world.io.manifest_saves.last().unwrap().clone();
    assert!(journal.contains(r#""pending""#));
    assert!(world.file().flag(SITE_BZZ, SwarmFlag::Publish), "written");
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
    engine
        .op(
            &mut io,
            0,
            1,
            ops::MANIFEST,
            Some(&get_params("https://b.example")),
            ops::Caller::Shell,
        )
        .unwrap();
    assert!(!io.manifest_saves.last().unwrap().contains(r#""pending""#));
    let saved: serde_json::Value = serde_json::from_str(io.manifest_saves.last().unwrap()).unwrap();
    assert!(
        saved["records"][SITE_BZZ]["managed"]
            .get("autoApprove.publish")
            .is_some(),
        "still the manifest's: {saved}"
    );
    engine
        .op(
            &mut io,
            0,
            2,
            ops::MANIFEST,
            Some(&check_params()),
            ops::Caller::Shell,
        )
        .unwrap();
    let (fetch, _, _) = io.last();
    let reply = serde_json::json!({
        "status": 200,
        "body_base64": fc_swarm_provider::value::encode_base64(first_file(FEEDS_MANIFEST).as_bytes()),
    });
    engine
        .response(&mut io, 0, fetch, Ok(&reply.to_string()))
        .unwrap();
    assert!(
        !grants
            .view::<SwarmStore>(0)
            .flag(SITE_BZZ, SwarmFlag::Publish),
        "taken back"
    );
    assert!(!reloaded(world.dir.path()).flag(SITE_BZZ, SwarmFlag::Publish));
}

/// Codex's third review, finding 6: an individual first contact whose
/// connect the file can't take (its 4,096 sites) leaves nothing in effect:
/// the caller hears `store_full`, and the next check of the same manifest
/// asks for consent again, rather than answer it ready while disconnected.
#[test]
fn third_6_an_individual_first_contact_that_cant_connect_asks_again() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(
        dir.path().join("swarm-permissions.json"),
        permissions_of(4096),
    )
    .unwrap();
    let mut world = World::in_dir(dir, r#"{"version":1,"records":{}}"#, FeedStore::empty());
    let token = consent_token(&mut world.engine, &mut world.io, MANIFEST);
    let individual = format!(
        r#"{{"op":"decide","key":{{"string":"{SITE_BZZ}"}},"token":{{"string":"{token}"}},"outcome":{{"string":"individual"}},"live":{{"boolean":true}}}}"#
    );
    let text = world.manifest_op(2, &individual, ops::Caller::Shell);
    assert!(text.contains("store_full"), "{text}");
    assert!(world.file().entry(SITE_BZZ).is_none());
    let fetch = world.check_out(3);
    let text = world.fetched(3, fetch, Some(MANIFEST));
    assert!(
        text.contains(r#"["kind",{"string":"consent"}]"#),
        "asked again: {text}"
    );
}

/// Codex's third review, finding 7: a check of A, whose record owns its
/// connection, waits for its fetch; the user disconnects A and the page
/// connects it again (or the page's connect alone replaces the entry). The
/// fetch finds no manifest, and the check prunes A's record: its
/// connection-off yields to the connect the loop made after the check
/// came, before and after the disconnect's detach, in memory and in the
/// file.
#[test]
fn third_7_a_returning_check_never_disconnects_a_later_connection() {
    for disconnect_first in [true, false] {
        let records = format!(r#"{{"version":1,"records":{{"{SITE_BZZ}":{MANAGED}}}}}"#);
        let mut world = World::new(&records, FeedStore::empty());
        let site = page(SITE_BZZ);
        let connect = grant(serde_json::json!({ "op": "connect" }));
        world.approve("approval.grant", &connect, &site);
        let fetch = world.check_out(1);
        let mut reported = Vec::new();
        if disconnect_first {
            reported = world.approve(
                "approval.revoke",
                &revoke(SITE_BZZ, serde_json::json!("grant")),
                &Context::chrome(),
            );
        }
        world.approve("approval.grant", &connect, &site);
        let text = world.fetched(1, fetch, None);
        assert!(text.contains(r#"["pruned",{"boolean":true}]"#), "{text}");
        for (store, read) in [(world.memory(), "memory"), (world.file(), "the file")] {
            assert!(
                store.entry(SITE_BZZ).is_some(),
                "{disconnect_first}: the page's, in {read}"
            );
        }
        world.send(reported);
        assert!(
            world.file().entry(SITE_BZZ).is_some(),
            "{disconnect_first}: after the detach"
        );
    }
}

/// Codex's third review, finding 8, and its fourth, finding 5: while the
/// debts can't be listed (the OS fails the directory's read at the
/// start), no site's feed access is granted again, as a debt there may
/// name it, and nothing is made of its grant either: A owes nothing, B's
/// debt is the one listed, and A's direct grant is refused without
/// revoking A's grant. Once listed, B's revoke is made and paid, A's grant
/// was never touched, and A's grant goes through. A debt listed whose
/// record can't be read withholds only the site it names: A's grant goes
/// through at once.
#[cfg(unix)]
#[test]
fn third_8_no_feed_grant_while_the_debts_arent_known() {
    use std::os::unix::fs::PermissionsExt;
    let a = JsString::from(SITE_BZZ);
    let b = JsString::from("https://b.example");
    let grant_a = format!(r#"{{"op":"grantFeedAccess","key":{{"string":"{SITE_BZZ}"}}}}"#);
    for listed in [false, true] {
        let world = World::new(r#"{"version":1,"records":{}}"#, two_granted());
        let (ledger, owed) = world.shared();
        assert!(owed.owe_feed("https://b.example", ledger.seq()));
        let debts = world.dir.path().join(crate::grants::OWED_REVOKES_DIR);
        let b_debt = debts.join(format!(
            "{}.json",
            fc_swarm_provider::stores::feeds::site_digest("https://b.example")
        ));
        let (unread, restore) = if listed {
            (&b_debt, 0o600)
        } else {
            (&debts, 0o700)
        };
        std::fs::set_permissions(unread, std::fs::Permissions::from_mode(0o000)).unwrap();
        let mut grants = Grants::new();
        grants.configure(world.dir.path().to_owned(), vec![StoreKind::Swarm], 0);
        grants.connect_swarm(SITE_BZZ, 5).unwrap();
        let (mut engine, mut io) = started(&mut grants, two_granted(), true, true);
        assert!(
            !engine.shared_mut().keeper.store().has_feed_grant(&b),
            "listed {listed}"
        );
        engine
            .op(
                &mut io,
                0,
                1,
                ops::IDENTITIES,
                Some(&grant_a),
                ops::Caller::Shell,
            )
            .unwrap();
        let text = result_of(io.answer_of(1));
        if listed {
            assert!(text.contains("result"), "A owes nothing: {text}");
            assert!(engine.shared_mut().keeper.store().has_feed_grant(&a));
        } else {
            assert!(
                text.contains(r#"["code",{"string":"storage"}]"#),
                "refused: {text}"
            );
            assert!(
                !engine.shared_mut().keeper.store().has_feed_grant(&a),
                "withheld"
            );
        }
        assert!(
            engine.shared_mut().keeper.store().feed_granted_on_file(&a),
            "listed {listed}: A's grant untouched"
        );
        assert!(
            durable_feeds(&io, &two_granted()).feed_granted_on_file(&a),
            "listed {listed}: and on disk"
        );
        // B's record, owed by its name, may be paid and gone already.
        if unread.exists() {
            std::fs::set_permissions(unread, std::fs::Permissions::from_mode(restore)).unwrap();
        }
        while let Some(due) = engine.next_due() {
            engine.tick(&mut io, due).unwrap();
            if owed_in(world.dir.path()).is_empty() {
                break;
            }
        }
        assert!(
            owed_in(world.dir.path()).is_empty(),
            "listed {listed}: B's paid"
        );
        assert!(
            !engine.shared_mut().keeper.store().feed_granted_on_file(&b),
            "B's revoked"
        );
        assert!(
            engine.shared_mut().keeper.store().feed_granted_on_file(&a),
            "listed {listed}: A's grant never touched"
        );
        engine
            .op(
                &mut io,
                0,
                2,
                ops::IDENTITIES,
                Some(&grant_a),
                ops::Caller::Shell,
            )
            .unwrap();
        assert!(result_of(io.answer_of(2)).contains("result"));
        assert!(
            engine.shared_mut().keeper.store().has_feed_grant(&a),
            "listed {listed}"
        );
    }
}

/// Codex's third review, finding 8, the manifest path: a feed grant a debt
/// withholds is off for a decision. A feeds manifest's first check, for a
/// site whose connection, identity and feeds rule are on and whose feed
/// bit is on in the file: without a debt it is satisfied by the existing
/// grants and answers ready; while the debts can't be listed (one may
/// name the site, so its bit stays on and its access withheld), it asks
/// for consent, rather than answer ready on a grant the site can't use.
#[cfg(unix)]
#[test]
fn third_8_a_withheld_feed_grant_satisfies_no_manifest() {
    use std::os::unix::fs::PermissionsExt;
    for unread in [false, true] {
        let dir = tempfile::tempdir().unwrap();
        let debts = dir.path().join(crate::grants::OWED_REVOKES_DIR);
        if unread {
            malformed_debt(dir.path(), "https://other.example");
            std::fs::set_permissions(&debts, std::fs::Permissions::from_mode(0o000)).unwrap();
        }
        let mut world = World::in_dir(dir, r#"{"version":1,"records":{}}"#, site_feeds());
        let site = page(SITE_BZZ);
        world.approve(
            "approval.grant",
            &grant(serde_json::json!({ "op": "connect" })),
            &site,
        );
        world.approve(
            "approval.grant",
            &grant(serde_json::json!({ "op": "flag", "flag": "feeds" })),
            &site,
        );
        let fetch = world.check_out(1);
        let text = world.fetched(1, fetch, Some(FEEDS_MANIFEST));
        let key = JsString::from(SITE_BZZ);
        assert!(
            world
                .engine
                .shared_mut()
                .keeper
                .store()
                .feed_granted_on_file(&key)
        );
        let kind = if unread { "consent" } else { "ready" };
        assert!(
            text.contains(&format!(r#"["kind",{{"string":"{kind}"}}]"#)),
            "unread {unread}: {text}"
        );
        if unread {
            std::fs::set_permissions(&debts, std::fs::Permissions::from_mode(0o700)).unwrap();
        }
    }
}

/// Codex's third review, "progress": the manifest store at its bound, the
/// user's disconnect of a connected, feed-enabled site through the chrome's
/// `swarm.manifest` goes through: its access taken back first, and its
/// record's removal written in the room kept for removals.
#[test]
fn third_a_full_manifest_store_takes_a_disconnect() {
    let key = JsString::from(SITE_BZZ);
    let doc = |pad: usize| {
        format!(
            r#"{{"version":1,"records":{{"{SITE_BZZ}":{MANAGED}}},"pad":"{}"}}"#,
            "x".repeat(pad)
        )
    };
    let probe = fc_json::parse(&doc(0)).unwrap().stringify_pretty().len();
    // At its bound but for 20 bytes: the disconnect's journal doesn't fit.
    let records = doc(fc_swarm_provider::stores::manifests::MAX_FILE_BYTES - 20 - probe);
    let mut world = World::new(&records, site_feeds());
    world.approve(
        "approval.grant",
        &grant(serde_json::json!({ "op": "connect" })),
        &page(SITE_BZZ),
    );
    let disconnect = format!(r#"{{"op":"disconnect","origin":{{"string":"{SITE_BZZ}"}}}}"#);
    let admitted = world.accept();
    let text = world.deliver(1, &disconnect, admitted);
    assert_eq!(text, r#"{"result_typed":{"boolean":true}}"#);
    assert!(world.file().entry(SITE_BZZ).is_none());
    assert!(!durable_feeds(&world.io, &site_feeds()).feed_granted_on_file(&key));
    assert_eq!(saved_record(&world.io, SITE_BZZ), None, "its record gone");
}

/// Codex's third review, "progress", and its fourth, finding 5: an allow
/// of a feeds manifest whose feed grant can't settle the site's debt first
/// (paid, its record unremovable, the bit off) refuses the grant and every
/// enable after it (the feeds rule), commits (its journal never waits on
/// the debt, so another site's manifest ops go on), and tells its caller:
/// `storage`, the debt's text, not an allow. Nothing is made of the
/// site's feed bit meanwhile. Once the record goes, the allow goes
/// through. (A grant on under a mask is the user's own: the fifth
/// review's finding 4.)
#[test]
fn third_a_debts_record_that_cant_go_keeps_no_journal_waiting() {
    let key = JsString::from(SITE_BZZ);
    let mut world = World::new(r#"{"version":1,"records":{}}"#, site_feeds_granted(false));
    world.approve(
        "approval.grant",
        &grant(serde_json::json!({ "op": "connect" })),
        &page(SITE_BZZ),
    );
    let (ledger, owed) = world.shared();
    owed.fail(false, false, true);
    assert!(owed.owe_feed(SITE_BZZ, ledger.seq()));
    world.engine.shared_mut().settle_owed(&mut world.io);
    assert_eq!(
        owed_on_disk(&world),
        [SITE_BZZ],
        "paid, its record still there"
    );
    let token = consent_token(&mut world.engine, &mut world.io, FEEDS_MANIFEST);
    let admitted = world.accept();
    let text = world.deliver(2, &decide_params(&token), admitted);
    assert!(text.contains(r#"["code",{"string":"storage"}]"#), "{text}");
    assert!(text.contains(fc_swarm_provider::ops::DEBT_WAITS), "{text}");
    assert!(!world.journal_waits(), "committed");
    assert!(
        !world
            .engine
            .shared_mut()
            .keeper
            .store()
            .feed_granted_on_file(&key)
    );
    assert!(!durable_feeds(&world.io, &site_feeds_granted(false)).feed_granted_on_file(&key));
    for (store, read) in [(world.memory(), "memory"), (world.file(), "the file")] {
        assert!(store.entry(SITE_BZZ).is_some(), "connected, in {read}");
        assert!(
            !store.flag(SITE_BZZ, SwarmFlag::Feeds),
            "no rule, in {read}"
        );
    }
    world
        .engine
        .op(
            &mut world.io,
            0,
            3,
            ops::MANIFEST,
            Some(&get_params("https://b.example")),
            ops::Caller::Shell,
        )
        .unwrap();
    assert!(
        result_of(world.io.answer_of(3)).contains("result_typed"),
        "b's get goes on"
    );
    owed.fail(false, false, false);
    let token = consent_token(&mut world.engine, &mut world.io, FEEDS_MANIFEST);
    let admitted = world.accept();
    let text = world.deliver(4, &decide_params(&token), admitted);
    assert!(!text.contains("error_typed"), "{text}");
    assert!(
        world
            .engine
            .shared_mut()
            .keeper
            .store()
            .has_feed_grant(&key)
    );
    assert!(world.file().flag(SITE_BZZ, SwarmFlag::Feeds));
}

/// A v2 feed store holding `SITE_BZZ`'s granted entry, in a shorter form
/// than the core writes: within the bound as read, its text as the core
/// writes it past the bound and the revokes' room, so no write of it fits.
fn compact_feeds_past_the_room() -> FeedStore {
    let feeds = site_feeds();
    let text = feeds.text().unwrap();
    let parsed: serde_json::Value = serde_json::from_str(&text).unwrap();
    let mut root = parsed.as_object().unwrap().clone();
    // Each element its own line as the core writes it, nested 6 deep.
    let elements = vec![serde_json::json!(0); 1_200_000];
    let mut pad = serde_json::Value::Array(elements);
    for _ in 0..5 {
        pad = serde_json::Value::Array(vec![pad]);
    }
    root.insert("pad".to_owned(), pad);
    let compact = serde_json::to_string(&root).unwrap();
    assert!(compact.len() < fc_swarm_provider::stores::feeds::MAX_FILE_BYTES);
    FeedStore::load(Some(compact.as_bytes()), 0, |_| false).store
}

/// Codex's third review, "progress": a debt whose revoke the feed store
/// can't take (a hand-made file in a shorter form, which no write fits)
/// stays owed, its site's feed access withheld, and is tried again on the
/// debts' timer, not left until another debt comes; the next start, the
/// file as the core writes it, revokes and pays it, and the user's grant
/// is made.
#[test]
fn third_a_revoke_the_feed_store_cant_take_stays_owed_and_is_tried_again() {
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
    let (mut engine, mut io, mut grants) = restart(&world, compact_feeds_past_the_room());
    assert_eq!(owed_on_disk(&world), [SITE_BZZ], "owed still");
    assert!(
        engine
            .shared_mut()
            .keeper
            .store()
            .feed_granted_on_file(&key)
    );
    assert!(
        !engine.shared_mut().keeper.store().has_feed_grant(&key),
        "withheld"
    );
    let due = engine.next_due().expect("tried again");
    engine.tick(&mut io, due).unwrap();
    assert!(
        engine.next_due().is_some_and(|next| next > due),
        "and again, later"
    );
    drop((engine, io));
    let (mut engine, mut io) = {
        let refused = Arc::new(AtomicBool::new(false));
        let mut engine = engine_over(
            parts_of(&mut grants),
            r#"{"version":1,"records":{}}"#,
            site_feeds(),
            &refused,
        );
        let mut io = Fake::default();
        engine.begin(&mut io, 0);
        (engine, io)
    };
    assert!(owed_on_disk(&world).is_empty(), "paid");
    grants.connect_swarm(SITE_BZZ, 9).unwrap();
    let grant_feeds = format!(r#"{{"op":"grantFeedAccess","key":{{"string":"{SITE_BZZ}"}}}}"#);
    engine
        .op(
            &mut io,
            0,
            1,
            ops::IDENTITIES,
            Some(&grant_feeds),
            ops::Caller::Shell,
        )
        .unwrap();
    assert!(
        engine.shared_mut().keeper.store().has_feed_grant(&key),
        "the user's grant"
    );
}

// --- Codex's fourth review of #704 (a010c8b) ----------------------------------

/// Codex's fourth review, finding 1: main's direct feed grant, accepted by
/// the event loop before the user's disconnect of the site, waits in the
/// swarm thread's mailbox while the loop writes the disconnect (its debt
/// recorded after the grant came). Whether the grant runs before the
/// disconnect's detach (the debt outstanding) or after it (the debt paid,
/// as when the grant is held for the writer's room), the later disconnect
/// wins: the grant answers as made and taken away, the bit stays off in
/// memory and on disk, and after a restart with no detach to come a
/// reconnect has no feed access.
#[test]
fn fourth_1_an_earlier_direct_feed_grant_never_outlives_a_later_disconnect() {
    let key = JsString::from(SITE_BZZ);
    let connect = grant(serde_json::json!({ "op": "connect" }));
    let grant_feeds = format!(r#"{{"op":"grantFeedAccess","key":{{"string":"{SITE_BZZ}"}}}}"#);
    for paid in [false, true] {
        let mut world = World::new(r#"{"version":1,"records":{}}"#, site_feeds_granted(false));
        world.approve("approval.grant", &connect, &page(SITE_BZZ));
        let admitted = world.accept_for(ops::IDENTITIES);
        assert!(admitted.is_some(), "numbered as the loop accepts it");
        let reported = world.approve(
            "approval.revoke",
            &revoke(SITE_BZZ, serde_json::json!("grant")),
            &Context::chrome(),
        );
        assert_eq!(owed_on_disk(&world), [SITE_BZZ]);
        if paid {
            world.send(reported);
            assert!(owed_on_disk(&world).is_empty(), "paid by the detach");
        }
        let text = world.deliver_to(2, ops::IDENTITIES, &grant_feeds, admitted);
        assert!(text.contains("result"), "paid {paid}: {text}");
        assert!(
            !world
                .engine
                .shared_mut()
                .keeper
                .store()
                .feed_granted_on_file(&key),
            "paid {paid}: in memory"
        );
        let feeds = durable_feeds(&world.io, &site_feeds_granted(false));
        assert!(!feeds.feed_granted_on_file(&key), "paid {paid}: on disk");
        world.approve("approval.grant", &connect, &page(SITE_BZZ));
        let (mut engine, _, _) = restart(&world, feeds);
        assert!(
            !engine.shared_mut().keeper.store().has_feed_grant(&key),
            "paid {paid}: no feed access after a restart"
        );
    }
}

/// Codex's fourth review, "progress": a feed store not known to be the
/// file's (a load that left it in place) takes no change but a revoke: B's
/// new identity and A's direct grant are refused, `storage`, and nothing is
/// written over the file, which holds A's entry. Read again before the
/// next change, the store is the file's, and B's identity is written
/// beside A's.
#[test]
fn fourth_a_an_unknown_feed_store_takes_no_change_but_a_revoke() {
    let a = JsString::from(SITE_BZZ);
    let b = "https://b.example";
    let mut world = World::new(r#"{"version":1,"records":{}}"#, FeedStore::empty());
    world.engine.shared_mut().keeper = Keeper::with_evidence(FeedStore::empty(), false);
    world.approve(
        "approval.grant",
        &grant(serde_json::json!({ "op": "connect" })),
        &page(b),
    );
    world.approve(
        "approval.grant",
        &grant(serde_json::json!({ "op": "connect" })),
        &page(SITE_BZZ),
    );
    let ensure_b = format!(
        r#"{{"op":"ensureAntWalletIdentity","key":{{"string":"{b}"}},"options":{{"object":[["activate",{{"boolean":true}}]]}}}}"#
    );
    let text = identities_op(&mut world, 1, &ensure_b, ops::Caller::Shell);
    assert!(text.contains(r#"["code",{"string":"storage"}]"#), "{text}");
    assert!(
        text.contains(fc_swarm_provider::machine::keeper::FEEDS_UNKNOWN),
        "{text}"
    );
    let grant_a = format!(r#"{{"op":"grantFeedAccess","key":{{"string":"{SITE_BZZ}"}}}}"#);
    let text = identities_op(&mut world, 2, &grant_a, ops::Caller::Shell);
    assert!(text.contains(r#"["code",{"string":"storage"}]"#), "{text}");
    assert!(
        world.io.feed_texts.is_empty(),
        "nothing written over the file"
    );
    // The file read again before the next change.
    world.io.reloads = Some(site_feeds());
    let text = identities_op(&mut world, 3, &ensure_b, ops::Caller::Shell);
    assert!(!text.contains("error_typed"), "{text}");
    let after = durable_feeds(&world.io, &FeedStore::empty());
    assert!(after.feed_granted_on_file(&a), "A's entry kept beside B's");
    assert!(after.has_identity_mode(&JsString::from(b)), "B's identity");
}

/// Codex's fourth review, finding 3: a mask never changes who owns a feed
/// grant. A feeds allow for A (connected, its identity active, its grant
/// off) writes the feed grant and the rule, and the process dies before
/// the commit. At the next start the debts can't be listed (an unrelated
/// B owes a revoke), so every site's feed access is withheld for now, and
/// whether A's bit is the one its own debt takes back can't be told: the
/// replay of A's journal waits (Codex's sixth review, finding 2), and so
/// does C's get. Once the debts are listed, B's revoke is made (the
/// control), the replay turns nothing on and finds the grant made: the
/// manifest keeps owning it though a mask hid it, and A's manifest dropping
/// feeds takes A's grant back.
#[cfg(unix)]
#[test]
fn fourth_3_a_mask_never_changes_who_owns_a_feed_grant() {
    use std::os::unix::fs::PermissionsExt;
    let a = JsString::from(SITE_BZZ);
    let b = JsString::from("https://b.example");
    let mut world = World::new(r#"{"version":1,"records":{}}"#, two_sites(false, true));
    world.approve(
        "approval.grant",
        &grant(serde_json::json!({ "op": "connect" })),
        &page(SITE_BZZ),
    );
    let token = consent_token(&mut world.engine, &mut world.io, FEEDS_MANIFEST);
    world.io.fail_saves_from = Some(world.io.manifest_saves.len() + 1);
    let admitted = world.accept();
    world.deliver(2, &decide_params(&token), admitted);
    let journal = world.io.manifest_saves.last().unwrap().clone();
    assert!(journal.contains(r#""pending""#));
    let feeds = durable_feeds(&world.io, &two_sites(false, true));
    assert!(feeds.feed_granted_on_file(&a), "written before the crash");
    let (ledger, owed) = world.shared();
    assert!(owed.owe_feed("https://b.example", ledger.seq()));
    let debts = world.dir.path().join(crate::grants::OWED_REVOKES_DIR);
    std::fs::set_permissions(&debts, std::fs::Permissions::from_mode(0o000)).unwrap();
    let mut grants = Grants::new();
    grants.configure(world.dir.path().to_owned(), vec![StoreKind::Swarm], 0);
    let refused = Arc::new(AtomicBool::new(false));
    let mut engine = engine_over(parts_of(&mut grants), &journal, feeds, &refused);
    let mut io = Fake {
        reads_saves: true,
        ..Fake::default()
    };
    engine.begin(&mut io, 0);
    assert!(
        !engine.shared_mut().keeper.store().has_feed_grant(&a),
        "withheld for now"
    );
    engine
        .op(
            &mut io,
            0,
            1,
            ops::MANIFEST,
            Some(&get_params("https://c.example")),
            ops::Caller::Shell,
        )
        .unwrap();
    let text = result_of(io.answer_of(1));
    assert!(
        text.contains(fc_swarm_provider::ops::identities::JOURNAL_WAITS),
        "{text}"
    );
    assert!(io.manifest_saves.is_empty(), "the journal waits");
    std::fs::set_permissions(&debts, std::fs::Permissions::from_mode(0o700)).unwrap();
    for _ in 0..8 {
        let Some(due) = engine.next_due() else {
            break;
        };
        engine.tick(&mut io, due).unwrap();
        if owed_in(world.dir.path()).is_empty() && !io.manifest_saves.is_empty() {
            break;
        }
    }
    assert!(owed_in(world.dir.path()).is_empty(), "B's paid");
    let saved: serde_json::Value = serde_json::from_str(io.manifest_saves.last().unwrap()).unwrap();
    assert!(saved.get("pending").is_none(), "replayed");
    assert!(
        saved["records"][SITE_BZZ]["managed"]
            .get("feedGrant")
            .is_some(),
        "still the manifest's: {saved}"
    );
    assert!(
        !engine.shared_mut().keeper.store().feed_granted_on_file(&b),
        "B's revoked"
    );
    assert!(
        engine.shared_mut().keeper.store().has_feed_grant(&a),
        "A's in effect again"
    );
    engine
        .op(
            &mut io,
            0,
            2,
            ops::MANIFEST,
            Some(&check_params()),
            ops::Caller::Shell,
        )
        .unwrap();
    let (fetch, _, _) = io.last();
    let reply = serde_json::json!({
        "status": 200,
        "body_base64": fc_swarm_provider::value::encode_base64(first_file(MANIFEST).as_bytes()),
    });
    engine
        .response(&mut io, 0, fetch, Ok(&reply.to_string()))
        .unwrap();
    assert!(
        !engine.shared_mut().keeper.store().feed_granted_on_file(&a),
        "taken back with the feeds capability"
    );
    assert!(!durable_feeds(&io, &two_sites(false, true)).feed_granted_on_file(&a));
}

/// The next start over `world`'s files, the manifest store's file holding
/// `manifests` (a journal a crash left, say): its engine, ticked until
/// nothing is due, and its I/O.
fn restart_over(world: &World, manifests: &str, feeds: FeedStore) -> (Engine, Fake) {
    let mut grants = Grants::new();
    grants.configure(world.dir.path().to_owned(), vec![StoreKind::Swarm], 0);
    let refused = Arc::new(AtomicBool::new(false));
    let mut engine = engine_over(parts_of(&mut grants), manifests, feeds, &refused);
    let mut io = Fake {
        reads_saves: true,
        ..Fake::default()
    };
    engine.begin(&mut io, 0);
    for _ in 0..8 {
        let Some(due) = engine.next_due() else {
            break;
        };
        engine.tick(&mut io, due).unwrap();
    }
    (engine, io)
}

/// Codex's fourth review, finding 4: a check of A, whose record owns its
/// connection, waits for its fetch; the page connects A again (after the
/// user's disconnect, or replacing the entry alone). The fetch finds no
/// manifest, and the check prunes A's record: its journal is saved, and
/// the process dies before the commit. The next start replays the
/// journal from the file over the permissions on disk: the connection the
/// page made after the check came stays, as the journal never named its
/// removal. The control, with no connect since, loses the connection the
/// record owned.
#[test]
fn fourth_4_a_prunes_journal_never_takes_a_later_connection_across_a_restart() {
    for (case, disconnect, reconnect) in [
        ("disconnect and reconnect", true, true),
        ("replacement", false, true),
        ("control", false, false),
    ] {
        let records = format!(r#"{{"version":1,"records":{{"{SITE_BZZ}":{MANAGED}}}}}"#);
        let mut world = World::new(&records, FeedStore::empty());
        let connect = grant(serde_json::json!({ "op": "connect" }));
        world.approve("approval.grant", &connect, &page(SITE_BZZ));
        let fetch = world.check_out(1);
        if disconnect {
            world.approve(
                "approval.revoke",
                &revoke(SITE_BZZ, serde_json::json!("grant")),
                &Context::chrome(),
            );
        }
        if reconnect {
            world.approve("approval.grant", &connect, &page(SITE_BZZ));
        }
        world.io.fail_saves_from = Some(world.io.manifest_saves.len() + 1);
        world.fetched(1, fetch, None);
        let journal = world.io.manifest_saves.last().unwrap().clone();
        assert!(journal.contains(r#""pending""#), "{case}: {journal}");
        assert_eq!(
            world.file().entry(SITE_BZZ).is_some(),
            reconnect,
            "{case}: before"
        );
        let (_engine, io) = restart_over(&world, &journal, FeedStore::empty());
        assert!(
            !io.manifest_saves.last().unwrap().contains(r#""pending""#),
            "{case}: replayed"
        );
        assert_eq!(
            reloaded(world.dir.path()).entry(SITE_BZZ).is_some(),
            reconnect,
            "{case}: after the restart"
        );
    }
}

/// `swarm-permissions.json` connecting `SITE_BZZ`, its publish rule on,
/// and `https://b.example`.
#[cfg(unix)]
fn a_and_b_permissions() -> String {
    let entry = |site: &str, publish: bool| {
        serde_json::json!({ "origin": site, "connectedAt": 1, "lastUsed": 1,
            "autoApprove": { "publish": publish, "feeds": false, "signing": false, "messaging": false, "storage": false } })
    };
    serde_json::to_string_pretty(&serde_json::json!({
        SITE_BZZ: entry(SITE_BZZ, true),
        "https://b.example": entry("https://b.example", false),
    }))
    .unwrap()
}

/// `dir` holding [`a_and_b_permissions`], and a world over it whose load
/// of them fails: the file can't be read, nor renamed aside (the
/// directory read-only meanwhile), so the store starts empty, not known to
/// be the file's. `keep`: the read keeps failing afterwards.
#[cfg(unix)]
fn over_unread_permissions(records: &str, keep: bool) -> World {
    use std::os::unix::fs::PermissionsExt;
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("swarm-permissions.json");
    std::fs::write(&file, a_and_b_permissions()).unwrap();
    std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o000)).unwrap();
    std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o555)).unwrap();
    let mut world = World::in_dir(dir, records, FeedStore::empty());
    assert!(world.memory().entry(SITE_BZZ).is_none(), "loaded empty");
    if !keep {
        std::fs::set_permissions(world.dir.path(), std::fs::Permissions::from_mode(0o755)).unwrap();
        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o600)).unwrap();
    }
    world
}

/// Codex's fourth review, finding 2: the Swarm permissions loaded without
/// knowing they are the file's (A and B on disk, the read and the rename
/// aside both failing). The user's manifest disconnect of A, with no
/// journal waiting, infers nothing from the empty store: while the file
/// still can't be read, it is refused, `storage`, and the file keeps both
/// sites; once it can, it is read again before the change, which
/// disconnects A and leaves B, on disk.
#[cfg(unix)]
#[test]
fn fourth_2_a_manifest_disconnect_infers_nothing_from_unread_permissions() {
    use std::os::unix::fs::PermissionsExt;
    let records = format!(r#"{{"version":1,"records":{{"{SITE_BZZ}":{MANAGED}}}}}"#);
    let disconnect = format!(r#"{{"op":"disconnect","origin":{{"string":"{SITE_BZZ}"}}}}"#);
    for readable in [false, true] {
        let mut world = over_unread_permissions(&records, !readable);
        let admitted = world.accept();
        let text = world.deliver(1, &disconnect, admitted);
        let file = world.dir.path().join("swarm-permissions.json");
        if !readable {
            assert!(text.contains(r#"["code",{"string":"storage"}]"#), "{text}");
            assert!(
                text.contains(fc_swarm_provider::ops::manifest::GRANTS_UNREAD),
                "{text}"
            );
            assert!(
                saved_record(&world.io, SITE_BZZ).is_some() || world.io.manifest_saves.is_empty()
            );
            std::fs::set_permissions(world.dir.path(), std::fs::Permissions::from_mode(0o755))
                .unwrap();
            std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o600)).unwrap();
            let on_disk = reloaded(world.dir.path());
            assert!(on_disk.entry(SITE_BZZ).is_some(), "A kept on disk");
            assert!(on_disk.flag(SITE_BZZ, SwarmFlag::Publish));
            assert!(on_disk.entry("https://b.example").is_some());
        } else {
            assert_eq!(text, r#"{"result_typed":{"boolean":true}}"#);
            let on_disk = reloaded(world.dir.path());
            assert!(on_disk.entry(SITE_BZZ).is_none(), "A disconnected on disk");
            assert!(on_disk.entry("https://b.example").is_some(), "B left");
        }
    }
}

/// Codex's fourth review, finding 2, a journal waiting: the permissions
/// loaded unread as above, A's disconnect's journal waiting. Once the file
/// can be read, the thread, idle, reads it again on its timer and
/// replays the journal: A disconnected, B left, on disk.
#[cfg(unix)]
#[test]
fn fourth_2_an_idle_thread_replays_once_the_permissions_read() {
    let journal = format!(
        r#"{{"version":1,"records":{{}},"pending":{{"origin":"{SITE_BZZ}","record":null,"operations":[{{"projection":"feedGrant","enabled":false}},{{"projection":"connection","enabled":false}}]}}}}"#
    );
    let mut world = over_unread_permissions(&journal, false);
    world.engine.begin(&mut world.io, 0);
    for _ in 0..4 {
        let Some(due) = world.engine.next_due() else {
            break;
        };
        world.engine.tick(&mut world.io, due).unwrap();
    }
    assert!(!world.journal_waits(), "replayed");
    let on_disk = reloaded(world.dir.path());
    assert!(on_disk.entry(SITE_BZZ).is_none(), "A disconnected on disk");
    assert!(on_disk.entry("https://b.example").is_some(), "B left");
}

/// Codex's fourth review, "no next turn": 257 owed revokes, each of a site
/// whose grant is on, no journal, every file writable. A turn makes its
/// share (256, in one write) and pays them; the last isn't left owed and
/// withheld with nothing due: the next turn, planned though nothing else
/// is, makes and pays it, the thread idle.
#[test]
fn fourth_a_a_full_turn_of_owed_revokes_plans_the_next() {
    let sites: Vec<String> = (0..257).map(|n| format!("https://s{n}.example")).collect();
    let entries: Vec<String> = sites
        .iter()
        .map(|key| {
            format!(
                r#""{key}":{{"activeIdentityId":"bee-wallet","identities":{{"bee-wallet":{{"id":"bee-wallet","mode":"bee-wallet","publisherKeyIndex":null,"walletIndex":null,"label":"Bee","createdAt":1,"lastUsedAt":null}}}},"feedGranted":true,"grantedAt":1,"feeds":{{}}}}"#
            )
        })
        .collect();
    let text = format!(
        r#"{{"version":2,"nextPublisherKeyIndex":0,"origins":{{{}}}}}"#,
        entries.join(",")
    );
    let feeds = || FeedStore::load(Some(text.as_bytes()), 0, |_| false).store;
    let world = World::new(r#"{"version":1,"records":{}}"#, FeedStore::empty());
    let (ledger, owed) = world.shared();
    for site in &sites {
        assert!(owed.owe_feed(site, ledger.seq()));
    }
    let (mut engine, mut io, _grants) = restart(&world, feeds());
    assert_eq!(
        owed_in(world.dir.path()).len(),
        1,
        "a turn's share made and paid"
    );
    let due = engine.next_due().expect("the next turn planned");
    engine.tick(&mut io, due).unwrap();
    assert!(owed_in(world.dir.path()).is_empty(), "the last paid too");
    let after = durable_feeds(&io, &feeds());
    for site in &sites {
        assert!(
            !after.feed_granted_on_file(&JsString::from(site.as_str())),
            "{site}"
        );
    }
}

/// Codex's fourth review, durability: a write of the loop's whose flush
/// fails leaves the Swarm grants' file behind memory, and when no detach
/// follows (main's own rule off, which reports none) the loop still tells
/// the swarm thread, which plans the file's write again and makes it once
/// a flush succeeds.
#[test]
fn fourth_a_a_loop_write_left_behind_wakes_the_thread() {
    let mut world = World::new(r#"{"version":1,"records":{}}"#, FeedStore::empty());
    let site = page(SITE_BZZ);
    world.approve(
        "approval.grant",
        &grant(serde_json::json!({ "op": "connect" })),
        &site,
    );
    world.approve(
        "approval.grant",
        &grant(serde_json::json!({ "op": "flag", "flag": "publish" })),
        &site,
    );
    crate::grants::FLUSH_FAILS.set(true);
    let out = loop_request(
        &world.vault,
        "approval.revoke",
        &revoke(SITE_BZZ, serde_json::json!({ "flag": "publish" })),
        &Context::shell(),
    );
    crate::grants::FLUSH_FAILS.set(false);
    assert!(
        !out.iter().any(|out| matches!(out, Out::SwarmChange(_))),
        "no detach"
    );
    assert!(
        out.iter().any(|out| matches!(out, Out::SwarmSettle)),
        "told"
    );
    let file = || world.vault.lock().unwrap().swarm_grants().1.unwrap();
    assert!(file().behind());
    world.engine.grants_behind(&mut world.io, 0).unwrap();
    let due = world.engine.next_due().expect("its write planned");
    world.engine.tick(&mut world.io, due).unwrap();
    assert!(!file().behind(), "written and flushed");
    assert!(!reloaded(world.dir.path()).flag(SITE_BZZ, SwarmFlag::Publish));
}

/// Codex's fourth review, durability: a feeds allow whose feed write lands
/// but isn't flushed doesn't commit (the manifest store saves only once
/// what it made is on disk): its journal waits, and commits once a flush
/// succeeds.
#[test]
fn fourth_a_a_manifest_commit_waits_for_the_feed_stores_flush() {
    let key = JsString::from(SITE_BZZ);
    let mut world = World::new(r#"{"version":1,"records":{}}"#, site_feeds_granted(false));
    world.approve(
        "approval.grant",
        &grant(serde_json::json!({ "op": "connect" })),
        &page(SITE_BZZ),
    );
    let token = consent_token(&mut world.engine, &mut world.io, FEEDS_MANIFEST);
    world.io.feeds_not_durable = true;
    let admitted = world.accept();
    let text = world.deliver(2, &decide_params(&token), admitted);
    assert!(text.contains("error_typed"), "{text}");
    assert!(world.journal_waits(), "not committed");
    world.io.feeds_not_durable = false;
    for _ in 0..4 {
        let Some(due) = world.engine.next_due() else {
            break;
        };
        world.engine.tick(&mut world.io, due).unwrap();
    }
    assert!(!world.journal_waits(), "committed once flushed");
    assert!(
        world
            .engine
            .shared_mut()
            .keeper
            .store()
            .has_feed_grant(&key)
    );
}

/// Codex's fourth review, durability: the chrome's feed revoke whose write
/// fails stands all the same: owed durably, the site's feed access
/// withheld at once, and the revoke written once writes work.
#[test]
fn fourth_a_a_feed_revoke_whose_write_fails_stands() {
    let key = JsString::from(SITE_BZZ);
    let mut world = World::new(r#"{"version":1,"records":{}}"#, site_feeds());
    world.approve(
        "approval.grant",
        &grant(serde_json::json!({ "op": "connect" })),
        &page(SITE_BZZ),
    );
    world.io.fail_feeds = true;
    let revoke_feeds =
        format!(r#"{{"op":"revoke-feed-access","origin":{{"string":"{SITE_BZZ}"}}}}"#);
    let text = identities_op(&mut world, 1, &revoke_feeds, ops::Caller::Chrome);
    assert_eq!(text, r#"{"result_typed":{"boolean":true}}"#);
    assert!(
        !world
            .engine
            .shared_mut()
            .keeper
            .store()
            .has_feed_grant(&key),
        "withheld"
    );
    assert_eq!(owed_on_disk(&world), [SITE_BZZ], "owed");
    world.io.fail_feeds = false;
    let due = world.engine.next_due().expect("tried again");
    world.engine.tick(&mut world.io, due).unwrap();
    assert!(owed_on_disk(&world).is_empty(), "paid");
    assert!(!durable_feeds(&world.io, &site_feeds()).feed_granted_on_file(&key));
}

/// Codex's fourth review, the matrix's first row: the loop numbers the
/// requests that can turn access on (`swarm.manifest`, `swarm.identities`)
/// and none other; and a number is given back wherever its request ends,
/// refused before it runs or answered, so no narrowing is kept for a
/// request that is gone.
#[test]
fn fourth_a_every_admission_is_given_back() {
    let mut world = World::new(r#"{"version":1,"records":{}}"#, site_feeds_granted(false));
    let (ledger, _) = world.shared();
    let numbers = [
        world.accept_for(ops::MANIFEST).unwrap(),
        world.accept_for(ops::IDENTITIES).unwrap(),
    ];
    assert!(numbers[1] > numbers[0], "each its own, in order");
    assert!(world.accept_for("swarm.feeds").is_none());
    for admitted in numbers {
        ledger.release(admitted);
    }
    assert_eq!(ledger.admissions(), 0);
    // Refused before it runs: params that don't parse.
    let admitted = world.accept_for(ops::MANIFEST);
    world
        .engine
        .op_numbered(
            &mut world.io,
            0,
            1,
            ops::MANIFEST,
            Some("not json"),
            ops::Caller::Shell,
            admitted,
        )
        .unwrap();
    assert!(matches!(world.io.answer_of(1), Answer::Error(_)));
    assert_eq!(ledger.admissions(), 0, "given back on refusal");
    // Answered: a get, and a direct grant.
    let admitted = world.accept_for(ops::MANIFEST);
    world.deliver(2, &get_params(SITE_BZZ), admitted);
    assert_eq!(ledger.admissions(), 0, "given back once answered");
    world.approve(
        "approval.grant",
        &grant(serde_json::json!({ "op": "connect" })),
        &page(SITE_BZZ),
    );
    let grant_feeds = format!(r#"{{"op":"grantFeedAccess","key":{{"string":"{SITE_BZZ}"}}}}"#);
    let admitted = world.accept_for(ops::IDENTITIES);
    world.deliver_to(3, ops::IDENTITIES, &grant_feeds, admitted);
    assert_eq!(ledger.admissions(), 0);
}

/// Codex's fourth review, the matrix's third row: the user's manifest
/// disconnect owes the feed revoke before its transaction, while the feed
/// store isn't known to be the file's: its transaction's save failing, the
/// debt it recorded first stands, and the next healthy start revokes the
/// old grant.
#[test]
fn fourth_a_a_manifest_disconnect_owes_before_its_transaction() {
    let key = JsString::from(SITE_BZZ);
    let mut world = World::new(r#"{"version":1,"records":{}}"#, FeedStore::empty());
    world.engine.shared_mut().keeper = Keeper::with_evidence(FeedStore::empty(), false);
    world.approve(
        "approval.grant",
        &grant(serde_json::json!({ "op": "connect" })),
        &page(SITE_BZZ),
    );
    world.io.fail_saves_from = Some(world.io.manifest_saves.len());
    let disconnect = format!(r#"{{"op":"disconnect","origin":{{"string":"{SITE_BZZ}"}}}}"#);
    let admitted = world.accept();
    let text = world.deliver(1, &disconnect, admitted);
    assert!(text.contains("ENOSPC"), "{text}");
    assert_eq!(
        owed_on_disk(&world),
        [SITE_BZZ],
        "owed before its transaction"
    );
    let (mut engine, io, _) = restart(&world, site_feeds());
    assert!(
        !durable_feeds(&io, &site_feeds()).feed_granted_on_file(&key),
        "revoked"
    );
    assert!(!engine.shared_mut().keeper.store().has_feed_grant(&key));
}

/// Codex's fourth review, the matrix's sixth row: a manifest's own removal
/// of a feed grant the feed store can't take (a hand-made file in a
/// shorter form, which no write fits) is owed, not dropped: A's feeds
/// manifest drops feeds, its grant can't be written off, so it is owed
/// durably and withheld at once.
#[test]
fn fourth_a_a_manifest_removal_the_feed_store_refuses_is_owed() {
    let key = JsString::from(SITE_BZZ);
    let mut world = World::new(r#"{"version":1,"records":{}}"#, site_feeds_granted(false));
    world.approve(
        "approval.grant",
        &grant(serde_json::json!({ "op": "connect" })),
        &page(SITE_BZZ),
    );
    let token = consent_token(&mut world.engine, &mut world.io, FEEDS_MANIFEST);
    let admitted = world.accept();
    world.deliver(2, &decide_params(&token), admitted);
    assert!(
        world
            .engine
            .shared_mut()
            .keeper
            .store()
            .has_feed_grant(&key)
    );
    world.engine.shared_mut().keeper = Keeper::new(compact_feeds_past_the_room());
    let fetch = world.check_out(3);
    world.fetched(3, fetch, Some(MANIFEST));
    assert_eq!(owed_on_disk(&world), [SITE_BZZ], "owed");
    assert!(
        !world
            .engine
            .shared_mut()
            .keeper
            .store()
            .has_feed_grant(&key),
        "withheld"
    );
}

/// Codex's fourth review, on the third's finding 6: after a partial feeds
/// allow (its feed grant made, its rule past the permission file's bound),
/// the record still owns the feed grant though no longer acknowledging
/// feeds: the user's switch to individual permissions for feeds releases
/// it, as for an acknowledged capability, rather than answer false.
#[test]
fn fourth_a_use_individual_releases_a_partial_allow() {
    let key = JsString::from(SITE_BZZ);
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(
        dir.path().join("swarm-permissions.json"),
        permissions_at_the_bound(),
    )
    .unwrap();
    let mut world = World::in_dir(
        dir,
        r#"{"version":1,"records":{}}"#,
        site_feeds_granted(false),
    );
    for flag in ["feeds", "publish"] {
        let changes = world.approve(
            "approval.revoke",
            &revoke(SITE_BZZ, serde_json::json!({ "flag": flag })),
            &Context::chrome(),
        );
        world.send(changes);
    }
    let token = consent_token(&mut world.engine, &mut world.io, FEEDS_MANIFEST);
    let text = world.manifest_op(2, &decide_params(&token), ops::Caller::Shell);
    assert!(text.contains("store_full"), "{text}");
    assert!(
        world
            .engine
            .shared_mut()
            .keeper
            .store()
            .has_feed_grant(&key)
    );
    let individual = format!(
        r#"{{"op":"use-individual","origin":{{"string":"{SITE_BZZ}"}},"capability":{{"string":"feeds"}}}}"#
    );
    let text = world.manifest_op(3, &individual, ops::Caller::Shell);
    assert_eq!(text, r#"{"result_typed":{"boolean":true}}"#);
    assert!(
        !world
            .engine
            .shared_mut()
            .keeper
            .store()
            .feed_granted_on_file(&key),
        "released"
    );
    let saved: serde_json::Value =
        serde_json::from_str(world.io.manifest_saves.last().unwrap()).unwrap();
    assert!(
        saved["records"][SITE_BZZ]["managed"]
            .get("feedGrant")
            .is_none(),
        "{saved}"
    );
}

/// Found by the D17 exploration (seed 5040): main's direct feed grant for
/// B, accepted before the user's disconnect of B, runs after the
/// disconnect's detach, whose commit failed and left B's journal waiting.
/// The grant replays that journal first, in the detach's order; then its
/// own grant is checked in its own order, before the disconnect, which
/// wins: the grant stays off.
#[test]
fn explored_a_replay_never_lends_its_order_to_the_change_that_ran_it() {
    let b = "https://b.example";
    let key = JsString::from(b);
    let mut world = World::new(r#"{"version":1,"records":{}}"#, two_sites(false, false));
    world.approve(
        "approval.grant",
        &grant(serde_json::json!({ "op": "connect" })),
        &page(b),
    );
    let admitted = world.accept_for(ops::IDENTITIES);
    let reported = world.approve(
        "approval.revoke",
        &revoke(b, serde_json::json!("grant")),
        &Context::chrome(),
    );
    world.io.fail_saves_from = Some(world.io.manifest_saves.len() + 1);
    world.send(reported);
    world.io.fail_saves_from = None;
    assert!(world.journal_waits(), "the detach's journal waits");
    let grant_b = format!(r#"{{"op":"grantFeedAccess","key":{{"string":"{b}"}}}}"#);
    let text = world.deliver_to(2, ops::IDENTITIES, &grant_b, admitted);
    assert!(text.contains("result"), "{text}");
    assert!(!world.journal_waits(), "replayed");
    assert!(
        !world
            .engine
            .shared_mut()
            .keeper
            .store()
            .feed_granted_on_file(&key),
        "off"
    );
}

// --- Codex's fifth review of #704 (a3022cd) -----------------------------------

/// Whether the loop answered `out` without an error.
fn loop_ok(out: &[Out]) -> bool {
    out.iter().all(|out| match out {
        Out::Send(payload) => serde_json::from_slice::<serde_json::Value>(payload)
            .map_or(true, |sent| sent.get("error").is_none()),
        _ => true,
    })
}

/// Codex's fifth review, finding 1: a check of A, whose record owns its
/// connection, prunes it; the page's connect of A lands just as the prune's
/// journal is published, and the process dies before the commit. Either
/// the connect is refused, or it succeeds and survives the replay of the
/// journal from the file: here it lands before the publication, so the
/// journal names no removal of it.
#[test]
fn fifth_1_a_connect_at_journal_publication_survives_a_restart() {
    let records = format!(r#"{{"version":1,"records":{{"{SITE_BZZ}":{MANAGED}}}}}"#);
    let mut world = World::new(&records, FeedStore::empty());
    world.approve(
        "approval.grant",
        &grant(serde_json::json!({ "op": "connect" })),
        &page(SITE_BZZ),
    );
    let fetch = world.check_out(1);
    let vault = Arc::clone(&world.vault);
    let landed = Arc::new(Mutex::new(None));
    let slot = Arc::clone(&landed);
    world.engine.shared_mut().before_publish = Some(Box::new(move || {
        let out = loop_request(
            &vault,
            "approval.grant",
            &grant(serde_json::json!({ "op": "connect" })),
            &page(SITE_BZZ),
        );
        *slot.lock().unwrap() = Some(loop_ok(&out));
    }));
    world.io.fail_saves_from = Some(world.io.manifest_saves.len() + 1);
    world.fetched(1, fetch, None);
    let journal = world.io.manifest_saves.last().unwrap().clone();
    assert!(journal.contains(r#""pending""#), "{journal}");
    let connected = landed
        .lock()
        .unwrap()
        .expect("the connect ran at the publication");
    let (_engine, io) = restart_over(&world, &journal, FeedStore::empty());
    assert!(
        !io.manifest_saves.last().unwrap().contains(r#""pending""#),
        "replayed"
    );
    assert_eq!(
        reloaded(world.dir.path()).entry(SITE_BZZ).is_some(),
        connected,
        "a connect that succeeded survives the replay"
    );
    assert!(connected, "it landed before the journal was published");
}

/// Codex's fifth review, finding 2: the chrome's feed revoke and main's
/// feed grant of A, both accepted by the loop before the thread runs
/// either, run in the loop's order: the grant last stands (in memory, on
/// disk, after a restart), the revoke last stands, and a revoke made
/// before the grant was accepted leaves the grant standing too.
#[test]
fn fifth_2_two_direct_requests_keep_the_loops_order() {
    let key = JsString::from(SITE_BZZ);
    let revoke_a = format!(r#"{{"op":"revoke-feed-access","origin":{{"string":"{SITE_BZZ}"}}}}"#);
    let grant_a = format!(r#"{{"op":"grantFeedAccess","key":{{"string":"{SITE_BZZ}"}}}}"#);
    for (case, granted) in [
        ("revoke, grant", true),
        ("grant, revoke", false),
        ("revoke done, grant", true),
        ("revoke owed, grant", true),
    ] {
        let mut world = World::new(r#"{"version":1,"records":{}}"#, site_feeds());
        world.approve(
            "approval.grant",
            &grant(serde_json::json!({ "op": "connect" })),
            &page(SITE_BZZ),
        );
        match case {
            "revoke, grant" => {
                let r = world.accept_for(ops::IDENTITIES);
                let g = world.accept_for(ops::IDENTITIES);
                world.deliver_as(1, ops::IDENTITIES, &revoke_a, r, ops::Caller::Chrome);
                world.deliver_as(2, ops::IDENTITIES, &grant_a, g, ops::Caller::Shell);
            }
            "grant, revoke" => {
                let g = world.accept_for(ops::IDENTITIES);
                let r = world.accept_for(ops::IDENTITIES);
                world.deliver_as(1, ops::IDENTITIES, &grant_a, g, ops::Caller::Shell);
                world.deliver_as(2, ops::IDENTITIES, &revoke_a, r, ops::Caller::Chrome);
            }
            // The revoke's write fails: it is owed at its own number, which
            // the grant accepted after it pays.
            "revoke owed, grant" => {
                let r = world.accept_for(ops::IDENTITIES);
                let g = world.accept_for(ops::IDENTITIES);
                world.io.fail_feeds = true;
                let text = world.deliver_as(1, ops::IDENTITIES, &revoke_a, r, ops::Caller::Chrome);
                world.io.fail_feeds = false;
                assert_eq!(text, r#"{"result_typed":{"boolean":true}}"#, "{case}");
                world.deliver_as(2, ops::IDENTITIES, &grant_a, g, ops::Caller::Shell);
            }
            _ => {
                let r = world.accept_for(ops::IDENTITIES);
                world.deliver_as(1, ops::IDENTITIES, &revoke_a, r, ops::Caller::Chrome);
                let g = world.accept_for(ops::IDENTITIES);
                world.deliver_as(2, ops::IDENTITIES, &grant_a, g, ops::Caller::Shell);
            }
        }
        assert_eq!(
            world
                .engine
                .shared_mut()
                .keeper
                .store()
                .has_feed_grant(&key),
            granted,
            "{case}"
        );
        let feeds = durable_feeds(&world.io, &site_feeds());
        assert_eq!(feeds.feed_granted_on_file(&key), granted, "{case}: on disk");
        let (mut engine, _, _) = restart(&world, feeds);
        assert_eq!(
            engine.shared_mut().keeper.store().has_feed_grant(&key),
            granted,
            "{case}: restarted"
        );
    }
}

/// Codex's fifth review, finding 3: while the permissions can't be read, a
/// check of A whose manifest is gone is refused, and A's record keeps
/// every owner it had; once they read, the same check prunes A in the
/// same process, its connection and rule going with it, in the file.
#[cfg(unix)]
#[test]
fn fifth_3_a_refused_prune_keeps_its_owners_and_prunes_in_place() {
    use std::os::unix::fs::PermissionsExt;
    let records = format!(r#"{{"version":1,"records":{{"{SITE_BZZ}":{MANAGED}}}}}"#);
    let mut world = over_unread_permissions(&records, true);
    let fetch = world.check_out(1);
    world.fetched(1, fetch, None);
    world
        .engine
        .op(
            &mut world.io,
            0,
            2,
            ops::MANIFEST,
            Some(&get_params(SITE_BZZ)),
            ops::Caller::Shell,
        )
        .unwrap();
    let record = result_of(world.io.answer_of(2));
    assert!(
        record.contains("autoApprove.publish") && record.contains("connection"),
        "owners kept: {record}"
    );
    let file = world.dir.path().join("swarm-permissions.json");
    std::fs::set_permissions(world.dir.path(), std::fs::Permissions::from_mode(0o755)).unwrap();
    std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o600)).unwrap();
    let fetch = world.check_out(3);
    let text = world.fetched(3, fetch, None);
    assert!(text.contains(r#"["pruned",{"boolean":true}]"#), "{text}");
    let on_disk = reloaded(world.dir.path());
    assert!(on_disk.entry(SITE_BZZ).is_none(), "its connection gone");
    assert!(on_disk.entry("https://b.example").is_some(), "B left");
}

/// Codex's fifth review, finding 4: a feeds allow never takes ownership of
/// a grant the manifest didn't make. A's own grant, on but withheld while
/// the debts can't be listed: whose it is can't be told then (Codex's
/// sixth review, finding 1), so the allow is refused, `storage`, saving
/// nothing; once listed (the debt another site's), the allow leaves it
/// A's, so dropping feeds later leaves it on. A feed store not known: the
/// allow is refused before its journal and saves nothing; once read, it
/// makes the grant, which dropping feeds takes back. The control: a grant
/// the manifest made goes when feeds go.
#[cfg(unix)]
#[test]
fn fifth_4_an_allow_never_owns_what_it_didnt_make() {
    use std::os::unix::fs::PermissionsExt;
    let key = JsString::from(SITE_BZZ);
    for case in ["own grant, debts unlisted", "store unknown", "control"] {
        let dir = tempfile::tempdir().unwrap();
        let debts = dir.path().join(crate::grants::OWED_REVOKES_DIR);
        let own = case == "own grant, debts unlisted";
        if own {
            malformed_debt(dir.path(), "https://other.example");
            std::fs::set_permissions(&debts, std::fs::Permissions::from_mode(0o000)).unwrap();
        }
        let mut world = World::in_dir(
            dir,
            r#"{"version":1,"records":{}}"#,
            site_feeds_granted(own),
        );
        if case == "store unknown" {
            world.engine.shared_mut().keeper = Keeper::with_evidence(FeedStore::empty(), false);
        }
        world.approve(
            "approval.grant",
            &grant(serde_json::json!({ "op": "connect" })),
            &page(SITE_BZZ),
        );
        let token = consent_token(&mut world.engine, &mut world.io, FEEDS_MANIFEST);
        let saves = world.io.manifest_saves.len();
        let admitted = world.accept();
        let text = world.deliver(2, &decide_params(&token), admitted);
        if case == "control" {
            assert!(!text.contains("error_typed"), "{case}: {text}");
        } else {
            let why = if own {
                fc_swarm_provider::ops::DEBT_WAITS
            } else {
                fc_swarm_provider::machine::keeper::FEEDS_UNKNOWN
            };
            assert!(
                text.contains(r#"["code",{"string":"storage"}]"#) && text.contains(why),
                "{case}: {text}"
            );
            assert_eq!(
                world.io.manifest_saves.len(),
                saves,
                "{case}: refused before its journal"
            );
            if own {
                std::fs::set_permissions(&debts, std::fs::Permissions::from_mode(0o700)).unwrap();
                while let Some(due) = world.engine.next_due() {
                    world.engine.tick(&mut world.io, due).unwrap();
                    if world
                        .engine
                        .shared_mut()
                        .keeper
                        .store()
                        .has_feed_grant(&key)
                    {
                        break;
                    }
                }
            } else {
                world.io.reloads = Some(site_feeds_granted(false));
            }
            let token = consent_token(&mut world.engine, &mut world.io, FEEDS_MANIFEST);
            let admitted = world.accept();
            let text = world.deliver(3, &decide_params(&token), admitted);
            assert!(!text.contains("error_typed"), "{case}: {text}");
            let owns = saved_record(&world.io, SITE_BZZ)
                .is_some_and(|record| record.contains(r#""feedGrant""#));
            assert_eq!(owns, !own, "{case}: owns what it made");
        }
        assert!(
            world
                .engine
                .shared_mut()
                .keeper
                .store()
                .has_feed_grant(&key),
            "{case}: on"
        );
        let fetch = world.check_out(4);
        world.fetched(4, fetch, Some(MANIFEST));
        assert_eq!(
            world
                .engine
                .shared_mut()
                .keeper
                .store()
                .feed_granted_on_file(&key),
            own,
            "{case}: after feeds are dropped"
        );
    }
}

/// Codex's fifth review, finding 4, at a first run: an allow of a publish
/// manifest waits in the mailbox while the page replaces A's entry (after
/// which no enable of the decision's stands on it), and the page turns the
/// publish rule on itself just as the allow's journal is published. The
/// allow's rule enable is left undone at its first run, so the record lets
/// it go, whatever the store holds: it never owns the rule the user turned
/// on, and a manifest that drops publish leaves that rule on.
#[test]
fn fifth_4_a_first_runs_undone_enable_never_owns_the_users_rule() {
    let mut world = World::new(r#"{"version":1,"records":{}}"#, FeedStore::empty());
    let connect = grant(serde_json::json!({ "op": "connect" }));
    world.approve("approval.grant", &connect, &page(SITE_BZZ));
    let token = consent_token(&mut world.engine, &mut world.io, MANIFEST);
    let admitted = world.accept();
    world.approve("approval.grant", &connect, &page(SITE_BZZ));
    let vault = Arc::clone(&world.vault);
    let landed = Arc::new(Mutex::new(None));
    let slot = Arc::clone(&landed);
    world.engine.shared_mut().before_publish = Some(Box::new(move || {
        let out = loop_request(
            &vault,
            "approval.grant",
            &grant(serde_json::json!({ "op": "flag", "flag": "publish" })),
            &page(SITE_BZZ),
        );
        *slot.lock().unwrap() = Some(loop_ok(&out));
    }));
    let text = world.deliver(2, &decide_params(&token), admitted);
    assert!(!text.contains("error_typed"), "{text}");
    assert_eq!(*landed.lock().unwrap(), Some(true), "the page's rule on");
    let record = saved_record(&world.io, SITE_BZZ).unwrap_or_default();
    assert!(
        !record.contains(r#""autoApprove.publish""#),
        "the record owns no rule it didn't make: {record}"
    );
    let fetch = world.check_out(3);
    world.fetched(3, fetch, Some(FEEDS_MANIFEST));
    assert!(
        world.file().flag(SITE_BZZ, SwarmFlag::Publish),
        "the user's rule left when publish goes"
    );
}

/// Codex's fifth review, finding 5: debts that couldn't be listed at the
/// start, listed again while A's (its grant on, in a feed store no write
/// fits) can't be paid: A, withheld as every site was, stays withheld by
/// its debt, the mask naming it.
#[cfg(unix)]
#[test]
fn fifth_5_a_debt_read_again_is_in_the_mask() {
    use std::os::unix::fs::PermissionsExt;
    let key = JsString::from(SITE_BZZ);
    let world = World::new(r#"{"version":1,"records":{}}"#, FeedStore::empty());
    let (ledger, owed) = world.shared();
    assert!(owed.owe_feed(SITE_BZZ, ledger.seq()));
    let debts = world.dir.path().join(crate::grants::OWED_REVOKES_DIR);
    std::fs::set_permissions(&debts, std::fs::Permissions::from_mode(0o000)).unwrap();
    let mut grants = Grants::new();
    grants.configure(world.dir.path().to_owned(), vec![StoreKind::Swarm], 0);
    let (mut engine, mut io) = started(&mut grants, compact_feeds_past_the_room(), true, true);
    assert!(
        !engine.shared_mut().keeper.store().has_feed_grant(&key),
        "withheld, all"
    );
    std::fs::set_permissions(&debts, std::fs::Permissions::from_mode(0o700)).unwrap();
    let due = engine.next_due().expect("listed again");
    engine.tick(&mut io, due).unwrap();
    assert!(
        engine
            .shared_mut()
            .keeper
            .store()
            .feed_granted_on_file(&key),
        "no write fits"
    );
    assert!(
        !engine.shared_mut().keeper.store().has_feed_grant(&key),
        "withheld by its debt"
    );
}

/// Codex's fifth review, finding 6: a debt read from disk came before
/// anything this process numbers. After a restart with A's debt
/// outstanding (its revoke's write failing at the start), and no user
/// change since, main's direct grant pays it and is made; so is a feeds
/// allow's grant, the feed store read only as the decision runs.
#[test]
fn fifth_6_a_debt_from_disk_is_older_than_the_first_request() {
    let key = JsString::from(SITE_BZZ);
    for by in ["direct", "consent"] {
        let mut world = World::new(r#"{"version":1,"records":{}}"#, site_feeds());
        let connect = grant(serde_json::json!({ "op": "connect" }));
        world.approve("approval.grant", &connect, &page(SITE_BZZ));
        world.approve(
            "approval.revoke",
            &revoke(SITE_BZZ, serde_json::json!("grant")),
            &Context::chrome(),
        );
        world.approve("approval.grant", &connect, &page(SITE_BZZ));
        assert_eq!(owed_on_disk(&world), [SITE_BZZ]);
        let mut grants = Grants::new();
        grants.configure(world.dir.path().to_owned(), vec![StoreKind::Swarm], 0);
        let refused = Arc::new(AtomicBool::new(false));
        let parts = parts_of(&mut grants);
        let ledger = parts.2.0.clone();
        let mut engine = engine_over(
            parts,
            r#"{"version":1,"records":{}}"#,
            site_feeds(),
            &refused,
        );
        let mut io = Fake::default();
        if by == "direct" {
            io.fail_feeds = true;
        } else {
            engine.shared_mut().keeper = Keeper::with_evidence(FeedStore::empty(), false);
        }
        engine.begin(&mut io, 0);
        io.fail_feeds = false;
        assert_eq!(owed_in(world.dir.path()), [SITE_BZZ], "{by}: still owed");
        if by == "direct" {
            let grant_a = format!(r#"{{"op":"grantFeedAccess","key":{{"string":"{SITE_BZZ}"}}}}"#);
            let admitted = crate::swarm::thread::admission(&ledger, ops::IDENTITIES);
            engine
                .op_numbered(
                    &mut io,
                    0,
                    1,
                    ops::IDENTITIES,
                    Some(&grant_a),
                    ops::Caller::Shell,
                    admitted,
                )
                .unwrap();
            let text = result_of(io.answer_of(1));
            assert!(!text.contains("error_typed"), "{by}: {text}");
        } else {
            let token = consent_token(&mut engine, &mut io, FEEDS_MANIFEST);
            io.reloads = Some(site_feeds());
            let admitted = crate::swarm::thread::admission(&ledger, ops::MANIFEST);
            engine
                .op_numbered(
                    &mut io,
                    0,
                    2,
                    ops::MANIFEST,
                    Some(&decide_params(&token)),
                    ops::Caller::Shell,
                    admitted,
                )
                .unwrap();
            let text = result_of(io.answer_of(2));
            assert!(!text.contains("error_typed"), "{by}: {text}");
        }
        assert!(
            engine.shared_mut().keeper.store().has_feed_grant(&key),
            "{by}: made"
        );
        assert!(owed_in(world.dir.path()).is_empty(), "{by}: paid");
    }
}

/// Codex's fifth review, finding 7: the permissions loaded unread (A and B
/// on disk). The page's connect of C, the first change: while the file
/// can't be read it is refused, `storage`, and nothing is written over it;
/// once it can, it is read again first, and C is written beside A and B.
#[cfg(unix)]
#[test]
fn fifth_7_a_loop_connect_never_writes_over_unread_permissions() {
    use std::os::unix::fs::PermissionsExt;
    let c = "https://c.example";
    for readable in [false, true] {
        let world = over_unread_permissions(r#"{"version":1,"records":{}}"#, !readable);
        let out = loop_request(
            &world.vault,
            "approval.grant",
            &grant(serde_json::json!({ "op": "connect" })),
            &page(c),
        );
        assert_eq!(loop_ok(&out), readable, "readable {readable}");
        if !readable {
            let file = world.dir.path().join("swarm-permissions.json");
            std::fs::set_permissions(world.dir.path(), std::fs::Permissions::from_mode(0o755))
                .unwrap();
            std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o600)).unwrap();
        }
        let on_disk = reloaded(world.dir.path());
        assert!(on_disk.entry(SITE_BZZ).is_some(), "readable {readable}: A");
        assert!(
            on_disk.entry("https://b.example").is_some(),
            "readable {readable}: B"
        );
        assert_eq!(
            on_disk.entry(c).is_some(),
            readable,
            "readable {readable}: C"
        );
    }
}

// --- Codex's sixth review of #704 (4abe6fb) -----------------------------------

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

/// Site `site`'s record in the manifest store's text `saved`, parsed:
/// `Null` where it has none.
fn record_in(saved: &str, site: &str) -> serde_json::Value {
    let file: serde_json::Value = serde_json::from_str(saved).unwrap();
    file["records"][site].clone()
}

/// Codex's sixth review, finding 1: A's grant on, its feed access withheld
/// while the debts can't be listed at the start. `own`: the bit is the one
/// A's disconnect still takes back (A connected again since, its debt
/// durable); else B owes the debt and A's grant is A's own. Either way the
/// feeds allow can't tell which, so it is refused, `storage`, owning and
/// acknowledging nothing. Once listed, A's own debt is paid (its bit off)
/// or B's (A's left); the next check asks again, and the allow makes A's
/// grant (the manifest's) or leaves it (A's own). Each survives a restart,
/// and a manifest dropping feeds takes back only the one it made.
#[cfg(unix)]
#[test]
fn sixth_1_an_allow_over_unlisted_debts_waits_to_tell_whose_the_grant_is() {
    use std::os::unix::fs::PermissionsExt;
    let key = JsString::from(SITE_BZZ);
    let connect = grant(serde_json::json!({ "op": "connect" }));
    for own in [true, false] {
        let feeds = two_sites(true, true);
        let mut world = World::new(r#"{"version":1,"records":{}}"#, feeds.clone());
        world.approve("approval.grant", &connect, &page(SITE_BZZ));
        let debtor = if own {
            world.approve(
                "approval.revoke",
                &revoke(SITE_BZZ, serde_json::json!("grant")),
                &Context::chrome(),
            );
            world.approve("approval.grant", &connect, &page(SITE_BZZ));
            SITE_BZZ
        } else {
            let (ledger, owed) = world.shared();
            assert!(owed.owe_feed("https://b.example", ledger.seq()));
            "https://b.example"
        };
        assert_eq!(owed_on_disk(&world), [debtor], "own {own}");
        let debts = world.dir.path().join(crate::grants::OWED_REVOKES_DIR);
        std::fs::set_permissions(&debts, std::fs::Permissions::from_mode(0o000)).unwrap();
        let mut grants = Grants::new();
        grants.configure(world.dir.path().to_owned(), vec![StoreKind::Swarm], 0);
        let (mut engine, mut io) = started(&mut grants, feeds.clone(), true, true);
        io.reads_saves = true;
        let token = consent_token(&mut engine, &mut io, FEEDS_MANIFEST);
        engine
            .op(
                &mut io,
                0,
                2,
                ops::MANIFEST,
                Some(&decide_params(&token)),
                ops::Caller::Shell,
            )
            .unwrap();
        let text = result_of(io.answer_of(2));
        assert!(
            text.contains(r#"["code",{"string":"storage"}]"#)
                && text.contains(fc_swarm_provider::ops::DEBT_WAITS),
            "own {own}: {text}"
        );
        engine.written(&mut io, 0, 2).unwrap();
        let record = io
            .manifest_saves
            .last()
            .map_or(serde_json::Value::Null, |saved| record_in(saved, SITE_BZZ));
        assert!(
            record["acknowledged"].get("feeds").is_none()
                && record["managed"].get("feedGrant").is_none(),
            "own {own}: nothing claimed: {record}"
        );
        assert!(
            !grants
                .view::<SwarmStore>(0)
                .flag(SITE_BZZ, SwarmFlag::Feeds),
            "own {own}: no rule"
        );
        std::fs::set_permissions(&debts, std::fs::Permissions::from_mode(0o700)).unwrap();
        for _ in 0..8 {
            let Some(due) = engine.next_due() else {
                break;
            };
            engine.tick(&mut io, due).unwrap();
            if owed_in(world.dir.path()).is_empty() {
                break;
            }
        }
        assert!(owed_in(world.dir.path()).is_empty(), "own {own}: paid");
        assert_eq!(
            engine
                .shared_mut()
                .keeper
                .store()
                .feed_granted_on_file(&key),
            !own,
            "own {own}: A's old bit goes only with its own debt"
        );
        let token = consent_token(&mut engine, &mut io, FEEDS_MANIFEST);
        engine
            .op(
                &mut io,
                0,
                3,
                ops::MANIFEST,
                Some(&decide_params(&token)),
                ops::Caller::Shell,
            )
            .unwrap();
        let text = result_of(io.answer_of(3));
        assert!(!text.contains("error_typed"), "own {own}: {text}");
        engine.written(&mut io, 0, 3).unwrap();
        assert!(
            engine.shared_mut().keeper.store().has_feed_grant(&key),
            "own {own}: granted"
        );
        let saved = io.manifest_saves.last().unwrap().clone();
        assert_eq!(
            record_in(&saved, SITE_BZZ)["managed"]
                .get("feedGrant")
                .is_some(),
            own,
            "own {own}: the manifest owns only the grant it made"
        );
        let feeds_now = durable_feeds(&io, &feeds);
        drop((engine, io));
        let (mut engine, mut io) = restart_over(&world, &saved, feeds_now.clone());
        assert!(
            engine.shared_mut().keeper.store().has_feed_grant(&key),
            "own {own}: after a restart"
        );
        engine
            .op(
                &mut io,
                0,
                4,
                ops::MANIFEST,
                Some(&check_params()),
                ops::Caller::Shell,
            )
            .unwrap();
        let (fetch, _, _) = io.last();
        let reply = serde_json::json!({
            "status": 200,
            "body_base64": fc_swarm_provider::value::encode_base64(first_file(MANIFEST).as_bytes()),
        });
        engine
            .response(&mut io, 0, fetch, Ok(&reply.to_string()))
            .unwrap();
        assert_eq!(
            engine
                .shared_mut()
                .keeper
                .store()
                .feed_granted_on_file(&key),
            !own,
            "own {own}: dropping feeds takes back only the manifest's grant"
        );
        assert_eq!(
            durable_feeds(&io, &feeds_now).feed_granted_on_file(&key),
            !own,
            "own {own}: on disk"
        );
    }
}

/// Codex's sixth review, finding 2: a manifest journal never names as the
/// manifest's a feed grant it can't tell it made. A, connected, its
/// identity active and its own grant on, the feed store loaded without
/// knowing it is the file's: the feeds allow is refused before its
/// journal, which never names the grant. Once the store is read, the allow
/// plans only the rule, and its journal (the commit failing) names no
/// grant either: replayed at the next start, A's grant stays A's, and
/// dropping feeds leaves it on.
///
/// The other way: A's grant off, the allow's journal saved and its first
/// effect (the grant's write) failing. The next start can't read the feed
/// store, so the replay waits rather than guess the grant made; once read,
/// it finds the grant off and lets it go, so the next allow makes it.
#[test]
fn sixth_2_a_journal_names_only_the_feed_grants_it_can_tell() {
    let key = JsString::from(SITE_BZZ);
    let connect = grant(serde_json::json!({ "op": "connect" }));
    // A's own grant, the feed store unknown.
    let mut world = World::new(r#"{"version":1,"records":{}}"#, FeedStore::empty());
    world.engine.shared_mut().keeper = Keeper::with_evidence(FeedStore::empty(), false);
    world.approve("approval.grant", &connect, &page(SITE_BZZ));
    let token = consent_token(&mut world.engine, &mut world.io, FEEDS_MANIFEST);
    let saves = world.io.manifest_saves.len();
    let admitted = world.accept();
    let text = world.deliver(2, &decide_params(&token), admitted);
    assert!(
        text.contains(r#"["code",{"string":"storage"}]"#)
            && text.contains(fc_swarm_provider::machine::keeper::FEEDS_UNKNOWN),
        "{text}"
    );
    assert_eq!(
        world.io.manifest_saves.len(),
        saves,
        "no journal names a grant from an unknown store"
    );
    world.io.reloads = Some(site_feeds());
    let token = consent_token(&mut world.engine, &mut world.io, FEEDS_MANIFEST);
    world.io.fail_saves_from = Some(world.io.manifest_saves.len() + 1);
    let admitted = world.accept();
    world.deliver(3, &decide_params(&token), admitted);
    world.io.fail_saves_from = None;
    let journal = world.io.manifest_saves.last().unwrap().clone();
    let pending: serde_json::Value = serde_json::from_str(&journal).unwrap();
    assert!(pending["pending"].is_object(), "{journal}");
    let managed = &pending["pending"]["record"]["managed"];
    assert!(
        managed.get("feedGrant").is_none() && managed.get("identity").is_none(),
        "the journal names neither A's grant nor its identity: {journal}"
    );
    let ops = pending["pending"]["operations"].to_string();
    assert!(
        !ops.contains("feedGrant") && !ops.contains("identity"),
        "{ops}"
    );
    let (mut engine, mut io) = restart_over(&world, &journal, site_feeds());
    let saved = io.manifest_saves.last().unwrap().clone();
    assert!(!saved.contains(r#""pending""#), "replayed");
    assert!(
        record_in(&saved, SITE_BZZ)["managed"]
            .get("feedGrant")
            .is_none(),
        "{saved}"
    );
    engine
        .op(
            &mut io,
            0,
            4,
            ops::MANIFEST,
            Some(&check_params()),
            ops::Caller::Shell,
        )
        .unwrap();
    let (fetch, _, _) = io.last();
    let reply = serde_json::json!({
        "status": 200,
        "body_base64": fc_swarm_provider::value::encode_base64(first_file(MANIFEST).as_bytes()),
    });
    engine
        .response(&mut io, 0, fetch, Ok(&reply.to_string()))
        .unwrap();
    assert!(
        engine.shared_mut().keeper.store().has_feed_grant(&key),
        "A's own grant left when feeds go"
    );
    drop((engine, io));

    // A's grant off, the journal's first effect failing.
    let mut world = World::new(r#"{"version":1,"records":{}}"#, site_feeds_granted(false));
    world.approve("approval.grant", &connect, &page(SITE_BZZ));
    let token = consent_token(&mut world.engine, &mut world.io, FEEDS_MANIFEST);
    world.io.fail_feeds = true;
    let admitted = world.accept();
    let text = world.deliver(2, &decide_params(&token), admitted);
    world.io.fail_feeds = false;
    assert!(text.contains("error_typed"), "{text}");
    let journal = world.io.manifest_saves.last().unwrap().clone();
    let pending: serde_json::Value = serde_json::from_str(&journal).unwrap();
    assert!(
        pending["pending"]["record"]["managed"]
            .get("feedGrant")
            .is_some(),
        "the journal names the grant it makes: {journal}"
    );
    assert!(!durable_feeds(&world.io, &site_feeds_granted(false)).feed_granted_on_file(&key));
    let mut grants = Grants::new();
    grants.configure(world.dir.path().to_owned(), vec![StoreKind::Swarm], 0);
    let refused = Arc::new(AtomicBool::new(false));
    let mut engine = engine_over(
        parts_of(&mut grants),
        &journal,
        FeedStore::empty(),
        &refused,
    );
    engine.shared_mut().keeper = Keeper::with_evidence(FeedStore::empty(), false);
    let mut io = Fake {
        reads_saves: true,
        ..Fake::default()
    };
    io.manifest_saves.push(journal.clone());
    engine.begin(&mut io, 0);
    for _ in 0..3 {
        let Some(due) = engine.next_due() else {
            break;
        };
        engine.tick(&mut io, due).unwrap();
    }
    assert!(
        io.manifest_saves.last().unwrap().contains(r#""pending""#),
        "the replay waits for the feed store"
    );
    io.reloads = Some(site_feeds_granted(false));
    for _ in 0..4 {
        let Some(due) = engine.next_due() else {
            break;
        };
        engine.tick(&mut io, due).unwrap();
        if !io.manifest_saves.last().unwrap().contains(r#""pending""#) {
            break;
        }
    }
    let saved = io.manifest_saves.last().unwrap().clone();
    assert!(!saved.contains(r#""pending""#), "replayed once read");
    let record = record_in(&saved, SITE_BZZ);
    assert!(
        record["managed"].get("feedGrant").is_none()
            && record["acknowledged"].get("feeds").is_none(),
        "a grant never made is let go: {record}"
    );
    let token = consent_token(&mut engine, &mut io, FEEDS_MANIFEST);
    engine
        .op(
            &mut io,
            0,
            5,
            ops::MANIFEST,
            Some(&decide_params(&token)),
            ops::Caller::Shell,
        )
        .unwrap();
    let text = result_of(io.answer_of(5));
    assert!(!text.contains("error_typed"), "{text}");
    assert!(
        engine.shared_mut().keeper.store().has_feed_grant(&key),
        "the next allow makes the grant"
    );
}

/// Codex's sixth review, finding 2, the debt: a feeds allow for A, whose
/// old grant is still on with its disconnect's revoke owed, plans the
/// grant (the debt paid first); the process dies just after its journal is
/// saved, before any effect. At the next start the revoke can't be written
/// (a hand-made feed store no write fits), so the debt and the old bit are
/// both still there as the journal is replayed: that bit is the one the
/// debt takes back, never one the journal made, so the record lets the
/// grant go. Once the debt is paid, the next allow makes the grant.
#[test]
fn sixth_2_a_replay_never_counts_an_owed_bit_as_made() {
    let key = JsString::from(SITE_BZZ);
    let connect = grant(serde_json::json!({ "op": "connect" }));
    let mut world = World::new(r#"{"version":1,"records":{}}"#, site_feeds());
    world.approve("approval.grant", &connect, &page(SITE_BZZ));
    world.approve(
        "approval.revoke",
        &revoke(SITE_BZZ, serde_json::json!("grant")),
        &Context::chrome(),
    );
    world.approve("approval.grant", &connect, &page(SITE_BZZ));
    assert_eq!(owed_on_disk(&world), [SITE_BZZ]);
    // The files as they are before the allow: a crash just after its
    // journal is saved leaves them so.
    let before = tempfile::tempdir().unwrap();
    copy_dir(world.dir.path(), before.path());
    let token = consent_token(&mut world.engine, &mut world.io, FEEDS_MANIFEST);
    let admitted = world.accept();
    let text = world.deliver(2, &decide_params(&token), admitted);
    assert!(!text.contains("error_typed"), "{text}");
    let journal = world
        .io
        .manifest_saves
        .iter()
        .rev()
        .find(|saved| saved.contains(r#""pending""#))
        .unwrap()
        .clone();
    assert!(
        record_in(&journal, "pending").is_null()
            && serde_json::from_str::<serde_json::Value>(&journal).unwrap()["pending"]["record"]
                ["managed"]
                .get("feedGrant")
                .is_some(),
        "the journal names the grant it plans: {journal}"
    );
    let mut grants = Grants::new();
    grants.configure(before.path().to_owned(), vec![StoreKind::Swarm], 0);
    let refused = Arc::new(AtomicBool::new(false));
    let mut engine = engine_over(
        parts_of(&mut grants),
        &journal,
        compact_feeds_past_the_room(),
        &refused,
    );
    let mut io = Fake {
        reads_saves: true,
        ..Fake::default()
    };
    io.manifest_saves.push(journal.clone());
    engine.begin(&mut io, 0);
    for _ in 0..6 {
        let Some(due) = engine.next_due() else {
            break;
        };
        engine.tick(&mut io, due).unwrap();
        if !io.manifest_saves.last().unwrap().contains(r#""pending""#) {
            break;
        }
    }
    let saved = io.manifest_saves.last().unwrap().clone();
    assert!(!saved.contains(r#""pending""#), "replayed");
    assert_eq!(owed_in(before.path()), [SITE_BZZ], "the debt still there");
    assert!(
        record_in(&saved, SITE_BZZ)["managed"]
            .get("feedGrant")
            .is_none(),
        "the owed bit isn't the journal's: {saved}"
    );
    // The file as the core writes it.
    engine.shared_mut().keeper = Keeper::new(site_feeds());
    for _ in 0..4 {
        let Some(due) = engine.next_due() else {
            break;
        };
        engine.tick(&mut io, due).unwrap();
        if owed_in(before.path()).is_empty() {
            break;
        }
    }
    assert!(owed_in(before.path()).is_empty(), "paid");
    let token = consent_token(&mut engine, &mut io, FEEDS_MANIFEST);
    engine
        .op(
            &mut io,
            0,
            3,
            ops::MANIFEST,
            Some(&decide_params(&token)),
            ops::Caller::Shell,
        )
        .unwrap();
    let text = result_of(io.answer_of(3));
    assert!(!text.contains("error_typed"), "{text}");
    assert!(
        engine.shared_mut().keeper.store().has_feed_grant(&key),
        "the next allow makes the grant"
    );
}

// --- Codex's seventh review of #704 (03f4594) ---------------------------------

/// A second Swarm site, one a manifest can be checked for.
const SITE_B: &str = "bzz://6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b";

/// A manifest asking for signing.
const SIGNING_MANIFEST: &str = r#"{"schema":"freedom-manifest/1","name":"Freedom Sign","description":"Signs on Swarm","capabilities":{"swarm":{"signing":{"why":"To sign your posts"}}}}"#;

/// A manifest asking for signing and feeds.
const SIGNING_FEEDS_MANIFEST: &str = r#"{"schema":"freedom-manifest/1","name":"Freedom Sign","description":"Signs on Swarm","capabilities":{"swarm":{"signing":{"why":"To sign your posts"},"feeds":{"why":"To keep your feeds"}}}}"#;

/// A check of `site` whose first file is `manifest`, through `engine`:
/// its answer, written.
fn check_site(engine: &mut Engine, io: &mut Fake, id: u64, site: &str, manifest: &str) -> String {
    engine
        .op(
            io,
            0,
            id,
            ops::MANIFEST,
            Some(&check_params_for(site)),
            ops::Caller::Shell,
        )
        .unwrap();
    let (fetch, method, _) = io.last();
    assert_eq!(method, "shell.swarm_manifest");
    let reply = serde_json::json!({
        "status": 200,
        "body_base64": fc_swarm_provider::value::encode_base64(first_file(manifest).as_bytes()),
    });
    engine
        .response(io, 0, fetch, Ok(&reply.to_string()))
        .unwrap();
    let text = result_of(io.answer_of(id));
    engine.written(io, 0, id).unwrap();
    text
}

/// A check's consent token, if it asked.
fn token_of(text: &str) -> Option<String> {
    text.split(r#"["token",{"string":""#)
        .nth(1)
        .and_then(|rest| rest.split('"').next())
        .map(str::to_owned)
}

/// Codex's seventh review, finding 1: A's feeds allow left its journal on
/// disk, and the next start can't read the feed store, so A's replay waits.
/// B, a second site whose earlier publish allow owns its rule, is replaced
/// by the page's connect (its rule cleared, no detach) and the page turns
/// publish on: a widening, outside A's journal. Its report reaches the
/// thread while A waits: the detach can't start, and waits too, rather
/// than be dropped. Once the feed store reads, A's journal is replayed and
/// B's detach runs: the record lets the rule go, so a manifest dropping
/// publish leaves the user's rule on, in memory, on disk and after a
/// restart.
#[test]
fn seventh_1_a_widenings_detach_waits_for_another_sites_journal() {
    widening_detach_waits("publish", &mut |_| {});
}

/// [`seventh_1_a_widenings_detach_waits_for_another_sites_journal`] for B's
/// `rule` (publish or signing), `surroundings` run on the world first.
fn widening_detach_waits(rule: &str, surroundings: &mut dyn FnMut(&mut World)) {
    let b_record = format!(
        r#"{{"managed":{{"autoApprove.{rule}":["{rule}"]}},"acknowledged":{{"{rule}":{{"decision":"managed","source":"sheet","decidedAt":1}}}},"revision":1}}"#
    );
    let records = format!(r#"{{"version":1,"records":{{"{SITE_B}":{b_record}}}}}"#);
    let flag = SwarmFlag::from_name(rule).unwrap();
    let mut world = World::new(&records, site_feeds_granted(false));
    surroundings(&mut world);
    let connect = grant(serde_json::json!({ "op": "connect" }));
    let publish_on = grant(serde_json::json!({ "op": "flag", "flag": rule }));
    world.approve("approval.grant", &connect, &page(SITE_B));
    // The manifest's rule, made earlier: its report long handled.
    world.approve("approval.grant", &publish_on, &page(SITE_B));
    world.approve("approval.grant", &connect, &page(SITE_BZZ));
    let token = consent_token(&mut world.engine, &mut world.io, FEEDS_MANIFEST);
    world.io.fail_feeds = true;
    let admitted = world.accept();
    world.deliver(2, &decide_params(&token), admitted);
    world.io.fail_feeds = false;
    let journal = world.io.manifest_saves.last().unwrap().clone();
    assert!(journal.contains(r#""pending""#), "{journal}");
    // The next start, the feed store unreadable.
    let dir = std::mem::replace(&mut world.dir, tempfile::tempdir().unwrap());
    drop(world);
    let mut world = World::in_dir(dir, &journal, FeedStore::empty());
    world.engine.shared_mut().keeper = Keeper::with_evidence(FeedStore::empty(), false);
    world.io.manifest_saves.push(journal.clone());
    world.engine.begin(&mut world.io, 0);
    world.approve("approval.grant", &connect, &page(SITE_B));
    assert!(
        !world.memory().flag(SITE_B, flag),
        "the replacement cleared the rule"
    );
    let reported = world.approve("approval.grant", &publish_on, &page(SITE_B));
    assert!(
        reported.iter().any(|change| !change.narrowed),
        "a widening reported"
    );
    world.send(reported);
    assert_eq!(
        world.io.manifest_saves.last(),
        Some(&journal),
        "A's journal still waits, and B's detach with it"
    );
    world.io.reloads = Some(site_feeds_granted(false));
    for _ in 0..8 {
        let Some(due) = world.engine.next_due() else {
            break;
        };
        world.engine.tick(&mut world.io, due).unwrap();
    }
    let saved = world.io.manifest_saves.last().unwrap().clone();
    assert!(!saved.contains(r#""pending""#), "A's journal replayed");
    let record = record_in(&saved, SITE_B);
    assert!(
        record["managed"]
            .get(format!("autoApprove.{rule}"))
            .is_none(),
        "B's rule detached: {record}"
    );
    // A manifest without the rule's capability.
    let other = if rule == "publish" {
        FEEDS_MANIFEST
    } else {
        MANIFEST
    };
    let text = check_site(&mut world.engine, &mut world.io, 5, SITE_B, other);
    assert!(!text.contains("error_typed"), "{text}");
    for (store, read) in [(world.memory(), "memory"), (world.file(), "the file")] {
        assert!(
            store.flag(SITE_B, flag),
            "the user's {rule} rule left when {rule} goes, in {read}"
        );
    }
    let saved = world.io.manifest_saves.last().unwrap().clone();
    let (_engine, _io) = restart_over(&world, &saved, site_feeds_granted(false));
    assert!(
        reloaded(world.dir.path()).flag(SITE_B, flag),
        "and after a restart"
    );
}

/// The manifest record that allowed `from` (signing or feeds) for A,
/// owning the feed grant it made and its rule.
fn owning_record(from: &str) -> String {
    format!(
        r#"{{"version":1,"records":{{"{SITE_BZZ}":{{"managed":{{"feedGrant":["{from}"],"autoApprove.{from}":["{from}"]}},"acknowledged":{{"{from}":{{"decision":"managed","source":"sheet","decidedAt":1}}}},"revision":1}}}}}}"#
    )
}

/// Codex's seventh review, finding 2: A, connected by the page, allowed
/// `from` earlier, the manifest owning the feed grant it made. The user's
/// disconnect and the page's connect again are on disk, and the process
/// dies before the thread sees the detach: the record survives, owning the
/// grant. At the next start the debt is paid (the bit off), or the debts
/// can't be listed (the old bit on, withheld). A's manifest then adds `add`
/// (signing and feeds, either way round): the earlier owner doesn't count
/// for what is made. With the debt paid, the allow plans the grant and
/// makes it; while the debts can't be listed, it is refused before its
/// journal, and once listed and paid, a fresh allow makes it. The reply,
/// the grant (its bit and in effect), the record and the next check agree,
/// a restart keeps it, and it goes only with its last owner.
fn previous_owner(from: &str, add: &str, unlisted: bool, surroundings: &mut dyn FnMut(&mut World)) {
    let key = JsString::from(SITE_BZZ);
    let case = format!("{from} then {add}, unlisted {unlisted}");
    let records = owning_record(from);
    let mut world = World::new(&records, site_feeds());
    surroundings(&mut world);
    let connect = grant(serde_json::json!({ "op": "connect" }));
    world.approve("approval.grant", &connect, &page(SITE_BZZ));
    world.approve(
        "approval.grant",
        &grant(serde_json::json!({ "op": "flag", "flag": from })),
        &page(SITE_BZZ),
    );
    // The detach is lost with the process.
    world.approve(
        "approval.revoke",
        &revoke(SITE_BZZ, serde_json::json!("grant")),
        &Context::chrome(),
    );
    world.approve("approval.grant", &connect, &page(SITE_BZZ));
    assert_eq!(owed_on_disk(&world), [SITE_BZZ], "{case}");
    #[cfg(unix)]
    let debts = world.dir.path().join(crate::grants::OWED_REVOKES_DIR);
    #[cfg(unix)]
    if unlisted {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&debts, std::fs::Permissions::from_mode(0o000)).unwrap();
    }
    let (mut engine, mut io) = restart_over(&world, &records, site_feeds());
    io.manifest_saves.push(records.clone());
    let both = SIGNING_FEEDS_MANIFEST;
    let feed = |engine: &mut Engine| {
        let store = engine.shared_mut().keeper.store();
        (store.feed_granted_on_file(&key), store.has_feed_grant(&key))
    };
    if unlisted {
        assert_eq!(
            feed(&mut engine),
            (true, false),
            "{case}: the old bit, withheld"
        );
        let text = check_site(&mut engine, &mut io, 1, SITE_BZZ, both);
        let token = token_of(&text).expect("asks for the new capability");
        let saves = io.manifest_saves.len();
        let text = op_text(&mut engine, &mut io, 2, &decide_params(&token));
        assert!(
            text.contains(r#"["code",{"string":"storage"}]"#)
                && text.contains(fc_swarm_provider::ops::DEBT_WAITS),
            "{case}: {text}"
        );
        assert_eq!(
            io.manifest_saves.len(),
            saves,
            "{case}: refused before its journal"
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&debts, std::fs::Permissions::from_mode(0o700)).unwrap();
        }
        for _ in 0..8 {
            if owed_in(world.dir.path()).is_empty() {
                break;
            }
            let Some(due) = engine.next_due() else {
                break;
            };
            engine.tick(&mut io, due).unwrap();
        }
    }
    assert!(owed_in(world.dir.path()).is_empty(), "{case}: paid");
    assert_eq!(feed(&mut engine), (false, false), "{case}: the bit off");
    let text = check_site(&mut engine, &mut io, 3, SITE_BZZ, both);
    let token = token_of(&text).expect("asks for the new capability");
    let text = op_text(&mut engine, &mut io, 4, &decide_params(&token));
    assert!(
        text.contains(r#"["allowed",{"boolean":true}]"#),
        "{case}: {text}"
    );
    assert_eq!(feed(&mut engine), (true, true), "{case}: the grant made");
    let saved = io.manifest_saves.last().unwrap().clone();
    let owners = record_in(&saved, SITE_BZZ)["managed"]["feedGrant"].clone();
    assert!(
        owners.to_string().contains(from) && owners.to_string().contains(add),
        "{case}: both own it: {saved}"
    );
    let text = check_site(&mut engine, &mut io, 5, SITE_BZZ, both);
    assert!(
        text.contains(r#"["kind",{"string":"ready"}]"#),
        "{case}: ready: {text}"
    );
    let on_disk = durable_feeds(&io, &site_feeds());
    assert!(on_disk.feed_granted_on_file(&key), "{case}: on disk");
    drop((engine, io));
    let (mut engine, mut io) = restart_over(&world, &saved, on_disk.clone());
    io.manifest_saves.push(saved.clone());
    assert!(feed(&mut engine).1, "{case}: after a restart");
    let only = if add == "feeds" {
        FEEDS_MANIFEST
    } else {
        SIGNING_MANIFEST
    };
    check_site(&mut engine, &mut io, 6, SITE_BZZ, only);
    assert!(feed(&mut engine).0, "{case}: kept while {add} owns it");
    check_site(&mut engine, &mut io, 7, SITE_BZZ, MANIFEST);
    assert!(!feed(&mut engine).0, "{case}: gone with its last owner");
    assert!(
        !durable_feeds(&io, &on_disk).feed_granted_on_file(&key),
        "{case}: off on disk"
    );
}

/// Request `id`, `swarm.manifest` `params` from main, through `engine`:
/// its answer, written.
fn op_text(engine: &mut Engine, io: &mut Fake, id: u64, params: &str) -> String {
    engine
        .op(io, 0, id, ops::MANIFEST, Some(params), ops::Caller::Shell)
        .unwrap();
    let text = result_of(io.answer_of(id));
    engine.written(io, 0, id).unwrap();
    text
}

/// [`previous_owner`], the debt paid at the next start: signing then
/// signing and feeds, and the reverse.
#[test]
fn seventh_2_an_earlier_owner_never_stands_for_a_grant_that_is_gone() {
    previous_owner("signing", "feeds", false, &mut |_| {});
    previous_owner("feeds", "signing", false, &mut |_| {});
}

/// [`previous_owner`], the debts unlisted at the next start.
#[cfg(unix)]
#[test]
fn seventh_2_an_earlier_owner_never_stands_for_an_unlisted_bit() {
    previous_owner("signing", "feeds", true, &mut |_| {});
    previous_owner("feeds", "signing", true, &mut |_| {});
}

// --- Codex's eighth review of #704 (4886c5a) ----------------------------------

/// Codex's eighth review, finding 1: A connected, its publish rule on. The
/// user turns publish off through the chrome, then the page turns it on
/// again, before the thread takes the off's report. Delivered in order, the
/// off's detach leaves the later on: its take-back yields to the user's
/// widening, numbered after it. Controls: the off's report delivered
/// between the two writes, and a final off after the on. With and without
/// a record managing the rule. The last value the user wrote holds, in
/// memory, in the file and after a restart.
#[test]
fn eighth_1_an_older_offs_detach_leaves_a_later_rule_on() {
    for managed in [false, true] {
        for case in ["in order", "between", "a final off"] {
            rule_on_after_an_off(managed, case, &mut |_| {});
        }
    }
}

/// [`eighth_1_an_older_offs_detach_leaves_a_later_rule_on`]'s sequence.
fn rule_on_after_an_off(managed: bool, case: &str, surroundings: &mut dyn FnMut(&mut World)) {
    let records = if managed {
        format!(r#"{{"version":1,"records":{{"{SITE_BZZ}":{MANAGED}}}}}"#)
    } else {
        r#"{"version":1,"records":{}}"#.to_owned()
    };
    let mut world = World::new(&records, FeedStore::empty());
    surroundings(&mut world);
    let on = grant(serde_json::json!({ "op": "flag", "flag": "publish" }));
    let off = revoke(SITE_BZZ, serde_json::json!({ "flag": "publish" }));
    world.approve(
        "approval.grant",
        &grant(serde_json::json!({ "op": "connect" })),
        &page(SITE_BZZ),
    );
    let first = world.approve("approval.grant", &on, &page(SITE_BZZ));
    world.send(first);
    let offs = world.approve("approval.revoke", &off, &Context::chrome());
    let expected = match case {
        "in order" => {
            let ons = world.approve("approval.grant", &on, &page(SITE_BZZ));
            world.send(offs);
            world.send(ons);
            true
        }
        "between" => {
            world.send(offs);
            let ons = world.approve("approval.grant", &on, &page(SITE_BZZ));
            world.send(ons);
            true
        }
        _ => {
            let ons = world.approve("approval.grant", &on, &page(SITE_BZZ));
            let last = world.approve("approval.revoke", &off, &Context::chrome());
            world.send(offs);
            world.send(ons);
            world.send(last);
            false
        }
    };
    let what = format!("managed {managed}, {case}");
    for (store, read) in [(world.memory(), "memory"), (world.file(), "the file")] {
        assert_eq!(
            store.flag(SITE_BZZ, SwarmFlag::Publish),
            expected,
            "{what}: in {read}"
        );
    }
    let saved = world
        .io
        .manifest_saves
        .last()
        .cloned()
        .unwrap_or(records.clone());
    let (_engine, _io) = restart_over(&world, &saved, FeedStore::empty());
    assert_eq!(
        reloaded(world.dir.path()).flag(SITE_BZZ, SwarmFlag::Publish),
        expected,
        "{what}: after a restart"
    );
}

/// Codex's eighth review, finding 2: a check of A (its record managing the
/// connection and the publish rule) waits for its fetch; the page replaces
/// A's connection (its rule cleared) and turns publish on, and that report
/// is delivered at once. The fetch then finds a manifest dropping publish,
/// or none (a prune), and the check, which came before the user's rule,
/// leaves it on; so does the replay of its journal after a crash. The
/// control, with no page writes, takes the rule.
#[test]
fn eighth_2_a_check_already_fetching_leaves_a_later_rule_on() {
    for found in [Some(FEEDS_MANIFEST), None] {
        for case in ["later rule", "after a crash", "control"] {
            check_and_a_later_rule(found, case, &mut |_| {});
        }
    }
}

/// [`eighth_2_a_check_already_fetching_leaves_a_later_rule_on`]'s
/// sequence.
fn check_and_a_later_rule(
    found: Option<&str>,
    case: &str,
    surroundings: &mut dyn FnMut(&mut World),
) {
    let records = format!(r#"{{"version":1,"records":{{"{SITE_BZZ}":{MANAGED}}}}}"#);
    let mut world = World::new(&records, FeedStore::empty());
    surroundings(&mut world);
    let connect = grant(serde_json::json!({ "op": "connect" }));
    let on = grant(serde_json::json!({ "op": "flag", "flag": "publish" }));
    world.approve("approval.grant", &connect, &page(SITE_BZZ));
    let first = world.approve("approval.grant", &on, &page(SITE_BZZ));
    drop(first);
    let fetch = world.check_out(1);
    let later = case != "control";
    if later {
        world.approve("approval.grant", &connect, &page(SITE_BZZ));
        assert!(
            !world.memory().flag(SITE_BZZ, SwarmFlag::Publish),
            "cleared"
        );
        let reported = world.approve("approval.grant", &on, &page(SITE_BZZ));
        world.send(reported);
    }
    if case == "after a crash" {
        world.io.fail_saves_from = Some(world.io.manifest_saves.len() + 1);
    }
    world.fetched(1, fetch, found);
    world.io.fail_saves_from = None;
    let what = format!("{case}, found {}", found.is_some());
    if case == "after a crash" {
        let journal = world.io.manifest_saves.last().unwrap().clone();
        assert!(journal.contains(r#""pending""#), "{what}: {journal}");
        let (_engine, io) = restart_over(&world, &journal, FeedStore::empty());
        assert!(
            !io.manifest_saves.last().unwrap().contains(r#""pending""#),
            "{what}: replayed"
        );
    } else {
        assert!(
            world.memory().flag(SITE_BZZ, SwarmFlag::Publish) == later,
            "{what}: in memory"
        );
    }
    let on_disk = reloaded(world.dir.path());
    assert_eq!(
        on_disk.flag(SITE_BZZ, SwarmFlag::Publish),
        later,
        "{what}: the user's later rule, in the file"
    );
    if later {
        assert!(on_disk.entry(SITE_BZZ).is_some(), "{what}: connected");
    }
}

/// Codex's eighth review, finding 3: A connected, no record; a check of A
/// waits for its fetch. The user disconnects A (its report delivered, its
/// detach queued behind the check) and the page connects A again; main's
/// direct feed grant then runs and is made. The check ends with no
/// manifest, and the disconnect's detach runs at last: it leaves the
/// later connection and the later grant, in memory, on disk and after a
/// restart.
#[test]
fn eighth_3_an_old_disconnects_detach_leaves_a_later_direct_grant() {
    old_disconnect_and_a_later_grant(&mut |_| {});
}

/// [`eighth_3_an_old_disconnects_detach_leaves_a_later_direct_grant`]'s
/// sequence.
fn old_disconnect_and_a_later_grant(surroundings: &mut dyn FnMut(&mut World)) {
    let key = JsString::from(SITE_BZZ);
    let mut world = World::new(r#"{"version":1,"records":{}}"#, site_feeds_granted(false));
    surroundings(&mut world);
    let connect = grant(serde_json::json!({ "op": "connect" }));
    world.approve("approval.grant", &connect, &page(SITE_BZZ));
    let fetch = world.check_out(1);
    let reported = world.approve(
        "approval.revoke",
        &revoke(SITE_BZZ, serde_json::json!("grant")),
        &Context::chrome(),
    );
    world.send(reported);
    world.approve("approval.grant", &connect, &page(SITE_BZZ));
    let grant_a = format!(r#"{{"op":"grantFeedAccess","key":{{"string":"{SITE_BZZ}"}}}}"#);
    let admitted = world.accept_for(ops::IDENTITIES);
    let text = world.deliver_to(2, ops::IDENTITIES, &grant_a, admitted);
    assert!(!text.contains("error_typed"), "{text}");
    let feed = |world: &mut World| {
        let store = world.engine.shared_mut().keeper.store();
        (store.feed_granted_on_file(&key), store.has_feed_grant(&key))
    };
    assert_eq!(feed(&mut world), (true, true), "made");
    world.fetched(1, fetch, None);
    assert_eq!(feed(&mut world), (true, true), "left by the old detach");
    assert!(world.memory().entry(SITE_BZZ).is_some(), "connected");
    let on_disk = durable_feeds(&world.io, &site_feeds_granted(false));
    assert!(on_disk.feed_granted_on_file(&key), "on disk");
    let (mut engine, _, _) = restart(&world, on_disk);
    assert!(
        engine.shared_mut().keeper.store().has_feed_grant(&key),
        "after a restart"
    );
}

/// Codex's eighth review, R3: a replay reads what an earlier run made from
/// the live debts, not from the mask the step copied. A feeds allow for A
/// (connected by the page) wrote its grant and rule, and the process died
/// before the commit. The next start reads every file, with no debt; a
/// get of A replays the journal, and just as the replay reads A's debt
/// the loop disconnects A (its report held). The grant is now the debt's,
/// so the record lets it go: neither the returned record nor the saved
/// one names it, or acknowledges feeds. The converse, with no disconnect,
/// keeps both.
#[test]
fn eighth_r3_a_replay_reads_the_live_debt_not_the_mask() {
    for disconnect in [true, false] {
        replay_reads_the_live_debt(disconnect, &mut |_| {});
    }
}

/// [`eighth_r3_a_replay_reads_the_live_debt_not_the_mask`]'s sequence.
fn replay_reads_the_live_debt(disconnect: bool, surroundings: &mut dyn FnMut(&mut World)) {
    {
        let mut world = World::new(r#"{"version":1,"records":{}}"#, site_feeds_granted(false));
        surroundings(&mut world);
        world.approve(
            "approval.grant",
            &grant(serde_json::json!({ "op": "connect" })),
            &page(SITE_BZZ),
        );
        let token = consent_token(&mut world.engine, &mut world.io, FEEDS_MANIFEST);
        world.io.fail_saves_from = Some(world.io.manifest_saves.len() + 1);
        let admitted = world.accept();
        world.deliver(2, &decide_params(&token), admitted);
        let journal = world.io.manifest_saves.last().unwrap().clone();
        assert!(journal.contains(r#""pending""#));
        let feeds = durable_feeds(&world.io, &site_feeds_granted(false));
        assert!(feeds.feed_granted_on_file(&JsString::from(SITE_BZZ)));
        // The next start: the loop's vault and ledger, shared.
        let dir = std::mem::replace(&mut world.dir, tempfile::tempdir().unwrap());
        drop(world);
        let mut world = World::in_dir(dir, &journal, feeds);
        world.io.manifest_saves.push(journal.clone());
        world.engine.begin(&mut world.io, 0);
        let ran = Arc::new(Mutex::new(None));
        if disconnect {
            let vault = Arc::clone(&world.vault);
            let slot = Arc::clone(&ran);
            world.engine.shared_mut().before_owes = Some(Box::new(move || {
                let out = loop_request(
                    &vault,
                    "approval.revoke",
                    &revoke(SITE_BZZ, serde_json::json!("grant")),
                    &Context::chrome(),
                );
                *slot.lock().unwrap() = Some(loop_ok(&out));
            }));
        }
        let record = world.manifest_op(3, &get_params(SITE_BZZ), ops::Caller::Shell);
        world.engine.shared_mut().before_owes = None;
        assert_eq!(
            *ran.lock().unwrap(),
            disconnect.then_some(true),
            "the loop's disconnect ran at the debt's read"
        );
        let saved = world.io.manifest_saves.last().unwrap().clone();
        assert!(!saved.contains(r#""pending""#), "replayed");
        let committed = record_in(&saved, SITE_BZZ);
        let owns = committed["managed"].get("feedGrant").is_some();
        let acknowledges = committed["acknowledged"].get("feeds").is_some();
        assert_eq!(owns, !disconnect, "disconnect {disconnect}: saved owner");
        assert_eq!(
            acknowledges, !disconnect,
            "disconnect {disconnect}: saved acknowledgement"
        );
        assert_eq!(
            record.contains(r#"["feedGrant","#),
            !disconnect,
            "disconnect {disconnect}: returned owner: {record}"
        );
        assert_eq!(
            record.contains(r#"["acknowledged",{"object":[["feeds","#),
            !disconnect,
            "disconnect {disconnect}: returned acknowledgement: {record}"
        );
    }
}

/// Codex's eighth review, the split start: A connected, its feed grant the
/// feeds record's, B's journal on disk, and the thread holding the feed and
/// manifest stores but not the Swarm grants (main writes them). The
/// chrome's revoke of A's feed access stands; main's grant again is
/// refused, `storage`, as its detach can't run past B's journal. After a
/// full start (B replayed), the grant is made and its detach lets the
/// record go of it, so a manifest dropping feeds leaves the user's grant.
#[test]
fn eighth_4_a_split_start_refuses_a_grant_whose_detach_cant_run() {
    split_start_refusal(&mut |_| {});
}

/// [`eighth_4_a_split_start_refuses_a_grant_whose_detach_cant_run`]'s
/// sequence.
fn split_start_refusal(surroundings: &mut dyn FnMut(&mut World)) {
    let key = JsString::from(SITE_BZZ);
    let b = "https://b.example";
    let doc = format!(
        r#"{{"version":1,"records":{{"{SITE_BZZ}":{{"managed":{{"feedGrant":["feeds"],"autoApprove.feeds":["feeds"]}},"acknowledged":{{"feeds":{{"decision":"managed","source":"sheet","decidedAt":1}}}},"revision":1}}}},"pending":{{"origin":"{b}","record":null,"operations":[{{"projection":"connection","enabled":false}}]}}}}"#
    );
    let mut world = World::new(r#"{"version":1,"records":{}}"#, site_feeds());
    surroundings(&mut world);
    let mut grants = Grants::new();
    grants.configure(world.dir.path().to_owned(), vec![StoreKind::Swarm], 0);
    grants.connect_swarm(SITE_BZZ, 5).unwrap();
    let refused = Arc::new(AtomicBool::new(false));
    let mut engine = engine_over(parts_of(&mut grants), &doc, site_feeds(), &refused);
    engine.shared_mut().grants_writer = None;
    let mut io = Fake {
        reads_saves: true,
        ..Fake::default()
    };
    io.manifest_saves.push(doc.clone());
    engine.begin(&mut io, 0);
    let revoke_a = format!(r#"{{"op":"revoke-feed-access","origin":{{"string":"{SITE_BZZ}"}}}}"#);
    let grant_a = format!(r#"{{"op":"grantFeedAccess","key":{{"string":"{SITE_BZZ}"}}}}"#);
    let run = |engine: &mut Engine, io: &mut Fake, id: u64, params: &str, caller| {
        engine
            .op(io, 0, id, ops::IDENTITIES, Some(params), caller)
            .unwrap();
        let text = result_of(io.answer_of(id));
        engine.written(io, 0, id).unwrap();
        text
    };
    let text = run(&mut engine, &mut io, 1, &revoke_a, ops::Caller::Chrome);
    assert_eq!(text, r#"{"result_typed":{"boolean":true}}"#);
    let text = run(&mut engine, &mut io, 2, &grant_a, ops::Caller::Shell);
    assert!(
        text.contains(r#"["code",{"string":"storage"}]"#)
            && text.contains(fc_swarm_provider::ops::identities::JOURNAL_WAITS),
        "{text}"
    );
    assert!(
        !engine
            .shared_mut()
            .keeper
            .store()
            .feed_granted_on_file(&key)
    );
    let feeds = durable_feeds(&io, &site_feeds());
    drop((engine, io));
    let (mut engine, mut io) = restart_over(&world, &doc, feeds.clone());
    io.manifest_saves.push(doc.clone());
    for _ in 0..4 {
        let Some(due) = engine.next_due() else {
            break;
        };
        engine.tick(&mut io, due).unwrap();
    }
    let text = run(&mut engine, &mut io, 3, &grant_a, ops::Caller::Shell);
    assert!(!text.contains("error_typed"), "{text}");
    assert!(engine.shared_mut().keeper.store().has_feed_grant(&key));
    check_site(&mut engine, &mut io, 4, SITE_BZZ, MANIFEST);
    assert!(
        engine
            .shared_mut()
            .keeper
            .store()
            .feed_granted_on_file(&key),
        "the user's grant left when feeds go"
    );
}

/// Codex's eighth review, a check's "ready": A connected, its signing allow
/// owning the feed grant, and the feeds rule the user's own. A manifest
/// replacing signing with feeds removes the grant with signing's last
/// owner, so feeds isn't satisfied by it: the check asks, and the allow
/// makes the grant again.
#[test]
fn eighth_5_a_check_never_counts_a_grant_it_removes() {
    let key = JsString::from(SITE_BZZ);
    let records = owning_record("signing");
    let mut world = World::new(&records, site_feeds());
    world.io.manifest_saves.push(records.clone());
    world.approve(
        "approval.grant",
        &grant(serde_json::json!({ "op": "connect" })),
        &page(SITE_BZZ),
    );
    for rule in ["signing", "feeds"] {
        let reported = world.approve(
            "approval.grant",
            &grant(serde_json::json!({ "op": "flag", "flag": rule })),
            &page(SITE_BZZ),
        );
        if rule == "feeds" {
            world.send(reported);
        }
    }
    let text = check_site(
        &mut world.engine,
        &mut world.io,
        1,
        SITE_BZZ,
        FEEDS_MANIFEST,
    );
    assert!(
        text.contains(r#"["kind",{"string":"consent"}]"#),
        "asks: {text}"
    );
    assert!(
        !world
            .engine
            .shared_mut()
            .keeper
            .store()
            .feed_granted_on_file(&key),
        "the grant went with signing"
    );
    let token = token_of(&text).unwrap();
    let text = op_text(&mut world.engine, &mut world.io, 2, &decide_params(&token));
    assert!(!text.contains("error_typed"), "{text}");
    assert!(
        world
            .engine
            .shared_mut()
            .keeper
            .store()
            .has_feed_grant(&key),
        "made again"
    );
}

// --- Codex's ninth review of #704 (617fd20) -----------------------------------

/// Codex's ninth review, the blocker: A connected by the page; a check of
/// A asks for publish consent (one document's sheet), and a second check
/// of A (another document's) waits for its fetch when the allow comes. The
/// allow waits for that earlier check, as the reference's origin lock
/// puts it first: when the site's manifest changed (publish dropped), the
/// consent is stale and refused, and nothing is turned on and undone; when
/// it didn't, the allow is made. A check that comes after an allow may
/// take the capability away.
#[test]
fn ninth_1_an_allow_waits_for_an_earlier_check_of_its_site() {
    for case in ["changed", "unchanged", "later check"] {
        allow_and_an_earlier_check(case, &mut |_| {});
    }
}

/// [`ninth_1_an_allow_waits_for_an_earlier_check_of_its_site`]'s sequence.
fn allow_and_an_earlier_check(case: &str, surroundings: &mut dyn FnMut(&mut World)) {
    let mut world = World::new(r#"{"version":1,"records":{}}"#, FeedStore::empty());
    surroundings(&mut world);
    world.approve(
        "approval.grant",
        &grant(serde_json::json!({ "op": "connect" })),
        &page(SITE_BZZ),
    );
    let token = consent_token(&mut world.engine, &mut world.io, MANIFEST);
    let fetch = (case != "later check").then(|| world.check_out(2));
    let admitted = world.accept();
    world
        .engine
        .op_numbered(
            &mut world.io,
            0,
            3,
            ops::MANIFEST,
            Some(&decide_params(&token)),
            ops::Caller::Shell,
            admitted,
        )
        .unwrap();
    let waited = !world.io.answers.iter().any(|(id, _)| *id == 3);
    match (case, fetch) {
        ("later check", _) => {
            assert!(!waited, "{case}: no check before it");
            let text = result_of(world.io.answer_of(3));
            world.engine.written(&mut world.io, 0, 3).unwrap();
            assert!(
                text.contains(r#"["allowed",{"boolean":true}]"#),
                "{case}: {text}"
            );
            assert!(
                world.file().flag(SITE_BZZ, SwarmFlag::Publish),
                "{case}: made"
            );
            let fetch = world.check_out(4);
            world.fetched(4, fetch, Some(FEEDS_MANIFEST));
        }
        (_, Some(fetch)) => {
            assert!(waited, "{case}: the allow waits for the check");
            let found = if case == "changed" {
                FEEDS_MANIFEST
            } else {
                MANIFEST
            };
            world.fetched(2, fetch, Some(found));
            let text = result_of(world.io.answer_of(3));
            world.engine.written(&mut world.io, 0, 3).unwrap();
            if case == "changed" {
                assert!(text.contains("stale"), "{case}: refused: {text}");
            } else {
                assert!(
                    text.contains(r#"["allowed",{"boolean":true}]"#),
                    "{case}: {text}"
                );
            }
        }
        _ => unreachable!(),
    }
    let on = case == "unchanged";
    for (store, read) in [(world.memory(), "memory"), (world.file(), "the file")] {
        assert_eq!(
            store.flag(SITE_BZZ, SwarmFlag::Publish),
            on,
            "{case}: in {read}"
        );
        assert!(
            store.entry(SITE_BZZ).is_some(),
            "{case}: connected, in {read}"
        );
    }
    let record = saved_record(&world.io, SITE_BZZ).unwrap_or_default();
    assert_eq!(
        record.contains(r#""autoApprove.publish""#),
        on,
        "{case}: the publish owner: {record}"
    );
    assert_eq!(
        record.contains(r#""publish":{"decision""#),
        on,
        "{case}: the publish acknowledgement: {record}"
    );
    let saved = world.io.manifest_saves.last().unwrap().clone();
    let (_engine, _io) = restart_over(&world, &saved, FeedStore::empty());
    assert_eq!(
        reloaded(world.dir.path()).flag(SITE_BZZ, SwarmFlag::Publish),
        on,
        "{case}: after a restart"
    );
}

/// Codex's ninth review, a check's "ready" without a new allow: A's signing
/// allow owns the feed grant, and the feeds rule is the user's own. A
/// check of signing and feeds acknowledges feeds by the grant on
/// (`existing-grant`); a later check dropping signing takes the grant with
/// signing's last owner, so that acknowledgement goes too: the check asks
/// for feeds again rather than answer ready, and the allow makes the grant.
///
/// Codex's eleventh review: so does "Ask each time" for signing (the
/// chrome's `use-individual`), which takes the grant with signing's last
/// owner: the feeds acknowledgement goes, as `get` returns it and after a
/// reload, and the next check of the same manifest asks for feeds again.
/// The control: feeds owns the grant too, which stays, and so does its
/// acknowledgement (the check answers ready). So too an individual choice
/// on a sheet: signing still owns the grant though no longer acknowledged
/// (an allow whose later enable was skipped), its rule off, so the check
/// asks for signing; choosing "individual" takes the grant with signing's
/// last owner, and feeds' acknowledgement with it.
#[test]
fn ninth_2_an_existing_grant_acknowledgement_goes_with_its_grant() {
    for route in [
        "drop",
        "ask each time",
        "ask each time, feeds owns it too",
        "individual on a sheet",
    ] {
        existing_grant_acknowledgement(route, &mut |_| {});
    }
}

/// [`ninth_2_an_existing_grant_acknowledgement_goes_with_its_grant`]'s
/// sequence, by `route`.
fn existing_grant_acknowledgement(route: &str, surroundings: &mut dyn FnMut(&mut World)) {
    let key = JsString::from(SITE_BZZ);
    let shared = route == "ask each time, feeds owns it too";
    let sheet = route == "individual on a sheet";
    let records = if sheet {
        format!(
            r#"{{"version":1,"records":{{"{SITE_BZZ}":{{"managed":{{"feedGrant":["signing"],"autoApprove.signing":["signing"]}},"acknowledged":{{}},"revision":1}}}}}}"#
        )
    } else if shared {
        format!(
            r#"{{"version":1,"records":{{"{SITE_BZZ}":{{"managed":{{"feedGrant":["signing","feeds"],"autoApprove.signing":["signing"]}},"acknowledged":{{"signing":{{"decision":"managed","source":"sheet","decidedAt":1}},"feeds":{{"decision":"managed","source":"sheet","decidedAt":1}}}},"revision":1}}}}}}"#
        )
    } else {
        owning_record("signing")
    };
    let mut world = World::new(&records, site_feeds());
    surroundings(&mut world);
    world.io.manifest_saves.push(records.clone());
    world.approve(
        "approval.grant",
        &grant(serde_json::json!({ "op": "connect" })),
        &page(SITE_BZZ),
    );
    let rules: &[&str] = if sheet {
        &["feeds"]
    } else {
        &["signing", "feeds"]
    };
    for rule in rules {
        let reported = world.approve(
            "approval.grant",
            &grant(serde_json::json!({ "op": "flag", "flag": rule })),
            &page(SITE_BZZ),
        );
        if *rule == "feeds" {
            world.send(reported);
        }
    }
    let text = check_site(
        &mut world.engine,
        &mut world.io,
        1,
        SITE_BZZ,
        SIGNING_FEEDS_MANIFEST,
    );
    let acknowledged = |world: &World| {
        let saved = world.io.manifest_saves.last().unwrap();
        record_in(saved, SITE_BZZ)["acknowledged"]["feeds"]["source"].clone()
    };
    let source = if shared { "sheet" } else { "existing-grant" };
    assert_eq!(acknowledged(&world), source, "{route}");
    if sheet {
        assert!(
            text.contains(r#"["kind",{"string":"consent"}]"#),
            "{route}: asks for signing: {text}"
        );
        let token = token_of(&text).unwrap();
        let individual = decide_params(&token).replace(
            r#""outcome":{"string":"allow"}"#,
            r#""outcome":{"string":"individual"}"#,
        );
        let text = op_text(&mut world.engine, &mut world.io, 2, &individual);
        assert!(!text.contains("error_typed"), "{route}: {text}");
    } else {
        assert!(
            text.contains(r#"["kind",{"string":"ready"}]"#),
            "{route}: feeds acknowledged by the grant on: {text}"
        );
    }
    let granted = |engine: &mut Engine| {
        engine
            .shared_mut()
            .keeper
            .store()
            .feed_granted_on_file(&key)
    };
    if route == "drop" {
        let text = check_site(
            &mut world.engine,
            &mut world.io,
            2,
            SITE_BZZ,
            FEEDS_MANIFEST,
        );
        assert!(!granted(&mut world.engine), "the grant went with signing");
        assert!(
            text.contains(r#"["kind",{"string":"consent"}]"#),
            "asks again: {text}"
        );
        let token = token_of(&text).unwrap();
        let text = op_text(&mut world.engine, &mut world.io, 3, &decide_params(&token));
        assert!(!text.contains("error_typed"), "{text}");
        assert!(
            world
                .engine
                .shared_mut()
                .keeper
                .store()
                .has_feed_grant(&key),
            "made again"
        );
        return;
    }
    if !sheet {
        // "Ask each time" for signing.
        let text = world.manifest_op(
            2,
            &format!(
                r#"{{"op":"use-individual","origin":{{"string":"{SITE_BZZ}"}},"capability":{{"string":"signing"}}}}"#
            ),
            ops::Caller::Chrome,
        );
        assert!(!text.contains("error_typed"), "{route}: {text}");
    }
    assert_eq!(
        granted(&mut world.engine),
        shared,
        "{route}: the grant goes with its last owner only"
    );
    // What `get` returns, and what the store saved.
    let text = world.manifest_op(3, &get_params(SITE_BZZ), ops::Caller::Chrome);
    let got = text
        .split(r#"["acknowledged","#)
        .nth(1)
        .and_then(|rest| rest.split(r#"["revision""#).next())
        .unwrap_or_else(|| panic!("{route}: get returns the acknowledgements: {text}"))
        .to_owned();
    assert!(
        got.contains(r#"["signing",{"object":[["decision",{"string":"individual"}]"#),
        "{route}: get returns signing's individual choice: {got}"
    );
    let saved = world.io.manifest_saves.last().unwrap().clone();
    let record = record_in(&saved, SITE_BZZ);
    let feeds = &record["acknowledged"]["feeds"];
    if shared {
        assert_eq!(feeds["decision"], "managed", "{route}: {record}");
        assert!(
            got.contains(r#"["feeds",{"object":[["decision",{"string":"managed"}]"#),
            "{route}: get returns it: {got}"
        );
    } else {
        assert!(
            feeds.is_null(),
            "{route}: the feeds acknowledgement went: {record}"
        );
        assert!(!got.contains("feeds"), "{route}: get returns none: {got}");
    }
    assert_eq!(
        record["acknowledged"]["signing"]["decision"], "individual",
        "{route}: {record}"
    );
    // After a reload, the next check of the same manifest.
    let feeds_store = durable_feeds(&world.io, &site_feeds());
    let (mut engine, mut io) = restart_over(&world, &saved, feeds_store);
    let text = check_site(&mut engine, &mut io, 4, SITE_BZZ, SIGNING_FEEDS_MANIFEST);
    if shared {
        assert!(
            text.contains(r#"["kind",{"string":"ready"}]"#),
            "{route}: feeds still owns its grant: {text}"
        );
        assert!(engine.shared_mut().keeper.store().has_feed_grant(&key));
    } else {
        assert!(
            text.contains(r#"["kind",{"string":"consent"}]"#),
            "{route}: asks for feeds again: {text}"
        );
        let token = token_of(&text).unwrap();
        let text = op_text(&mut engine, &mut io, 5, &decide_params(&token));
        assert!(!text.contains("error_typed"), "{route}: {text}");
        assert!(
            engine.shared_mut().keeper.store().has_feed_grant(&key),
            "{route}: the allow makes the grant"
        );
    }
}

/// Codex's ninth review, the early debt (found by the explorer, classic
/// seed 132): the user's disconnect of A through `swarm.manifest` waits
/// behind a check of A (and the detach of a rule off the user made while
/// the check's fetch was out); main's direct feed grant, accepted after it, runs
/// first. When the disconnect runs, it owes no revoke of that later grant
/// and takes it back nowhere: A is disconnected, its grant on, no debt on
/// disk, in effect and after a restart.
#[test]
fn ninth_3_a_queued_manifest_disconnect_owes_no_later_direct_grant() {
    queued_disconnect_and_a_later_grant(&mut |_| {});
}

/// [`ninth_3_a_queued_manifest_disconnect_owes_no_later_direct_grant`]'s
/// sequence.
fn queued_disconnect_and_a_later_grant(surroundings: &mut dyn FnMut(&mut World)) {
    let key = JsString::from(SITE_BZZ);
    let mut world = World::new(r#"{"version":1,"records":{}}"#, site_feeds_granted(false));
    surroundings(&mut world);
    world.approve(
        "approval.grant",
        &grant(serde_json::json!({ "op": "connect" })),
        &page(SITE_BZZ),
    );
    world.approve(
        "approval.grant",
        &grant(serde_json::json!({ "op": "flag", "flag": "publish" })),
        &page(SITE_BZZ),
    );
    let fetch = world.check_out(1);
    // The user's rule off: its detach waits behind the check, and the
    // disconnect behind it.
    let reported = world.approve(
        "approval.revoke",
        &revoke(SITE_BZZ, serde_json::json!({ "flag": "publish" })),
        &Context::chrome(),
    );
    world.send(reported);
    let disconnect = format!(r#"{{"op":"disconnect","origin":{{"string":"{SITE_BZZ}"}}}}"#);
    let admitted = world.accept();
    world
        .engine
        .op_numbered(
            &mut world.io,
            0,
            2,
            ops::MANIFEST,
            Some(&disconnect),
            ops::Caller::Chrome,
            admitted,
        )
        .unwrap();
    assert!(
        !world.io.answers.iter().any(|(id, _)| *id == 2),
        "the disconnect waits behind the check"
    );
    let grant_a = format!(r#"{{"op":"grantFeedAccess","key":{{"string":"{SITE_BZZ}"}}}}"#);
    let admitted = world.accept_for(ops::IDENTITIES);
    let text = world.deliver_to(3, ops::IDENTITIES, &grant_a, admitted);
    assert!(!text.contains("error_typed"), "{text}");
    world.fetched(1, fetch, None);
    let text = result_of(world.io.answer_of(2));
    world.engine.written(&mut world.io, 0, 2).unwrap();
    assert_eq!(text, r#"{"result_typed":{"boolean":true}}"#);
    assert!(world.file().entry(SITE_BZZ).is_none(), "disconnected");
    assert!(owed_on_disk(&world).is_empty(), "no debt incurred");
    let store = world.engine.shared_mut().keeper.store().clone();
    assert!(store.has_feed_grant(&key), "the later grant, in effect");
    let on_disk = durable_feeds(&world.io, &site_feeds_granted(false));
    assert!(on_disk.feed_granted_on_file(&key), "on disk");
    let (mut engine, _, _) = restart(&world, on_disk);
    assert!(
        engine.shared_mut().keeper.store().has_feed_grant(&key),
        "after a restart"
    );
}

/// Codex's tenth review: a decision behind only an earlier check of its
/// site (no detach) waits at most `HOLD_WAIT_MS` from its coming, as main's
/// watchdog needs of an immediate method: then it ends `busy`, having made
/// nothing, and the check goes on to answer. A check of another site holds
/// it not at all.
#[test]
fn tenth_1_a_decision_behind_only_a_check_ends_busy_at_its_bound() {
    for same_key in [true, false] {
        let mut world = World::new(r#"{"version":1,"records":{}}"#, FeedStore::empty());
        world.approve(
            "approval.grant",
            &grant(serde_json::json!({ "op": "connect" })),
            &page(SITE_BZZ),
        );
        let token = consent_token(&mut world.engine, &mut world.io, MANIFEST);
        let site = if same_key { SITE_BZZ } else { SITE_B };
        world
            .engine
            .op(
                &mut world.io,
                0,
                2,
                ops::MANIFEST,
                Some(&check_params_for(site)),
                ops::Caller::Shell,
            )
            .unwrap();
        let (fetch, method, _) = world.io.last();
        assert_eq!(method, "shell.swarm_manifest");
        let saves = world.io.manifest_saves.len();
        let admitted = world.accept();
        world
            .engine
            .op_numbered(
                &mut world.io,
                1_000,
                3,
                ops::MANIFEST,
                Some(&decide_params(&token)),
                ops::Caller::Shell,
                admitted,
            )
            .unwrap();
        let answered = |world: &World| world.io.answers.iter().any(|(id, _)| *id == 3);
        let now = 1_000 + HOLD_WAIT_MS;
        if same_key {
            assert!(!answered(&world), "it waits for the check");
            world.engine.tick(&mut world.io, now - 1).unwrap();
            assert!(!answered(&world), "within its bound");
            world.engine.tick(&mut world.io, now).unwrap();
            assert_eq!(error_of(world.io.answer_of(3)).code, ErrorCode::Busy);
            world.engine.written(&mut world.io, now, 3).unwrap();
            assert_eq!(world.io.manifest_saves.len(), saves, "nothing made");
        } else {
            let text = result_of(world.io.answer_of(3));
            assert!(
                text.contains(r#"["allowed",{"boolean":true}]"#),
                "another site's check holds it not: {text}"
            );
            world.engine.written(&mut world.io, 1_000, 3).unwrap();
        }
        for (store, read) in [(world.memory(), "memory"), (world.file(), "the file")] {
            assert_eq!(
                store.flag(SITE_BZZ, SwarmFlag::Publish),
                !same_key,
                "{same_key}: in {read}"
            );
        }
        // The check goes on, and answers.
        let reply = serde_json::json!({
            "status": 200,
            "body_base64": fc_swarm_provider::value::encode_base64(first_file(MANIFEST).as_bytes()),
        })
        .to_string();
        world
            .engine
            .response(&mut world.io, now, fetch, Ok(&reply))
            .unwrap();
        let text = result_of(world.io.answer_of(2));
        world.engine.written(&mut world.io, now, 2).unwrap();
        if same_key {
            assert!(
                text.contains(r#"["kind",{"string":"consent"}]"#),
                "the decision made nothing, so the check asks: {text}"
            );
        }
        assert_eq!(
            (world.engine.memory_used(), world.engine.requests()),
            (0, 0)
        );
    }
}
