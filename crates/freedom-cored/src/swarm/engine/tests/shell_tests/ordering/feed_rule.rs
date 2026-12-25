//! Design 0015, "The feed rule's signer": a site's feed rule covers only
//! the signer it was turned on for. freedom-browser #1629 ("Needs a core
//! change") names four paths where the core changes a site's signer and
//! the browser can't turn the rule off first; each test here runs one of
//! them through the event loop's own path (the vault's approvals and its
//! Swarm grants) and the swarm thread's (the engine), then a page's
//! auto-approved `swarm_createFeed` up to its guard. On main the rule
//! covered whatever signer the site had, so each write went on to the
//! node.

use std::sync::Mutex;

use super::*;
use fc_approval::stores::FeedSigner;
use fc_swarm_provider::machine::Approval;

const SIGNING_MANIFEST: &str = r#"{"schema":"freedom-manifest/1","name":"Freedom Signer","description":"Signs on Swarm","capabilities":{"swarm":{"signing":{"why":"To sign your posts"}}}}"#;

/// Another seed, as deleting the vault and onboarding again gives one
/// (BIP-39's own test phrase).
const OTHER_SEED: &str =
    "legal winner thank year wave sausage worth useful legal winner thank yellow";

const NO_RECORDS: &str = r#"{"version":1,"records":{}}"#;

/// `SITE_BZZ` on its own first key (`app-scoped:site:0`), its feed grant
/// given.
fn site_key_feeds() -> FeedStore {
    let feeds = format!(
        r#"{{"version":2,"nextPublisherKeyIndex":0,"origins":{{"{SITE_BZZ}":{{"activeIdentityId":"app-scoped:site:0","identities":{{"app-scoped:site:0":{{"id":"app-scoped:site:0","mode":"app-scoped","publisherKeyIndex":null,"siteKey":{{"site":"{SITE_BZZ}","index":0}},"walletIndex":null,"label":"Site key 1","createdAt":1,"lastUsedAt":null}}}},"feedGranted":true,"grantedAt":1,"feeds":{{}}}}}}}}"#
    );
    let store = FeedStore::load(Some(feeds.as_bytes()), 0, |_| false).store;
    assert!(
        store.active_signer(&JsString::from(SITE_BZZ)).is_some(),
        "the site signs with its own key"
    );
    store
}

/// The chrome's context.
fn chrome() -> Context {
    Context {
        caller: CallerKind::Chrome,
        page: None,
    }
}

/// The swarm thread's sites' signers published, as the end of its every
/// turn publishes them (and its start).
fn published(world: &mut World) {
    world.engine.shared_mut().sync();
}

/// A page's connect of `SITE_BZZ`, then its feed rule turned on, through
/// the event loop, each change sent to the swarm thread after its answer.
fn connect_and_turn_on(world: &mut World) {
    published(world);
    let changes = world.approve(
        "approval.grant",
        &grant(serde_json::json!({ "op": "connect" })),
        &page(SITE_BZZ),
    );
    world.send(changes);
    turn_on(world);
}

/// The page's feed rule turned on through the event loop.
fn turn_on(world: &mut World) {
    published(world);
    let changes = world.approve(
        "approval.grant",
        &grant(serde_json::json!({ "op": "flag", "flag": "feeds" })),
        &page(SITE_BZZ),
    );
    world.send(changes);
}

/// The event loop's answer to the page's feed rule turned on: its error,
/// if it was refused.
fn turn_on_refused(world: &mut World) -> Option<serde_json::Value> {
    published(world);
    let out = loop_request(
        &world.vault,
        "approval.grant",
        &grant(serde_json::json!({ "op": "flag", "flag": "feeds" })),
        &page(SITE_BZZ),
    );
    out.iter().find_map(|out| match out {
        Out::Send(payload) => {
            let sent: serde_json::Value = serde_json::from_slice(payload).unwrap();
            sent.get("error").cloned()
        }
        _ => None,
    })
}

/// `approval.grants` of `SITE_BZZ`, through the event loop: its record.
fn record(world: &mut World) -> serde_json::Value {
    let out = loop_request(
        &world.vault,
        "approval.grants",
        &serde_json::json!({ "store": "swarm", "key": SITE_BZZ }),
        &chrome(),
    );
    for out in out {
        if let Out::Send(payload) = out {
            let sent: serde_json::Value = serde_json::from_slice(&payload).unwrap();
            return sent["result"]["records"][0].clone();
        }
    }
    panic!("no answer");
}

/// A check of `SITE_BZZ` that mints a consent for `manifest`: its token.
fn consent(world: &mut World, id: u64, manifest: &str) -> String {
    let fetch = world.check_out(id);
    let text = world.fetched(id, fetch, Some(manifest));
    assert!(text.contains(r#"["kind",{"string":"consent"}]"#), "{text}");
    text.split(r#"["token",{"string":""#)
        .nth(1)
        .and_then(|rest| rest.split('"').next())
        .unwrap()
        .to_owned()
}

/// `decide` `allow` of `token`, as `serve` takes it from main: numbered,
/// with the signer the event loop's vault reads for it.
fn decide(world: &mut World, id: u64, token: &str) -> String {
    let params = decide_params(token);
    let admitted = world.accept();
    let signer = world.vault.lock().unwrap().decide_signer(Some(&params));
    world
        .engine
        .op_signed(
            &mut world.io,
            0,
            id,
            ops::MANIFEST,
            Some(&params),
            ops::Caller::Shell,
            admitted,
            signer,
        )
        .unwrap();
    let text = result_of(world.io.answer_of(id));
    world.engine.written(&mut world.io, 0, id).unwrap();
    text
}

/// What a page's auto-approved `swarm_createFeed` of a new feed came to
/// at its guard: `Ok` once it posts the feed's manifest to the node, or
/// the page's answer. The swarm thread's vault asks go to `vault` (the
/// event loop's, or one of another seed).
fn auto_create_feed(world: &mut World, id: u64, vault: &Mutex<Vault>) -> Result<(), String> {
    world
        .engine
        .request(
            &mut world.io,
            0,
            id,
            Ok(Params {
                method: Value::str("swarm_createFeed"),
                params: Value::object([("name", Value::str("blog"))]),
                approval: Some(Approval::Auto),
                deadline_ms: None,
                describe: false,
            }),
            page(SITE_BZZ).page,
        )
        .unwrap();
    let mut seen = 0;
    for _ in 0..32 {
        if let Some((tag, ask)) = world.io.vaults.pop() {
            let answer = vault.lock().unwrap().swarm_vault(&ask);
            world.engine.vaulted(&mut world.io, 0, tag, answer).unwrap();
            continue;
        }
        if world.io.answers.iter().any(|(answered, _)| *answered == id) {
            return Err(format!("{:?}", world.io.answer_of(id)));
        }
        assert!(
            world.io.sent.len() > seen,
            "the request waits on nothing: {:?}",
            world.io.sent
        );
        seen = world.io.sent.len();
        let (call, method, params) = world.io.last();
        let reply = match method {
            "shell.swarm_ready" => r#"{"ok":true}"#.to_owned(),
            "approval.recheck" => r#"{"live":true,"agent":false}"#.to_owned(),
            "shell.swarm_api" if params["form"] == "stamps" => {
                whole_json(200, USABLE_STAMPS.as_bytes())
            }
            "shell.swarm_api" if params["form"] == "feed_manifest" => return Ok(()),
            other => panic!("{other}: {params}"),
        };
        world
            .engine
            .response(&mut world.io, 0, call, Ok(&reply))
            .unwrap();
    }
    panic!("the createFeed never reached its guard");
}

/// The feed rule refused a write it doesn't cover: `not_auto_approved`.
fn not_covered(outcome: Result<(), String>, what: &str) {
    match outcome {
        Ok(()) => panic!("{what}: the write went to the node"),
        Err(answer) => assert!(answer.contains("not_auto_approved"), "{what}: {answer}"),
    }
}

/// The event loop's vault's owner of `SITE_BZZ`'s active key now.
fn owner_now(world: &mut World) -> [u8; 20] {
    let key = world
        .engine
        .shared_mut()
        .keeper
        .store()
        .active_signer(&JsString::from(SITE_BZZ))
        .unwrap();
    world
        .vault
        .lock()
        .unwrap()
        .swarm_owner(key)
        .unwrap()
        .unwrap()
}

/// The control: a rule turned on for the site's signer covers its write,
/// the reads say it is the site's, and the file names the signer.
#[test]
fn a_rule_covers_the_signer_it_was_turned_on_for() {
    let mut world = World::new(NO_RECORDS, site_key_feeds());
    connect_and_turn_on(&mut world);
    let owner = owner_now(&mut world);
    for (store, read) in [(world.memory(), "memory"), (world.file(), "the file")] {
        assert_eq!(
            store.feed_signer(SITE_BZZ),
            Some(FeedSigner::Owner(owner)),
            "{read}"
        );
    }
    let record = record(&mut world);
    assert_eq!(
        record["feedsSigner"],
        fc_approval::stores::feed_signer_text(&owner)
    );
    assert_eq!(record["feedsSignerMatches"], true, "{record}");
    let vault = Arc::clone(&world.vault);
    assert_eq!(auto_create_feed(&mut world, 9, &vault), Ok(()));
}

/// Path 1: a manifest's signing consent gives the site its first signer
/// while its feed rule is on, turned on when it had none. The rule covers
/// nothing, so the new signer's write is refused as with the rule off.
#[test]
fn path_1_a_signing_consents_new_signer_isnt_covered_by_a_rule_on_for_none() {
    let mut world = World::new(NO_RECORDS, FeedStore::empty());
    connect_and_turn_on(&mut world);
    assert_eq!(
        world.memory().feed_signer(SITE_BZZ),
        Some(FeedSigner::Unbound),
        "on for no signer"
    );
    let token = consent(&mut world, 1, SIGNING_MANIFEST);
    let text = decide(&mut world, 2, &token);
    assert!(text.contains(r#"["allowed",{"boolean":true}]"#), "{text}");
    let site = JsString::from(SITE_BZZ);
    let feeds = world.engine.shared_mut().keeper.store().clone();
    assert!(feeds.active_signer(&site).is_some(), "the consent made one");
    assert!(feeds.has_feed_grant(&site));
    for (store, read) in [(world.memory(), "memory"), (world.file(), "the file")] {
        assert!(store.flag(SITE_BZZ, SwarmFlag::Feeds), "{read}: still on");
        assert_eq!(
            store.feed_signer(SITE_BZZ),
            Some(FeedSigner::Unbound),
            "{read}: the consent's signer isn't the rule's"
        );
    }
    let record = record(&mut world);
    assert_eq!(record["feedsSigner"], serde_json::Value::Null, "{record}");
    assert_eq!(record["feedsSignerMatches"], false, "{record}");
    let vault = Arc::clone(&world.vault);
    not_covered(auto_create_feed(&mut world, 9, &vault), "path 1");
}

/// Path 2: the feed store restarts empty (its file unusable), the site's
/// identities gone and its feed rule left on. A signer the site gets
/// afterwards isn't the one the rule was turned on for.
#[test]
fn path_2_a_feed_store_that_restarts_empty_leaves_the_rule_covering_its_old_signer() {
    let mut world = World::new(NO_RECORDS, site_feeds());
    connect_and_turn_on(&mut world);
    let bee = owner_now(&mut world);
    assert_eq!(
        world.memory().feed_signer(SITE_BZZ),
        Some(FeedSigner::Owner(bee)),
        "on for the Bee wallet"
    );
    // The next start: the grants as their file holds them, the feed store
    // empty.
    let World { dir, .. } = world;
    let mut world = World::in_dir(dir, NO_RECORDS, FeedStore::empty());
    published(&mut world);
    assert_eq!(
        world.file().feed_signer(SITE_BZZ),
        Some(FeedSigner::Owner(bee))
    );
    assert_eq!(
        record(&mut world)["feedsSignerMatches"],
        false,
        "no signer now"
    );
    // A signing consent gives the site its own first key.
    let token = consent(&mut world, 1, SIGNING_MANIFEST);
    decide(&mut world, 2, &token);
    assert_ne!(owner_now(&mut world), bee);
    assert_eq!(
        world.memory().feed_signer(SITE_BZZ),
        Some(FeedSigner::Owner(bee))
    );
    let record = record(&mut world);
    assert_eq!(record["feedsSignerMatches"], false, "{record}");
    let vault = Arc::clone(&world.vault);
    not_covered(auto_create_feed(&mut world, 9, &vault), "path 2");
}

/// Path 3: the vault deleted, and onboarding done with another seed. The
/// site's grants and identity stay, and the key the identity names now
/// derives another owner, which the rule wasn't turned on for.
#[test]
fn path_3_another_seed_derives_an_owner_the_rule_doesnt_cover() {
    let mut world = World::new(NO_RECORDS, site_key_feeds());
    connect_and_turn_on(&mut world);
    let owner = owner_now(&mut world);
    // The swarm thread's vault asks now answered by the new seed's vault.
    let other = Arc::new(Mutex::new(crate::vault::tests::unlocked_with(OTHER_SEED)));
    let site = JsString::from(SITE_BZZ);
    let key = world
        .engine
        .shared_mut()
        .keeper
        .store()
        .active_signer(&site)
        .unwrap();
    assert_ne!(
        other.lock().unwrap().swarm_owner(key).unwrap().unwrap(),
        owner,
        "another owner"
    );
    not_covered(auto_create_feed(&mut world, 9, &other), "path 3");
    assert_eq!(
        world.memory().feed_signer(SITE_BZZ),
        Some(FeedSigner::Owner(owner)),
        "the rule stays as it was"
    );
    // The first seed's vault, for the same key, is still covered.
    let vault = Arc::clone(&world.vault);
    assert_eq!(auto_create_feed(&mut world, 10, &vault), Ok(()));
}

/// Path 4: the feed rule is on with no signer when a manifest consent is
/// decided. No revoke is needed first (the browser's would detach the rule
/// from the manifest and fail the consent as stale): the decision goes
/// through, and the signer it makes doesn't inherit the rule. So for a
/// signing consent, and for a feeds consent too: the rule on is the user's
/// own, which the manifest neither makes nor takes (D17), so it keeps its
/// signer, none, and covers nothing until the user turns it on again.
#[test]
fn path_4_a_rule_on_for_no_signer_needs_no_revoke_before_a_decide() {
    for manifest in [SIGNING_MANIFEST, FEEDS_MANIFEST] {
        let what = if manifest == FEEDS_MANIFEST {
            "feeds"
        } else {
            "signing"
        };
        let mut world = World::new(NO_RECORDS, FeedStore::empty());
        connect_and_turn_on(&mut world);
        let token = consent(&mut world, 1, manifest);
        let text = decide(&mut world, 2, &token);
        assert!(
            text.contains(r#"["allowed",{"boolean":true}]"#),
            "{what}: not stale: {text}"
        );
        let site = JsString::from(SITE_BZZ);
        assert!(
            world
                .engine
                .shared_mut()
                .keeper
                .store()
                .active_signer(&site)
                .is_some(),
            "{what}: the decision made a signer"
        );
        for (store, read) in [(world.memory(), "memory"), (world.file(), "the file")] {
            assert!(store.flag(SITE_BZZ, SwarmFlag::Feeds), "{what}, {read}");
            assert_eq!(
                store.feed_signer(SITE_BZZ),
                Some(FeedSigner::Unbound),
                "{what}, {read}: not inherited"
            );
        }
        let vault = Arc::clone(&world.vault);
        not_covered(auto_create_feed(&mut world, 9, &vault), what);
        // Turned on again by the user, it covers the signer the site has.
        turn_on(&mut world);
        assert_eq!(auto_create_feed(&mut world, 10, &vault), Ok(()), "{what}");
    }
}

/// A feeds consent the user allows for a site whose rule is off turns it
/// on for the signer the decision gives the site, which the event loop's
/// vault named as it took the decision.
#[test]
fn a_feeds_consent_turns_the_rule_on_for_the_signer_it_makes() {
    let mut world = World::new(NO_RECORDS, FeedStore::empty());
    published(&mut world);
    let changes = world.approve(
        "approval.grant",
        &grant(serde_json::json!({ "op": "connect" })),
        &page(SITE_BZZ),
    );
    world.send(changes);
    let token = consent(&mut world, 1, FEEDS_MANIFEST);
    decide(&mut world, 2, &token);
    let owner = owner_now(&mut world);
    for (store, read) in [(world.memory(), "memory"), (world.file(), "the file")] {
        assert_eq!(
            store.feed_signer(SITE_BZZ),
            Some(FeedSigner::Owner(owner)),
            "{read}"
        );
    }
    assert_eq!(record(&mut world)["feedsSignerMatches"], true);
    let vault = Arc::clone(&world.vault);
    assert_eq!(auto_create_feed(&mut world, 9, &vault), Ok(()));
}

/// A feeds consent decided while the event loop's vault is locked: the
/// loop can't name the signer, so the rule the decision turns on covers
/// nothing, and the write is refused.
#[test]
fn a_feeds_consent_decided_while_locked_covers_nothing() {
    let mut world = World::new(NO_RECORDS, FeedStore::empty());
    published(&mut world);
    let changes = world.approve(
        "approval.grant",
        &grant(serde_json::json!({ "op": "connect" })),
        &page(SITE_BZZ),
    );
    world.send(changes);
    let token = consent(&mut world, 1, FEEDS_MANIFEST);
    let _ = world.vault.lock().unwrap().lock();
    decide(&mut world, 2, &token);
    assert_eq!(
        world.memory().feed_signer(SITE_BZZ),
        Some(FeedSigner::Unbound)
    );
    let unlocked = Arc::new(Mutex::new(crate::vault::tests::unlocked()));
    not_covered(auto_create_feed(&mut world, 9, &unlocked), "locked decide");
}

/// The one-time migration: a rule written with no signer (the reference's
/// form) binds on its first use to the site's one active signer, while the
/// feed store is read, and the write goes on; the file then names it, and
/// another seed's owner is refused from then on.
#[test]
fn a_legacy_rule_binds_on_first_use() {
    let mut world = World::new(NO_RECORDS, site_key_feeds());
    published(&mut world);
    let changes = world.approve(
        "approval.grant",
        &grant(serde_json::json!({ "op": "connect" })),
        &page(SITE_BZZ),
    );
    world.send(changes);
    // The rule as a reference writer leaves it.
    {
        let shared = world.engine.shared_mut();
        let mut grants = shared.grants.lock().unwrap();
        let _ = grants.set_flag(SITE_BZZ, SwarmFlag::Feeds, true);
    }
    assert_eq!(
        world.memory().feed_signer(SITE_BZZ),
        Some(FeedSigner::Legacy)
    );
    assert!(record(&mut world).get("feedsSignerMatches").is_none());
    let owner = owner_now(&mut world);
    let vault = Arc::clone(&world.vault);
    assert_eq!(auto_create_feed(&mut world, 9, &vault), Ok(()));
    for (store, read) in [(world.memory(), "memory"), (world.file(), "the file")] {
        assert_eq!(
            store.feed_signer(SITE_BZZ),
            Some(FeedSigner::Owner(owner)),
            "{read}: bound"
        );
    }
    let other = Arc::new(Mutex::new(crate::vault::tests::unlocked_with(OTHER_SEED)));
    not_covered(auto_create_feed(&mut world, 10, &other), "bound already");
}

/// A legacy rule binds only while the feed store is read: one the thread
/// can't read covers nothing, and stays unbound.
#[test]
fn a_legacy_rule_covers_nothing_while_the_feed_store_is_unread() {
    let mut world = World::new(NO_RECORDS, site_key_feeds());
    published(&mut world);
    let changes = world.approve(
        "approval.grant",
        &grant(serde_json::json!({ "op": "connect" })),
        &page(SITE_BZZ),
    );
    world.send(changes);
    {
        let shared = world.engine.shared_mut();
        let _ = shared
            .grants
            .lock()
            .unwrap()
            .set_flag(SITE_BZZ, SwarmFlag::Feeds, true);
        shared.keeper = Keeper::with_evidence(site_key_feeds(), false);
    }
    let vault = Arc::clone(&world.vault);
    let outcome = auto_create_feed(&mut world, 9, &vault);
    assert!(outcome.is_err(), "nothing went to the node");
    assert_eq!(
        world.memory().feed_signer(SITE_BZZ),
        Some(FeedSigner::Legacy),
        "not bound"
    );
}

/// Unread stores fail closed: while the swarm thread can't read the feed
/// store, the event loop can't name the site's signer, so a rule turned on
/// then covers nothing (a user's change is refused before it, `storage`,
/// where the loop shares the thread's view of the stores, as `serve`'s
/// does). Once the store reads, its write is still refused.
#[test]
fn a_rule_turned_on_while_the_feed_store_is_unread_covers_nothing() {
    let mut world = World::new(NO_RECORDS, site_key_feeds());
    published(&mut world);
    let changes = world.approve(
        "approval.grant",
        &grant(serde_json::json!({ "op": "connect" })),
        &page(SITE_BZZ),
    );
    world.send(changes);
    world.engine.shared_mut().feeds_unread = true;
    turn_on(&mut world);
    for (store, read) in [(world.memory(), "memory"), (world.file(), "the file")] {
        assert_eq!(
            store.feed_signer(SITE_BZZ),
            Some(FeedSigner::Unbound),
            "{read}"
        );
    }
    world.engine.shared_mut().feeds_unread = false;
    published(&mut world);
    assert_eq!(record(&mut world)["feedsSignerMatches"], false);
    let vault = Arc::clone(&world.vault);
    not_covered(
        auto_create_feed(&mut world, 9, &vault),
        "unread at the grant",
    );
}

/// While the vault is locked, the owner of the site's key can't be named,
/// so turning the rule on is refused (`vault_locked`), nothing written,
/// and the reads can't tell whether a bound rule is the site's.
#[test]
fn turning_the_rule_on_while_the_vault_is_locked_is_refused() {
    let mut world = World::new(NO_RECORDS, site_key_feeds());
    published(&mut world);
    let changes = world.approve(
        "approval.grant",
        &grant(serde_json::json!({ "op": "connect" })),
        &page(SITE_BZZ),
    );
    world.send(changes);
    let before = std::fs::read(world.dir.path().join("swarm-permissions.json")).unwrap();
    let _ = world.vault.lock().unwrap().lock();
    let error = turn_on_refused(&mut world).expect("refused");
    assert_eq!(error["code"], "vault_locked", "{error}");
    assert_eq!(error["data"]["reason"], "feed_signer_locked", "{error}");
    assert!(!world.memory().flag(SITE_BZZ, SwarmFlag::Feeds));
    assert_eq!(
        std::fs::read(world.dir.path().join("swarm-permissions.json")).unwrap(),
        before,
        "nothing written"
    );
    // A rule bound before, read while locked: no match reported.
    {
        let shared = world.engine.shared_mut();
        let _ = shared
            .grants
            .lock()
            .unwrap()
            .set_feed_rule(SITE_BZZ, Some(&[0x22; 20]));
    }
    let record = record(&mut world);
    assert!(record.get("feedsSignerMatches").is_none(), "{record}");
}

/// Before the swarm thread first publishes the sites' signers (the feed
/// store moved at the hello), none is known: a rule turned on covers
/// nothing. (A user's change is refused then, the stores pending, where the
/// loop shares the thread's view of them.)
#[test]
fn before_the_threads_first_publish_a_rule_covers_nothing() {
    let mut world = World::new(NO_RECORDS, site_key_feeds());
    published(&mut world);
    let changes = world.approve(
        "approval.grant",
        &grant(serde_json::json!({ "op": "connect" })),
        &page(SITE_BZZ),
    );
    world.send(changes);
    world.engine.shared_mut().ledger.unpublish_signers();
    let changes = world.approve(
        "approval.grant",
        &grant(serde_json::json!({ "op": "flag", "flag": "feeds" })),
        &page(SITE_BZZ),
    );
    world.send(changes);
    assert_eq!(
        world.memory().feed_signer(SITE_BZZ),
        Some(FeedSigner::Unbound)
    );
}

/// The reads follow the site's signer: a rule bound to the site's key
/// matches; once the site switches identity it doesn't, and its write is
/// refused; switched back, it matches again.
#[test]
fn the_reads_say_whether_the_rule_covers_the_sites_signer_now() {
    let mut world = World::new(NO_RECORDS, site_key_feeds());
    connect_and_turn_on(&mut world);
    assert_eq!(record(&mut world)["feedsSignerMatches"], true);
    // The Bee wallet made active, as main's feed prompt's ensure does.
    let ensure = r#"{"op":"ensureAntWalletIdentity","key":{"string":"__SITE__"},"options":{"object":[["activate",{"boolean":true}]]}}"#
        .replace("__SITE__", SITE_BZZ);
    let admitted = world.accept_for(ops::IDENTITIES);
    world.deliver_as(1, ops::IDENTITIES, &ensure, admitted, ops::Caller::Shell);
    published(&mut world);
    assert_eq!(record(&mut world)["feedsSignerMatches"], false);
    let vault = Arc::clone(&world.vault);
    not_covered(auto_create_feed(&mut world, 9, &vault), "another identity");
    let activate = r#"{"op":"activateIdentity","key":{"string":"__SITE__"},"identity_id":{"string":"app-scoped:site:0"}}"#
        .replace("__SITE__", SITE_BZZ);
    let admitted = world.accept_for(ops::IDENTITIES);
    world.deliver_as(2, ops::IDENTITIES, &activate, admitted, ops::Caller::Shell);
    published(&mut world);
    assert_eq!(record(&mut world)["feedsSignerMatches"], true);
    assert_eq!(auto_create_feed(&mut world, 10, &vault), Ok(()));
}
