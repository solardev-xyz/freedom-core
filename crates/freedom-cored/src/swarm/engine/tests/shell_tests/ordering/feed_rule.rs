//! Design 0015, "The rule's signer": a site's feed rule, and its signing
//! rule, cover only the signer they were turned on for. freedom-browser
//! #1629 ("Needs a core change") names four paths where the core changes a
//! site's signer and the browser can't turn the rule off first, and
//! Codex's review of #753 more (a feed under another identity, a vault
//! replaced while a write waits, a rule with no recorded owner, the signing
//! rule's own). Each test runs the event loop's own path (the vault's
//! approvals and its Swarm grants) and the swarm thread's (the engine),
//! then a page's automatic write up to the node. On main the rule covered
//! whatever signer the site had, so each write went on.

use std::collections::BTreeSet;
use std::sync::Mutex;

use super::*;
use fc_approval::stores::RuleSigner;
use fc_swarm_provider::machine::Approval;

const SIGNING_MANIFEST: &str = r#"{"schema":"freedom-manifest/1","name":"Freedom Signer","description":"Signs on Swarm","capabilities":{"swarm":{"signing":{"why":"To sign your posts"}}}}"#;

/// Another seed, as deleting the vault and onboarding again gives one
/// (BIP-39's own test phrase).
const OTHER_SEED: &str =
    "legal winner thank year wave sausage worth useful legal winner thank yellow";

const NO_RECORDS: &str = r#"{"version":1,"records":{}}"#;

const FEEDS: SwarmFlag = SwarmFlag::Feeds;
const SIGNING: SwarmFlag = SwarmFlag::Signing;

/// A site identity's record: its own key number `n`.
fn site_identity(n: u32) -> String {
    format!(
        r#""app-scoped:site:{n}":{{"id":"app-scoped:site:{n}","mode":"app-scoped","publisherKeyIndex":null,"siteKey":{{"site":"{SITE_BZZ}","index":{n}}},"walletIndex":null,"label":"Site key {n}","createdAt":1,"lastUsedAt":null}}"#
    )
}

const BEE: &str = r#""bee-wallet":{"id":"bee-wallet","mode":"bee-wallet","publisherKeyIndex":null,"walletIndex":null,"label":"Bee","createdAt":1,"lastUsedAt":null}"#;

/// `SITE_BZZ`'s feed store: `identities` (records), `active` the active
/// one's id, its feed grant given, and `feeds`.
fn feeds_of(identities: &[String], active: &str, feeds: &str) -> FeedStore {
    let text = format!(
        r#"{{"version":2,"nextPublisherKeyIndex":0,"origins":{{"{SITE_BZZ}":{{"activeIdentityId":"{active}","identities":{{{}}},"feedGranted":true,"grantedAt":1,"feeds":{{{feeds}}}}}}}}}"#,
        identities.join(",")
    );
    let store = FeedStore::load(Some(text.as_bytes()), 0, |_| false).store;
    assert!(
        store.active_signer(&JsString::from(SITE_BZZ)).is_some(),
        "the site signs with {active}"
    );
    store
}

/// `SITE_BZZ` on its own first key (`app-scoped:site:0`), its feed grant
/// given.
fn site_key_feeds() -> FeedStore {
    feeds_of(&[site_identity(0)], "app-scoped:site:0", "")
}

/// A feed's record under identity `id`.
fn feed_record(name: &str, id: &str) -> String {
    format!(
        r#""{name}":{{"topic":"{}","owner":"0x0000000000000000000000000000000000000000","manifestReference":"{}","identityId":"{id}","createdAt":1,"updatedAt":1}}"#,
        "77".repeat(32),
        "cd".repeat(32)
    )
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

/// A page's connect of `SITE_BZZ` through the event loop.
fn connect(world: &mut World) {
    published(world);
    let changes = world.approve(
        "approval.grant",
        &grant(serde_json::json!({ "op": "connect" })),
        &page(SITE_BZZ),
    );
    world.send(changes);
}

/// The page's `flag` rule turned on through the event loop (the user's
/// "Always allow"), its change sent to the swarm thread after the answer.
fn turn_on(world: &mut World, flag: SwarmFlag) {
    published(world);
    let changes = world.approve(
        "approval.grant",
        &grant(serde_json::json!({ "op": "flag", "flag": flag.name() })),
        &page(SITE_BZZ),
    );
    world.send(changes);
}

/// A page's connect, then its feed rule turned on.
fn connect_and_turn_on(world: &mut World) {
    connect(world);
    turn_on(world, FEEDS);
}

/// The event loop's answer to the page's `flag` rule turned on: its
/// error, if it was refused.
fn turn_on_refused(world: &mut World, flag: SwarmFlag) -> Option<serde_json::Value> {
    published(world);
    let out = loop_request(
        &world.vault,
        "approval.grant",
        &grant(serde_json::json!({ "op": "flag", "flag": flag.name() })),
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

/// What a page's automatic `method` came to: `Ok` with the form of the
/// upload it reached (`feed_manifest`, `soc_up`), or the page's answer.
/// The swarm thread's owner asks go to `owners`, its signatures to
/// `signer` (the event loop's vault, or one of another seed).
fn auto_write(
    world: &mut World,
    id: u64,
    method: &str,
    params: Value,
    owners: &Mutex<Vault>,
    signer: &Mutex<Vault>,
) -> Result<String, String> {
    write_as(
        world,
        id,
        method,
        params,
        (Approval::Auto, None),
        owners,
        signer,
    )
}

/// [`auto_write`], approved as `approval` says: by a rule, or by the user
/// for an owner (design 0015, "The approved owner") or none.
fn write_as(
    world: &mut World,
    id: u64,
    method: &str,
    params: Value,
    approval: (Approval, Option<[u8; 20]>),
    owners: &Mutex<Vault>,
    signer: &Mutex<Vault>,
) -> Result<String, String> {
    world
        .engine
        .request(
            &mut world.io,
            0,
            id,
            Ok(Params {
                method: Value::str(method),
                params,
                approval: Some(approval.0),
                approved_owner: approval.1,
                deadline_ms: None,
                describe: false,
                check: false,
            }),
            page(SITE_BZZ).page,
        )
        .unwrap();
    let mut seen = 0;
    for _ in 0..48 {
        if let Some((tag, ask)) = world.io.vaults.pop() {
            let vault = match ask {
                VaultAsk::Sign(_) => signer,
                _ => owners,
            };
            let answer = vault.lock().unwrap().swarm_vault(&ask);
            world.engine.vaulted(&mut world.io, 0, tag, answer).unwrap();
            continue;
        }
        if world.io.answers.iter().any(|(answered, _)| *answered == id) {
            return Err(match world.io.answer_of(id) {
                Answer::Result(text) => text,
                other => format!("{other:?}"),
            });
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
            "shell.swarm_api"
                if params["form"] == "feed_manifest" || params["form"] == "soc_up" =>
            {
                return Ok(params["form"].as_str().unwrap().to_owned());
            }
            other => panic!("{other}: {params}"),
        };
        world
            .engine
            .response(&mut world.io, 0, call, Ok(&reply))
            .unwrap();
    }
    panic!("the write never reached its upload");
}

/// A page's automatic `swarm_createFeed` of a new feed, its vault asks
/// answered by `vault`.
fn auto_create_feed(world: &mut World, id: u64, vault: &Mutex<Vault>) -> Result<String, String> {
    let params = Value::object([("name", Value::str("blog"))]);
    auto_write(world, id, "swarm_createFeed", params, vault, vault)
}

/// A page's automatic `swarm_writeSingleOwnerChunk`.
fn auto_soc(
    world: &mut World,
    id: u64,
    owners: &Mutex<Vault>,
    signer: &Mutex<Vault>,
) -> Result<String, String> {
    let data = Value::Bytes(fc_swarm_provider::value::Bytes {
        len: 2,
        kind: fc_swarm_provider::value::BytesKind::Uint8Array,
        source: fc_swarm_provider::value::Source::Inline(b"hi".to_vec()),
        data: true,
    });
    let params = Value::object([("identifier", Value::str(&"ab".repeat(32))), ("data", data)]);
    auto_write(
        world,
        id,
        "swarm_writeSingleOwnerChunk",
        params,
        owners,
        signer,
    )
}

/// An address as the refusal's data and the grants hold it.
fn text(owner: &[u8; 20]) -> String {
    fc_approval::stores::signer_text(owner)
}

/// `rule`'s refusal: `not_auto_approved`, naming the rule, the owner it
/// names (none for `None`) and the write's.
fn refused(
    outcome: Result<String, String>,
    rule: &str,
    expected: Option<&[u8; 20]>,
    actual: &[u8; 20],
    what: &str,
) {
    let answer = match outcome {
        Ok(form) => panic!("{what}: the write reached {form}"),
        Err(answer) => answer,
    };
    assert!(answer.contains("not_auto_approved"), "{what}: {answer}");
    assert!(
        answer.contains(&format!(r#"["rule",{{"string":"{rule}"}}]"#)),
        "{what}: {answer}"
    );
    let expected = match expected {
        Some(owner) => format!(r#"["expected",{{"string":"{}"}}]"#, text(owner)),
        None => r#"["expected",{"null":true}]"#.to_owned(),
    };
    assert!(answer.contains(&expected), "{what}: {expected} in {answer}");
    let actual = format!(r#"["actual",{{"string":"{}"}}]"#, text(actual));
    assert!(answer.contains(&actual), "{what}: {actual} in {answer}");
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

/// The event loop's vault's owner of `key`.
fn owner_of(world: &World, key: fc_swarm_provider::machine::SignKey) -> [u8; 20] {
    world
        .vault
        .lock()
        .unwrap()
        .swarm_owner(key)
        .unwrap()
        .unwrap()
}

/// `flag`'s rule's signer in memory and in the file, each `want`.
fn signer_is(world: &mut World, flag: SwarmFlag, want: Option<RuleSigner>, what: &str) {
    for (store, read) in [(world.memory(), "memory"), (world.file(), "the file")] {
        assert_eq!(store.rule_signer(SITE_BZZ, flag), want, "{what}, in {read}");
    }
}

/// The control: a rule turned on for the site's signer covers its write,
/// the reads say it is the site's, and the file names the signer.
#[test]
fn a_rule_covers_the_signer_it_was_turned_on_for() {
    let mut world = World::new(NO_RECORDS, site_key_feeds());
    connect_and_turn_on(&mut world);
    let owner = owner_now(&mut world);
    signer_is(&mut world, FEEDS, Some(RuleSigner::Owner(owner)), "bound");
    let record = record(&mut world);
    assert_eq!(record["feedsSigner"], text(&owner));
    assert_eq!(record["feedsSignerMatches"], true, "{record}");
    assert!(
        record.get("signingSignerMatches").is_none(),
        "off: {record}"
    );
    let vault = Arc::clone(&world.vault);
    assert_eq!(
        auto_create_feed(&mut world, 9, &vault),
        Ok("feed_manifest".to_owned())
    );
}

/// Path 1: a manifest's signing consent gives the site its first signer
/// while its feed rule is on, turned on when it had none: by the core
/// (`null`) or by a reference writer (no field). The rule covers nothing,
/// so the new signer's write is refused, naming no expected owner.
#[test]
fn path_1_a_signing_consents_new_signer_isnt_covered_by_a_rule_on_for_none() {
    for reference in [false, true] {
        let what = if reference { "no field" } else { "null" };
        let mut world = World::new(NO_RECORDS, FeedStore::empty());
        connect(&mut world);
        if reference {
            let _ = world
                .engine
                .shared_mut()
                .grants
                .lock()
                .unwrap()
                .set_flag(SITE_BZZ, FEEDS, true);
        } else {
            turn_on(&mut world, FEEDS);
        }
        // In memory (a reference writer's rule isn't written here).
        assert_eq!(
            world.memory().rule_signer(SITE_BZZ, FEEDS),
            Some(RuleSigner::Unbound),
            "{what}"
        );
        let token = consent(&mut world, 1, SIGNING_MANIFEST);
        let text = decide(&mut world, 2, &token);
        assert!(text.contains(r#"["allowed",{"boolean":true}]"#), "{text}");
        let owner = owner_now(&mut world);
        signer_is(&mut world, FEEDS, Some(RuleSigner::Unbound), what);
        let record = record(&mut world);
        assert_eq!(record["feedsSignerMatches"], false, "{what}: {record}");
        let vault = Arc::clone(&world.vault);
        refused(
            auto_create_feed(&mut world, 9, &vault),
            "feeds",
            None,
            &owner,
            what,
        );
    }
}

/// Path 2: the feed store restarts empty (its file unusable), the site's
/// identities gone and its feed rule left on. A signer the site gets
/// afterwards isn't the one the rule was turned on for.
#[test]
fn path_2_a_feed_store_that_restarts_empty_leaves_the_rule_covering_its_old_signer() {
    let mut world = World::new(NO_RECORDS, site_feeds());
    connect_and_turn_on(&mut world);
    let bee = owner_now(&mut world);
    signer_is(
        &mut world,
        FEEDS,
        Some(RuleSigner::Owner(bee)),
        "Bee wallet",
    );
    // The next start: the grants as their file holds them, the feed store
    // empty.
    let World { dir, .. } = world;
    let mut world = World::in_dir(dir, NO_RECORDS, FeedStore::empty());
    published(&mut world);
    assert_eq!(record(&mut world)["feedsSignerMatches"], false, "no signer");
    let token = consent(&mut world, 1, SIGNING_MANIFEST);
    decide(&mut world, 2, &token);
    let owner = owner_now(&mut world);
    assert_ne!(owner, bee);
    signer_is(&mut world, FEEDS, Some(RuleSigner::Owner(bee)), "kept");
    assert_eq!(record(&mut world)["feedsSignerMatches"], false);
    let vault = Arc::clone(&world.vault);
    refused(
        auto_create_feed(&mut world, 9, &vault),
        "feeds",
        Some(&bee),
        &owner,
        "path 2",
    );
}

/// Path 3: the vault deleted, and onboarding done with another seed. The
/// site's grants and identity stay, and the key the identity names now
/// derives another owner, which the rule wasn't turned on for. A rule with
/// no recorded owner (Codex's review of #753: the seed changed before its
/// first use) covers nothing either: it never binds to who is active now.
#[test]
fn path_3_another_seed_derives_an_owner_the_rule_doesnt_cover() {
    let other = Arc::new(Mutex::new(crate::vault::tests::unlocked_with(OTHER_SEED)));
    let key = site_key_feeds()
        .active_signer(&JsString::from(SITE_BZZ))
        .unwrap();
    let new_owner = other.lock().unwrap().swarm_owner(key).unwrap().unwrap();
    // Bound under the first seed.
    let mut world = World::new(NO_RECORDS, site_key_feeds());
    connect_and_turn_on(&mut world);
    let owner = owner_now(&mut world);
    assert_ne!(new_owner, owner, "another owner");
    refused(
        auto_create_feed(&mut world, 9, &other),
        "feeds",
        Some(&owner),
        &new_owner,
        "bound",
    );
    signer_is(&mut world, FEEDS, Some(RuleSigner::Owner(owner)), "kept");
    let vault = Arc::clone(&world.vault);
    assert_eq!(
        auto_create_feed(&mut world, 10, &vault),
        Ok("feed_manifest".to_owned()),
        "the first seed's"
    );
    // A rule a reference writer turned on, never used, the seed changed:
    // covered for neither seed.
    let mut world = World::new(NO_RECORDS, site_key_feeds());
    connect(&mut world);
    let _ = world
        .engine
        .shared_mut()
        .grants
        .lock()
        .unwrap()
        .set_flag(SITE_BZZ, FEEDS, true);
    refused(
        auto_create_feed(&mut world, 9, &other),
        "feeds",
        None,
        &new_owner,
        "no field, another seed",
    );
    let vault = Arc::clone(&world.vault);
    refused(
        auto_create_feed(&mut world, 10, &vault),
        "feeds",
        None,
        &owner,
        "no field, the same seed",
    );
    assert_eq!(
        world.memory().rule_signer(SITE_BZZ, FEEDS),
        Some(RuleSigner::Unbound),
        "never bound"
    );
    // The user's "Always allow" records the owner, and covers from then on.
    turn_on(&mut world, FEEDS);
    signer_is(&mut world, FEEDS, Some(RuleSigner::Owner(owner)), "granted");
    assert_eq!(
        auto_create_feed(&mut world, 11, &vault),
        Ok("feed_manifest".to_owned())
    );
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
        let owner = owner_now(&mut world);
        signer_is(&mut world, FEEDS, Some(RuleSigner::Unbound), what);
        let vault = Arc::clone(&world.vault);
        refused(
            auto_create_feed(&mut world, 9, &vault),
            "feeds",
            None,
            &owner,
            what,
        );
        // Turned on again by the user, it covers the signer the site has.
        turn_on(&mut world, FEEDS);
        assert_eq!(
            auto_create_feed(&mut world, 10, &vault),
            Ok("feed_manifest".to_owned()),
            "{what}"
        );
    }
}

/// A feeds consent the user allows for a site whose rule is off turns it
/// on for the signer the decision gives the site, which the event loop's
/// vault named as it took the decision.
#[test]
fn a_feeds_consent_turns_the_rule_on_for_the_signer_it_makes() {
    let mut world = World::new(NO_RECORDS, FeedStore::empty());
    connect(&mut world);
    let token = consent(&mut world, 1, FEEDS_MANIFEST);
    decide(&mut world, 2, &token);
    let owner = owner_now(&mut world);
    signer_is(&mut world, FEEDS, Some(RuleSigner::Owner(owner)), "decided");
    assert_eq!(record(&mut world)["feedsSignerMatches"], true);
    let vault = Arc::clone(&world.vault);
    assert_eq!(
        auto_create_feed(&mut world, 9, &vault),
        Ok("feed_manifest".to_owned())
    );
}

/// Allow all while the vault is locked (main decides before it unlocks):
/// the loop can't name the signer, so the rule the decision turns on is
/// recorded for none and covers nothing. The user's "Always allow" once
/// unlocked is a regrant on the ordinary path, never skipped for a rule
/// already on: it records the owner, and the write goes on.
#[test]
fn a_feeds_consent_decided_while_locked_covers_nothing_until_granted_again() {
    let mut world = World::new(NO_RECORDS, FeedStore::empty());
    connect(&mut world);
    let token = consent(&mut world, 1, FEEDS_MANIFEST);
    let _ = world.vault.lock().unwrap().lock();
    decide(&mut world, 2, &token);
    signer_is(&mut world, FEEDS, Some(RuleSigner::Unbound), "locked");
    let unlocked = Arc::new(Mutex::new(crate::vault::tests::unlocked()));
    let owner = {
        let key = world
            .engine
            .shared_mut()
            .keeper
            .store()
            .active_signer(&JsString::from(SITE_BZZ))
            .unwrap();
        unlocked.lock().unwrap().swarm_owner(key).unwrap().unwrap()
    };
    refused(
        auto_create_feed(&mut world, 9, &unlocked),
        "feeds",
        None,
        &owner,
        "locked decide",
    );
    // Unlocked: the regrant binds the owner, on the ordinary path (the
    // user's change, which detaches the manifest's ownership of the rule).
    crate::vault::tests::unlock_again(&mut world.vault.lock().unwrap());
    turn_on(&mut world, FEEDS);
    signer_is(&mut world, FEEDS, Some(RuleSigner::Owner(owner)), "granted");
    let vault = Arc::clone(&world.vault);
    assert_eq!(
        auto_create_feed(&mut world, 10, &vault),
        Ok("feed_manifest".to_owned())
    );
}

/// A regrant for another owner: the rule bound to one identity's owner,
/// the site now on another, the user's "Always allow" binds the rule again
/// to the one active now, though the flag was already on.
#[test]
fn a_regrant_binds_the_rule_to_the_signer_active_now() {
    let feeds = feeds_of(&[site_identity(0), BEE.to_owned()], "app-scoped:site:0", "");
    let mut world = World::new(NO_RECORDS, feeds);
    connect_and_turn_on(&mut world);
    let first = owner_now(&mut world);
    activate(&mut world, 1, "bee-wallet");
    let bee = owner_now(&mut world);
    assert_eq!(record(&mut world)["feedsSignerMatches"], false);
    let vault = Arc::clone(&world.vault);
    refused(
        auto_create_feed(&mut world, 9, &vault),
        "feeds",
        Some(&first),
        &bee,
        "before",
    );
    turn_on(&mut world, FEEDS);
    signer_is(&mut world, FEEDS, Some(RuleSigner::Owner(bee)), "again");
    assert_eq!(record(&mut world)["feedsSignerMatches"], true);
    assert_eq!(
        auto_create_feed(&mut world, 10, &vault),
        Ok("feed_manifest".to_owned())
    );
}

/// `id` made the site's active identity, as main's feed prompt does.
fn activate(world: &mut World, request: u64, id: &str) {
    let params = format!(
        r#"{{"op":"activateIdentity","key":{{"string":"{SITE_BZZ}"}},"identity_id":{{"string":"{id}"}}}}"#
    );
    let admitted = world.accept_for(ops::IDENTITIES);
    world.deliver_as(
        request,
        ops::IDENTITIES,
        &params,
        admitted,
        ops::Caller::Shell,
    );
    published(world);
}

/// Codex's review of #753, the per-feed decision: feed X was made under
/// identity A; the site then made B active, and the user allowed new feeds
/// under B. An update of X signs with A, the identity X was made under, so
/// the rule for B doesn't cover it: refused as soon as A's owner is known,
/// naming both owners, before anything of it is made; a new feed, made
/// under B, is covered. The site-level read says the rule is the site's.
#[test]
fn a_feed_made_under_another_identity_isnt_covered_by_the_rule_for_the_active_one() {
    let site_key = fc_swarm_provider::machine::SignKey::SitePublisher(
        fc_swarm_provider::site_keys::SiteKey::publisher(SITE_BZZ, 0.0),
    );
    let a = owner_of(&World::new(NO_RECORDS, site_key_feeds()), site_key);
    // Its record names A's key, or it would be another wallet's feed.
    let x = feed_record("x", "app-scoped:site:0").replace(&text(&[0; 20]), &text(&a));
    let feeds = feeds_of(&[site_identity(0), BEE.to_owned()], "bee-wallet", &x);
    let mut world = World::new(NO_RECORDS, feeds);
    connect_and_turn_on(&mut world);
    let bee = owner_now(&mut world);
    assert_eq!(owner_of(&world, site_key), a);
    assert_eq!(record(&mut world)["feedsSignerMatches"], true);
    let vault = Arc::clone(&world.vault);
    for (method, params) in [
        (
            "swarm_updateFeed",
            Value::object([
                ("feedId", Value::str("x")),
                ("reference", Value::str(&"ef".repeat(32))),
            ]),
        ),
        (
            "swarm_writeFeedEntry",
            Value::object([("name", Value::str("x")), ("data", Value::str("hi"))]),
        ),
    ] {
        let statements = world.io.statements.len();
        refused(
            auto_write(&mut world, 9, method, params, &vault, &vault),
            "feeds",
            Some(&bee),
            &a,
            method,
        );
        assert_eq!(world.io.statements.len(), statements, "{method}: no row");
    }
    assert_eq!(
        auto_create_feed(&mut world, 10, &vault),
        Ok("feed_manifest".to_owned()),
        "a new feed, under B"
    );
}

/// Codex's ordering for #753: an unlocked feeds decision plans the rule's
/// enable for a site with no identity, and a page's direct "Always allow"
/// turns the rule on (for none: the site has no signer yet) before the
/// decision's journal is published. The enable finds the rule on, and the
/// user's binding stands: the decision's signer doesn't replace it.
#[test]
fn a_decisions_enable_keeps_a_rule_the_user_turned_on_before_its_journal() {
    let mut world = World::new(NO_RECORDS, FeedStore::empty());
    connect(&mut world);
    let token = consent(&mut world, 1, FEEDS_MANIFEST);
    let params = decide_params(&token);
    let admitted = world.accept();
    let signer = world.vault.lock().unwrap().decide_signer(Some(&params));
    assert!(signer.is_some(), "the decision's signer named");
    let reported = Arc::new(Mutex::new(Vec::new()));
    {
        let (vault, reported) = (Arc::clone(&world.vault), Arc::clone(&reported));
        world.engine.shared_mut().before_publish = Some(Box::new(move || {
            let out = loop_request(
                &vault,
                "approval.grant",
                &grant(serde_json::json!({ "op": "flag", "flag": "feeds" })),
                &page(SITE_BZZ),
            );
            reported
                .lock()
                .unwrap()
                .extend(changes_of(out, "approval.grant"));
        }));
    }
    world
        .engine
        .op_signed(
            &mut world.io,
            0,
            2,
            ops::MANIFEST,
            Some(&params),
            ops::Caller::Shell,
            admitted,
            signer,
        )
        .unwrap();
    let text = result_of(world.io.answer_of(2));
    world.engine.written(&mut world.io, 0, 2).unwrap();
    assert!(text.contains(r#"["allowed",{"boolean":true}]"#), "{text}");
    assert!(!reported.lock().unwrap().is_empty(), "the page's grant ran");
    signer_is(
        &mut world,
        FEEDS,
        Some(RuleSigner::Unbound),
        "the user's binding",
    );
    let changes = std::mem::take(&mut *reported.lock().unwrap());
    world.send(changes);
    signer_is(
        &mut world,
        FEEDS,
        Some(RuleSigner::Unbound),
        "after its detach",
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
    connect(&mut world);
    world.engine.shared_mut().feeds_unread = true;
    turn_on(&mut world, FEEDS);
    signer_is(&mut world, FEEDS, Some(RuleSigner::Unbound), "unread");
    world.engine.shared_mut().feeds_unread = false;
    published(&mut world);
    assert_eq!(record(&mut world)["feedsSignerMatches"], false);
    let owner = owner_now(&mut world);
    let vault = Arc::clone(&world.vault);
    refused(
        auto_create_feed(&mut world, 9, &vault),
        "feeds",
        None,
        &owner,
        "unread at the grant",
    );
}

/// While the vault is locked, the owner of the site's key can't be named,
/// so turning either rule on is refused (`vault_locked`), nothing written.
/// The reads leave the match out only where telling needs the vault: a
/// rule bound to an owner; a rule with none still reads `false`.
#[test]
fn turning_a_rule_on_while_the_vault_is_locked_is_refused() {
    let mut world = World::new(NO_RECORDS, site_key_feeds());
    connect(&mut world);
    let before = std::fs::read(world.dir.path().join("swarm-permissions.json")).unwrap();
    let _ = world.vault.lock().unwrap().lock();
    for flag in [FEEDS, SIGNING] {
        let error = turn_on_refused(&mut world, flag).expect("refused");
        assert_eq!(error["code"], "vault_locked", "{error}");
        assert_eq!(error["data"]["reason"], "rule_signer_locked", "{error}");
        assert_eq!(error["data"]["rule"], flag.name(), "{error}");
        assert!(!world.memory().flag(SITE_BZZ, flag));
    }
    assert_eq!(
        std::fs::read(world.dir.path().join("swarm-permissions.json")).unwrap(),
        before,
        "nothing written"
    );
    {
        let shared = world.engine.shared_mut();
        let mut grants = shared.grants.lock().unwrap();
        let _ = grants.set_signed_rule(SITE_BZZ, FEEDS, Some(&[0x22; 20]));
        let _ = grants.set_signed_rule(SITE_BZZ, SIGNING, None);
    }
    let record = record(&mut world);
    assert!(record.get("feedsSignerMatches").is_none(), "{record}");
    assert_eq!(record["signingSignerMatches"], false, "{record}");
}

/// Before the swarm thread first publishes the sites' signers (the feed
/// store moved at the hello), none is known: a rule turned on covers
/// nothing. (A user's change is refused then, the stores pending, where the
/// loop shares the thread's view of them.)
#[test]
fn before_the_threads_first_publish_a_rule_covers_nothing() {
    let mut world = World::new(NO_RECORDS, site_key_feeds());
    connect(&mut world);
    world.engine.shared_mut().ledger.unpublish_signers();
    let changes = world.approve(
        "approval.grant",
        &grant(serde_json::json!({ "op": "flag", "flag": "feeds" })),
        &page(SITE_BZZ),
    );
    world.send(changes);
    signer_is(&mut world, FEEDS, Some(RuleSigner::Unbound), "unpublished");
}

/// The reads follow the site's signer: a rule bound to the site's key
/// matches; once the site switches identity it doesn't, and its write is
/// refused; switched back, it matches again.
#[test]
fn the_reads_say_whether_the_rule_covers_the_sites_signer_now() {
    let feeds = feeds_of(&[site_identity(0), BEE.to_owned()], "app-scoped:site:0", "");
    let mut world = World::new(NO_RECORDS, feeds);
    connect_and_turn_on(&mut world);
    assert_eq!(record(&mut world)["feedsSignerMatches"], true);
    let first = owner_now(&mut world);
    activate(&mut world, 1, "bee-wallet");
    assert_eq!(record(&mut world)["feedsSignerMatches"], false);
    let bee = owner_now(&mut world);
    let vault = Arc::clone(&world.vault);
    refused(
        auto_create_feed(&mut world, 9, &vault),
        "feeds",
        Some(&first),
        &bee,
        "another identity",
    );
    activate(&mut world, 2, "app-scoped:site:0");
    assert_eq!(record(&mut world)["feedsSignerMatches"], true);
    assert_eq!(
        auto_create_feed(&mut world, 10, &vault),
        Ok("feed_manifest".to_owned())
    );
}

// --- the signing rule -------------------------------------------------------

/// The signing rule covers only its own signer, independently of the feed
/// rule: turned on for the site's own key, a raw SOC is signed and goes to
/// the node; the site then on its other own key (exclusive too, so SW-1
/// lets it sign), the rule doesn't cover it: refused as soon as its owner
/// is known, naming both owners, nothing signed or uploaded.
#[test]
fn the_signing_rule_covers_only_its_signer() {
    let feeds = feeds_of(
        &[site_identity(0), site_identity(1)],
        "app-scoped:site:0",
        "",
    );
    let mut world = World::new(NO_RECORDS, feeds);
    connect(&mut world);
    turn_on(&mut world, SIGNING);
    let first = owner_now(&mut world);
    signer_is(&mut world, SIGNING, Some(RuleSigner::Owner(first)), "bound");
    signer_is(&mut world, FEEDS, None, "the feed rule is its own");
    let read = record(&mut world);
    assert_eq!(read["signingSigner"], text(&first));
    assert_eq!(read["signingSignerMatches"], true, "{read}");
    let vault = Arc::clone(&world.vault);
    assert_eq!(
        auto_soc(&mut world, 9, &vault, &vault),
        Ok("soc_up".to_owned())
    );
    activate(&mut world, 1, "app-scoped:site:1");
    let second = owner_now(&mut world);
    assert_eq!(record(&mut world)["signingSignerMatches"], false);
    refused(
        auto_soc(&mut world, 10, &vault, &vault),
        "signing",
        Some(&first),
        &second,
        "another identity",
    );
}

/// Codex's case for the signing rule: a signing rule on for no signer (the
/// site had no identity), and a feeds consent gives the site its identity
/// and feed access without touching the signing rule: it covers nothing,
/// and a raw SOC is refused.
#[test]
fn a_feeds_consent_leaves_a_signing_rule_on_for_no_signer() {
    let mut world = World::new(NO_RECORDS, FeedStore::empty());
    connect(&mut world);
    turn_on(&mut world, SIGNING);
    signer_is(&mut world, SIGNING, Some(RuleSigner::Unbound), "none");
    let token = consent(&mut world, 1, FEEDS_MANIFEST);
    decide(&mut world, 2, &token);
    let owner = owner_now(&mut world);
    signer_is(
        &mut world,
        SIGNING,
        Some(RuleSigner::Unbound),
        "not inherited",
    );
    signer_is(&mut world, FEEDS, Some(RuleSigner::Owner(owner)), "its own");
    let vault = Arc::clone(&world.vault);
    refused(
        auto_soc(&mut world, 9, &vault, &vault),
        "signing",
        None,
        &owner,
        "signing",
    );
}

/// Codex's second interleaving through the vault itself: a raw SOC the
/// signing rule covered for the owner it read, whose vault is replaced
/// (another seed) by the time it asks for its signature. The vault derives
/// the key under the new seed, signs nothing for another owner than the
/// request's, and the write is refused with the rule's data; nothing goes
/// to the node.
#[test]
fn a_raw_soc_whose_vault_is_replaced_mid_wait_signs_nothing() {
    let mut world = World::new(NO_RECORDS, site_key_feeds());
    connect(&mut world);
    turn_on(&mut world, SIGNING);
    let owner = owner_now(&mut world);
    let other = Arc::new(Mutex::new(crate::vault::tests::unlocked_with(OTHER_SEED)));
    // The other seed's vault holds the same grants, as one onboarded under
    // the same profile does.
    other
        .lock()
        .unwrap()
        .configure_grants(world.dir.path().to_owned(), vec![StoreKind::Swarm]);
    let key = site_key_feeds()
        .active_signer(&JsString::from(SITE_BZZ))
        .unwrap();
    let new_owner = other.lock().unwrap().swarm_owner(key).unwrap().unwrap();
    let vault = Arc::clone(&world.vault);
    refused(
        auto_soc(&mut world, 9, &vault, &other),
        "signing",
        Some(&owner),
        &new_owner,
        "replaced",
    );
    assert!(
        !world.io.sent.iter().any(
            |(_, method, params, _)| *method == "shell.swarm_api" && params["form"] == "soc_up"
        ),
        "nothing uploaded"
    );
}

/// Codex's review of #753 (C): a decision replays a journal an earlier
/// decision of the same site left (its grant write failed after its
/// journal was saved) before it checks its own consent. Its signer is its
/// own decision's alone: the replayed journal's feed rule gets none, and
/// covers nothing, though the site now signs with the key the signer names.
#[test]
fn a_journal_another_decision_replays_takes_none_of_its_signer() {
    let mut world = World::new(NO_RECORDS, FeedStore::empty());
    connect(&mut world);
    let first = consent(&mut world, 1, FEEDS_MANIFEST);
    let second = consent(&mut world, 2, FEEDS_MANIFEST);
    // The first decision's grant write fails after its journal is saved:
    // the identity and the feed grant made, the rule not, the journal
    // waiting.
    world.refused.store(true, Ordering::SeqCst);
    let text = decide(&mut world, 3, &first);
    world.refused.store(false, Ordering::SeqCst);
    assert!(!text.contains(r#"["allowed",{"boolean":true}]"#), "{text}");
    assert!(world.journal_waits(), "the journal waits");
    assert!(!world.memory().flag(SITE_BZZ, FEEDS), "the rule not made");
    // The second decision names the site's key, which the first made, and
    // replays the first's journal before its own consent reads stale.
    let params = decide_params(&second);
    let signer = world.vault.lock().unwrap().decide_signer(Some(&params));
    let owner = owner_now(&mut world);
    assert_eq!(signer.map(|s| s.owner), Some(owner), "its signer named");
    let text = decide(&mut world, 4, &second);
    assert!(!world.journal_waits(), "replayed: {text}");
    signer_is(
        &mut world,
        FEEDS,
        Some(RuleSigner::Unbound),
        "the replay's rule",
    );
}

/// Codex's third look at #753: every page grant the tests make is checked
/// exactly as it commits, on the shared path ([`loop_request`]). The
/// negative control: the page grants signing, then feeds, both rules on
/// for the site key's owner. With the second grant's file snapshot alone
/// losing `feedsSigner` (memory and the file itself as written), that
/// grant fails, inside the call, before the next operation; with the
/// snapshot as read, the same sequence passes and both owners are stored.
#[test]
fn a_rule_grant_whose_file_snapshot_loses_its_signer_fails_at_that_grant() {
    for tamper in [false, true] {
        let mut world = World::new(NO_RECORDS, site_key_feeds());
        connect(&mut world);
        turn_on(&mut world, SIGNING);
        let owner = owner_now(&mut world);
        published(&mut world);
        if tamper {
            tamper_next_grant_file(|entry| {
                if let Some(fc_json::JsValue::Object(props)) = entry {
                    props.retain(|(key, _)| key.as_str() != fc_approval::stores::FEEDS_SIGNER);
                }
            });
        }
        let caught = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            world.approve(
                "approval.grant",
                &grant(serde_json::json!({ "op": "flag", "flag": "feeds" })),
                &page(SITE_BZZ),
            )
        }));
        // Memory, and the file, hold both rules for the owner either way.
        for (store, read) in [(world.memory(), "memory"), (world.file(), "the file")] {
            for flag in [FEEDS, SIGNING] {
                assert_eq!(
                    store.rule_signer(SITE_BZZ, flag),
                    Some(RuleSigner::Owner(owner)),
                    "{} in {read}",
                    flag.name()
                );
            }
        }
        match caught {
            Ok(_) => assert!(!tamper, "the dropped signer went unseen"),
            Err(panic) => {
                let what = panic.downcast_ref::<String>().cloned().unwrap_or_default();
                assert!(tamper, "an untouched grant failed: {what}");
                assert!(
                    what.contains("feedsSigner") && what.contains("in the file"),
                    "{what}"
                );
            }
        }
    }
}

/// Design 0015, "The approved owner" (Codex's review of the browser's
/// 0.49.0 pin, A1), through the daemon's own vault: a raw SOC the user
/// approved for the site key's owner, whose vault is replaced (another
/// seed) by its signature. The vault derives the key under the new seed and
/// signs nothing for another owner than the approved one; the write is
/// refused `signer_changed`, naming both, and nothing goes to the node.
/// The same owner approved with the vault left as it is signs.
#[test]
fn a_user_approved_soc_whose_seed_changes_mid_wait_signs_nothing() {
    for replaced in [false, true] {
        let mut world = World::new(NO_RECORDS, site_key_feeds());
        connect(&mut world);
        let owner = owner_now(&mut world);
        let other = Arc::new(Mutex::new(crate::vault::tests::unlocked_with(OTHER_SEED)));
        other
            .lock()
            .unwrap()
            .configure_grants(world.dir.path().to_owned(), vec![StoreKind::Swarm]);
        let key = site_key_feeds()
            .active_signer(&JsString::from(SITE_BZZ))
            .unwrap();
        let new_owner = other.lock().unwrap().swarm_owner(key).unwrap().unwrap();
        assert_ne!(new_owner, owner);
        let vault = Arc::clone(&world.vault);
        let signer = if replaced { &other } else { &vault };
        let data = Value::Bytes(fc_swarm_provider::value::Bytes {
            len: 2,
            kind: fc_swarm_provider::value::BytesKind::Uint8Array,
            source: fc_swarm_provider::value::Source::Inline(b"hi".to_vec()),
            data: true,
        });
        let params = Value::object([("identifier", Value::str(&"ab".repeat(32))), ("data", data)]);
        let outcome = write_as(
            &mut world,
            9,
            "swarm_writeSingleOwnerChunk",
            params,
            (Approval::User, Some(owner)),
            &vault,
            signer,
        );
        if !replaced {
            assert_eq!(outcome, Ok("soc_up".to_owned()), "the approved owner signs");
            continue;
        }
        let answer = outcome.expect_err("refused");
        assert!(answer.contains("signer_changed"), "{answer}");
        let named = |field: &str, owner: &[u8; 20]| {
            format!(r#"["{field}",{{"string":"{}"}}]"#, text(owner))
        };
        assert!(answer.contains(&named("expected", &owner)), "{answer}");
        assert!(answer.contains(&named("actual", &new_owner)), "{answer}");
        assert!(
            !world
                .io
                .sent
                .iter()
                .any(|(_, method, params, _)| *method == "shell.swarm_api"
                    && params["form"] == "soc_up"),
            "nothing uploaded"
        );
    }
}

/// The site's feed store with its first two own keys, the first active.
fn two_site_keys() -> FeedStore {
    feeds_of(
        &[site_identity(0), site_identity(1)],
        "app-scoped:site:0",
        "",
    )
}

/// A page's `swarm_createFeed` of `news`, approved by the user for
/// `approved`, started (not driven).
fn start_create(world: &mut World, id: u64, approved: [u8; 20]) {
    world
        .engine
        .request(
            &mut world.io,
            0,
            id,
            Ok(Params {
                method: Value::str("swarm_createFeed"),
                params: Value::object([("name", Value::str("news"))]),
                approval: Some(Approval::User),
                approved_owner: Some(approved),
                deadline_ms: None,
                describe: false,
                check: false,
            }),
            page(SITE_BZZ).page,
        )
        .unwrap();
}

/// Answers the vault's asks, and main's asks of the requests in `go`
/// (readiness, live facts, the batch, a feed's manifest), until none of
/// theirs is left; an upload `held` for its request stays unanswered.
fn drive(world: &mut World, go: &[u64], held: &[(u64, &str)], done: &mut BTreeSet<u64>) {
    loop {
        let mut moved = false;
        while let Some((tag, ask)) = world.io.vaults.pop() {
            let answer = world.vault.lock().unwrap().swarm_vault(&ask);
            world.engine.vaulted(&mut world.io, 0, tag, answer).unwrap();
            moved = true;
        }
        let waiting: Vec<(u64, &'static str, serde_json::Value)> = world
            .io
            .sent
            .iter()
            .filter(|(call, _, _, _)| !done.contains(call))
            .map(|(call, method, params, _)| (*call, *method, params.clone()))
            .collect();
        for (call, method, params) in waiting {
            let request = params
                .get("for")
                .or_else(|| params.get("request"))
                .and_then(serde_json::Value::as_u64)
                .unwrap_or(u64::MAX);
            if !go.contains(&request) {
                continue;
            }
            let form = params["form"].as_str().unwrap_or("");
            if held.contains(&(request, form)) {
                continue;
            }
            let reply = match method {
                "shell.swarm_ready" => r#"{"ok":true}"#.to_owned(),
                "approval.recheck" => r#"{"live":true,"agent":false}"#.to_owned(),
                "shell.swarm_api" if form == "stamps" => whole_json(200, USABLE_STAMPS.as_bytes()),
                "shell.swarm_api" if form == "feed_manifest" => {
                    let reference = format!(
                        r#"{{"reference":"{}"}}"#,
                        format!("{request:02x}").repeat(32)
                    );
                    whole_json(201, reference.as_bytes())
                }
                other => panic!("{other}: {params}"),
            };
            done.insert(call);
            world
                .engine
                .response(&mut world.io, 0, call, Ok(&reply))
                .unwrap();
            moved = true;
        }
        if !moved {
            return;
        }
    }
}

/// Codex's review of the browser's 0.49.0 pin, A2: two windows create the
/// same missing feed `news`, the user approving A (`app-scoped:site:0`) in
/// one and B (`app-scoped:site:1`, made active between them) in the other.
/// Whichever commits first makes the feed; the other, holding the feed's
/// topic once the first ends, finds it and answers its record, so the
/// record stays whole: `listFeeds`' owner is the owner an update of it
/// signs with, and exactly one manifest is posted. Both orders: the first
/// started commits first (its manifest still out when the second starts),
/// and the second started commits first (the first still waiting on its
/// readiness).
#[test]
fn two_creates_of_one_feed_leave_a_record_whose_owner_signs_its_updates() {
    let site = JsString::from(SITE_BZZ);
    let a_key = two_site_keys().active_signer(&site).unwrap();
    let b_key = feeds_of(
        &[site_identity(0), site_identity(1)],
        "app-scoped:site:1",
        "",
    )
    .active_signer(&site)
    .unwrap();
    assert_ne!(a_key, b_key);
    for first_commits_first in [true, false] {
        let what = if first_commits_first {
            "A first"
        } else {
            "B first"
        };
        let mut world = World::new(NO_RECORDS, two_site_keys());
        connect(&mut world);
        let (a, b) = (owner_of(&world, a_key), owner_of(&world, b_key));
        let mut done = BTreeSet::new();
        start_create(&mut world, 1, a);
        if first_commits_first {
            // A's manifest still out.
            drive(&mut world, &[1], &[(1, "feed_manifest")], &mut done);
        }
        activate(&mut world, 50, "app-scoped:site:1");
        start_create(&mut world, 2, b);
        if first_commits_first {
            // B waits for the topic A holds.
            drive(&mut world, &[2], &[], &mut done);
            assert!(
                world.io.answers.iter().all(|(id, _)| *id != 2),
                "{what}: B waits"
            );
            drive(&mut world, &[1, 2], &[], &mut done);
        } else {
            // A hasn't had its readiness answered: B runs to its end.
            drive(&mut world, &[2], &[], &mut done);
            assert!(
                world.io.answers.iter().any(|(id, _)| *id == 2),
                "{what}: B ended"
            );
            drive(&mut world, &[1], &[], &mut done);
        }
        let (made, made_key) = if first_commits_first {
            (a, a_key)
        } else {
            (b, b_key)
        };
        // One manifest posted: the winner's (Codex's review of #756).
        let manifests = world
            .io
            .sent
            .iter()
            .filter(|(_, method, params, _)| {
                *method == "shell.swarm_api" && params["form"] == "feed_manifest"
            })
            .count();
        assert_eq!(manifests, 1, "{what}: one manifest");
        for id in [1, 2] {
            let answer = match world.io.answer_of(id) {
                Answer::Result(text) => text,
                other => panic!("{what}: {id}: {other:?}"),
            };
            assert!(
                answer.contains(&fc_evm::checksum_address(&made)),
                "{what}: {id} answers the record made: {answer}"
            );
        }
        // `listFeeds`' owner.
        world
            .engine
            .request(
                &mut world.io,
                0,
                3,
                Ok(Params {
                    method: Value::str("swarm_listFeeds"),
                    params: Value::object(Vec::<(&str, Value)>::new()),
                    approval: None,
                    approved_owner: None,
                    deadline_ms: None,
                    describe: false,
                    check: false,
                }),
                page(SITE_BZZ).page,
            )
            .unwrap();
        let listed = match world.io.answer_of(3) {
            Answer::Result(text) => text,
            other => panic!("{what}: {other:?}"),
        };
        let other = if first_commits_first { b } else { a };
        assert!(
            listed.contains(&fc_evm::checksum_address(&made)),
            "{what}: {listed}"
        );
        assert!(
            !listed.contains(&fc_evm::checksum_address(&other)),
            "{what}: {listed}"
        );
        // The key an update of it signs with: the owner it asks the vault
        // for, before anything of it is made.
        world
            .engine
            .request(
                &mut world.io,
                0,
                4,
                Ok(Params {
                    method: Value::str("swarm_updateFeed"),
                    params: Value::object([
                        ("feedId", Value::str("news")),
                        ("reference", Value::str(&"ef".repeat(32))),
                    ]),
                    approval: Some(Approval::User),
                    approved_owner: None,
                    deadline_ms: None,
                    describe: false,
                    check: false,
                }),
                page(SITE_BZZ).page,
            )
            .unwrap();
        let ready = world
            .io
            .sent
            .iter()
            .find(|(call, method, params, _)| {
                !done.contains(call) && *method == "shell.swarm_ready" && params["for"] == 4
            })
            .map(|(call, _, _, _)| *call)
            .expect("the update's readiness");
        world
            .engine
            .response(&mut world.io, 0, ready, Ok(r#"{"ok":true}"#))
            .unwrap();
        let signs_with = world
            .io
            .vaults
            .iter()
            .find_map(|(_, ask)| match ask {
                VaultAsk::Owner(key) => Some(*key),
                _ => None,
            })
            .expect("the update's owner ask");
        assert_eq!(signs_with, made_key, "{what}: the update signs as listed");
    }
}

/// Design 0015, "The approved owner": main's `swarm.identities`
/// `getFeedSigningIdentity`, through the swarm thread and the daemon's own
/// vault. Feed `blog` was made under the site key, its stored owner the
/// zero address (a record whose owner isn't its key's): the read names the
/// site key's identity and the owner the vault derives for it, the key an
/// update of `blog` signs with. A feed the site lacks reads `null`.
#[test]
fn main_reads_a_feeds_signing_identity_from_the_vault() {
    let feeds = feeds_of(
        &[site_identity(0), BEE.to_owned()],
        "bee-wallet",
        &feed_record("blog", "app-scoped:site:0"),
    );
    let site_key = feeds_of(&[site_identity(0)], "app-scoped:site:0", "")
        .active_signer(&JsString::from(SITE_BZZ))
        .unwrap();
    let mut world = World::new(NO_RECORDS, feeds);
    let owner = owner_of(&world, site_key);
    let read = |world: &mut World, id: u64, name: &str| {
        let params = format!(
            r#"{{"op":"getFeedSigningIdentity","key":{{"string":"{SITE_BZZ}"}},"name":{{"string":"{name}"}}}}"#
        );
        let admitted = world.accept_for(ops::IDENTITIES);
        world
            .engine
            .op_numbered(
                &mut world.io,
                0,
                id,
                ops::IDENTITIES,
                Some(&params),
                ops::Caller::Shell,
                admitted,
            )
            .unwrap();
        while let Some((tag, ask)) = world.io.vaults.pop() {
            let answer = world.vault.lock().unwrap().swarm_vault(&ask);
            world.engine.vaulted(&mut world.io, 0, tag, answer).unwrap();
        }
        let text = result_of(world.io.answer_of(id));
        world.engine.written(&mut world.io, 0, id).unwrap();
        text
    };
    let blog = read(&mut world, 1, "blog");
    assert!(
        blog.contains(r#"["identityId",{"string":"app-scoped:site:0"}]"#),
        "{blog}"
    );
    assert!(
        blog.contains(&format!(
            r#"["owner",{{"string":"{}"}}]"#,
            fc_evm::checksum_address(&owner)
        )),
        "{blog}"
    );
    let none = read(&mut world, 2, "none");
    assert!(none.contains(r#"{"null":true}"#), "{none}");
}
