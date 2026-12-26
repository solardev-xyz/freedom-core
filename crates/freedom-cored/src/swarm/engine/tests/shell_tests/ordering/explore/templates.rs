//! The explorer's templates: each a sequence a review of #704 found the
//! random steps unlikely to complete (Codex's missed cases, and its fifth
//! and sixth reviews' findings), its causal order fixed and what must hold
//! asserted, its surroundings drawn from the seed: the control site, the
//! user's unrelated changes of another site, the variant, and the route to
//! recovery (in place, or through a restart).

use super::*;

/// The site manifests are checked for.
const A: &str = SITE_BZZ;

/// A template: its name, its run for a seed, and how many seeds it runs.
type Template = (&'static str, fn(u64), u64);

/// Each template, and how many seeds it runs. The ones over a feed store
/// no write fits (a large fixture) run once.
const TEMPLATES: &[Template] = &[
    (
        "an earlier direct grant and a later disconnect",
        direct_grant_then_disconnect,
        4,
    ),
    (
        "a replay's ownership under a mask",
        ownership_under_a_mask,
        3,
    ),
    (
        "a journal and a later connection",
        journal_and_later_connection,
        6,
    ),
    (
        "a direct grant while the debts can't be listed",
        grant_over_unlisted_debts,
        3,
    ),
    (
        "an allow whose debt can't be paid",
        allow_over_an_unpaid_debt,
        3,
    ),
    ("an unknown feed store", unknown_feed_store, 3),
    ("a revoke whose write fails", revoke_whose_write_fails, 3),
    (
        "a manifest disconnect over an unknown store",
        disconnect_over_an_unknown_store,
        3,
    ),
    (
        "a removal the feed store can't take",
        removal_the_feed_store_cant_take,
        1,
    ),
    (
        "a decision and the loop's later change",
        decision_and_a_later_change,
        6,
    ),
    (
        "a manifest disconnect and a later connect",
        disconnect_and_a_later_connect,
        4,
    ),
    (
        "a payment and a disconnect inside it",
        payment_and_a_disconnect_inside_it,
        4,
    ),
    ("two direct requests", two_direct_requests, 6),
    ("a refused prune", refused_prune, 2),
    ("an allow's ownership", allow_ownership, 4),
    ("a first run's ownership", first_run_ownership, 3),
    ("a debt read again", debt_read_again, 1),
    ("a debt from disk", debt_from_disk, 4),
    (
        "a loop connect over unread permissions",
        loop_connect_over_unread_permissions,
        3,
    ),
    ("an allow over unlisted debts", allow_over_unlisted_debts, 3),
    ("a journal's evidence", journal_evidence, 3),
    ("a replay over an owed bit", replay_over_an_owed_bit, 1),
    (
        "a widening's detach while another site's journal waits",
        widening_while_a_journal_waits,
        4,
    ),
    (
        "an earlier owner and a new capability",
        earlier_owner_and_a_new_capability,
        4,
    ),
    (
        "an older off and a later rule on",
        older_off_and_a_later_rule_on,
        6,
    ),
    (
        "a check fetching and a later rule",
        check_fetching_and_a_later_rule,
        6,
    ),
    (
        "an old disconnect and a later direct grant",
        old_disconnect_and_a_later_direct_grant,
        3,
    ),
    (
        "a replay reading the live debt",
        replay_reading_the_live_debt,
        4,
    ),
    ("a split start's widening", split_starts_widening, 2),
    (
        "an allow and an earlier check",
        allow_and_an_earlier_check_of_its_site,
        6,
    ),
    (
        "a queued manifest disconnect and a later grant",
        queued_disconnect_and_a_later_direct_grant,
        2,
    ),
    (
        "an existing-grant acknowledgement",
        existing_grant_acknowledgement_and_its_grant,
        4,
    ),
];

/// Every template over its seeds.
pub(super) fn run() {
    let jobs: Vec<(usize, u64)> = TEMPLATES
        .iter()
        .enumerate()
        .flat_map(|(index, (_, _, seeds))| (0..*seeds).map(move |seed| (index, seed)))
        .collect();
    run_all(&jobs, |(index, seed)| {
        let (name, template, _) = TEMPLATES[index];
        if let Err(panic) = std::panic::catch_unwind(|| template(seed)) {
            let what = panic
                .downcast_ref::<String>()
                .cloned()
                .or_else(|| panic.downcast_ref::<&str>().map(|s| (*s).to_owned()))
                .unwrap_or_default();
            panic!("template {name:?}, seed {seed}: {what}");
        }
    });
}

fn connect_page(world: &mut World, site: &str) {
    world.approve(
        "approval.grant",
        &grant(serde_json::json!({ "op": "connect" })),
        &page(site),
    );
}

fn disconnect_user(world: &mut World, site: &str) -> Vec<SwarmChange> {
    world.approve(
        "approval.revoke",
        &revoke(site, serde_json::json!("grant")),
        &Context::chrome(),
    )
}

fn grant_params(site: &str) -> String {
    format!(r#"{{"op":"grantFeedAccess","key":{{"string":"{site}"}}}}"#)
}

fn revoke_params(site: &str) -> String {
    format!(r#"{{"op":"revoke-feed-access","origin":{{"string":"{site}"}}}}"#)
}

fn disconnect_params(site: &str) -> String {
    format!(r#"{{"op":"disconnect","origin":{{"string":"{site}"}}}}"#)
}

fn storage(text: &str) -> bool {
    text.contains(r#"["code",{"string":"storage"}]"#)
}

/// Up to `most` of the user's unrelated changes of `site` through the loop
/// (connects, rules on and off), their reports dropped.
fn noise(rng: &mut Rng, world: &mut World, site: &'static str, most: usize) {
    for _ in 0..rng.below(most + 1) {
        let flag = if rng.one_in(2) { "publish" } else { "feeds" };
        let action = match rng.below(3) {
            0 => LoopAction::Connect,
            1 => LoopAction::FlagOn(flag),
            _ => LoopAction::FlagOff(flag),
        };
        let grants = Arc::clone(&world.engine.shared_mut().grants);
        let dir = world.dir.path().to_owned();
        let (_, _, granted) = loop_action(&world.vault, &grants, &dir, action, site);
        // Each grant committed as promised (design 0015, "The rule's
        // signer").
        if let Some(granted) = granted {
            granted_matches(&granted).unwrap();
        }
    }
}

/// `site`'s feed bit in memory, and its feed access.
fn feed(engine: &mut Engine, site: &str) -> (bool, bool) {
    let key = JsString::from(site);
    let shared = engine.shared_mut();
    shared.sync();
    let store = shared.keeper.store();
    (store.feed_granted_on_file(&key), store.has_feed_grant(&key))
}

/// The first site and `other`, each on the Bee wallet, their feed grants
/// given or not.
fn pair(a: bool, other: &str, b: bool) -> FeedStore {
    let entry = |key: &str, granted: bool| {
        format!(
            r#""{key}":{{"activeIdentityId":"bee-wallet","identities":{{"bee-wallet":{{"id":"bee-wallet","mode":"bee-wallet","publisherKeyIndex":null,"walletIndex":null,"label":"Bee","createdAt":1,"lastUsedAt":null}}}},"feedGranted":{granted},"grantedAt":1,"feeds":{{}}}}"#
        )
    };
    let text = format!(
        r#"{{"version":2,"nextPublisherKeyIndex":0,"origins":{{{},{}}}}}"#,
        entry(A, a),
        entry(other, b)
    );
    FeedStore::load(Some(text.as_bytes()), 0, |_| false).store
}

/// `engine` ticked, at most `most` times, until `done`.
fn tick_until(
    engine: &mut Engine,
    io: &mut Fake,
    most: usize,
    mut done: impl FnMut(&mut Engine, &Fake) -> bool,
) {
    for _ in 0..most {
        if done(engine, io) {
            return;
        }
        let Some(due) = engine.next_due() else {
            return;
        };
        engine.tick(io, due).unwrap();
    }
}

/// A check of the first site through `engine`, its fetch answered with
/// `manifest`: the check's answer.
fn check_with(engine: &mut Engine, io: &mut Fake, id: u64, manifest: &str) -> String {
    engine
        .op(
            io,
            0,
            id,
            ops::MANIFEST,
            Some(&check_params()),
            ops::Caller::Shell,
        )
        .unwrap();
    let (fetch, _, _) = io.last();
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

/// Request `id` of `method` through `engine`, not numbered: its answer.
fn op_on(
    engine: &mut Engine,
    io: &mut Fake,
    id: u64,
    method: &'static str,
    params: &str,
) -> String {
    engine
        .op(io, 0, id, method, Some(params), ops::Caller::Shell)
        .unwrap();
    let text = result_of(io.answer_of(id));
    engine.written(io, 0, id).unwrap();
    text
}

/// Codex's fourth review, finding 1, and the exploration's seed 5040:
/// main's direct grant, accepted before the user's disconnect, runs after
/// it (its detach not yet run, run, or its commit failed and its journal
/// waiting): the grant stays off, in memory, on disk and after a restart.
fn direct_grant_then_disconnect(seed: u64) {
    let mut rng = Rng::new(seed);
    let site = if rng.one_in(2) { A } else { rng.control() };
    let other = if site == A { rng.control() } else { A };
    let feeds = pair(false, if site == A { other } else { site }, false);
    let mut world = World::new(START_RECORDS, feeds.clone());
    noise(&mut rng, &mut world, other, 2);
    connect_page(&mut world, site);
    let admitted = world.accept_for(ops::IDENTITIES);
    let reported = disconnect_user(&mut world, site);
    let route = rng.below(3);
    match route {
        0 => {}
        1 => world.send(reported),
        _ => {
            world.io.fail_saves_from = Some(world.io.manifest_saves.len() + 1);
            world.send(reported);
            world.io.fail_saves_from = None;
        }
    }
    let text = world.deliver_to(2, ops::IDENTITIES, &grant_params(site), admitted);
    assert!(text.contains("result"), "route {route}: {text}");
    assert_eq!(
        feed(&mut world.engine, site),
        (false, false),
        "route {route}"
    );
    let on_disk = durable_feeds(&world.io, &feeds);
    assert!(
        !on_disk.feed_granted_on_file(&JsString::from(site)),
        "route {route}: on disk"
    );
    connect_page(&mut world, site);
    let (mut engine, _, _) = restart(&world, on_disk);
    assert!(!feed(&mut engine, site).1, "route {route}: after a restart");
}

/// Codex's fourth review, finding 3, and its R3: a feeds allow for A
/// writes the grant and the rule, and the process dies before the commit.
/// The next start can't list the debts (the control owes one), so A's bit
/// is masked and whose it is can't be told: the replay waits (the sixth
/// review), and the control's get with it. Once listed, the control's
/// debt is paid, the replay finds A's grant made, and the manifest keeps
/// owning it: dropping feeds takes it back.
fn ownership_under_a_mask(seed: u64) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mut rng = Rng::new(seed);
        let control = rng.control();
        let feeds = pair(false, control, true);
        let mut world = World::new(START_RECORDS, feeds);
        noise(&mut rng, &mut world, control, 2);
        connect_page(&mut world, A);
        let token = consent_token(&mut world.engine, &mut world.io, FEEDS_MANIFEST);
        world.io.fail_saves_from = Some(world.io.manifest_saves.len() + 1);
        let admitted = world.accept();
        world.deliver(2, &decide_params(&token), admitted);
        let journal = world.io.manifest_saves.last().unwrap().clone();
        assert!(journal.contains(r#""pending""#));
        let on_disk = durable_feeds(&world.io, &pair(false, control, true));
        assert!(on_disk.feed_granted_on_file(&JsString::from(A)));
        let (ledger, owed) = world.shared();
        assert!(owed.owe_feed(control, ledger.seq()));
        let debts = world.dir.path().join(crate::grants::OWED_REVOKES_DIR);
        std::fs::set_permissions(&debts, std::fs::Permissions::from_mode(0o000)).unwrap();
        let mut grants = Grants::new();
        grants.configure(world.dir.path().to_owned(), vec![StoreKind::Swarm], 0);
        let refused = Arc::new(AtomicBool::new(false));
        let mut engine = engine_over(parts_of(&mut grants), &journal, on_disk, &refused);
        let mut io = Fake {
            reads_saves: true,
            ..Fake::default()
        };
        io.manifest_saves.push(journal.clone());
        engine.begin(&mut io, 0);
        assert_eq!(feed(&mut engine, A), (true, false), "masked, its bit on");
        let third = if control == SITES[1] {
            SITES[2]
        } else {
            SITES[1]
        };
        let text = op_on(&mut engine, &mut io, 1, ops::MANIFEST, &get_params(third));
        assert!(
            text.contains(fc_swarm_provider::ops::identities::JOURNAL_WAITS),
            "{text}"
        );
        assert!(
            io.manifest_saves.last().unwrap().contains(r#""pending""#),
            "it waits"
        );
        std::fs::set_permissions(&debts, std::fs::Permissions::from_mode(0o700)).unwrap();
        tick_until(&mut engine, &mut io, 8, |_, io| {
            owed_in(world.dir.path()).is_empty()
                && !io.manifest_saves.last().unwrap().contains(r#""pending""#)
        });
        let saved = io.manifest_saves.last().unwrap().clone();
        assert!(!saved.contains(r#""pending""#), "replayed once listed");
        assert!(
            record_in(&saved, A)["managed"].get("feedGrant").is_some(),
            "the manifest's still: {saved}"
        );
        assert_eq!(feed(&mut engine, A), (true, true));
        check_with(&mut engine, &mut io, 2, MANIFEST);
        assert!(!feed(&mut engine, A).0, "taken back with feeds");
    }
    #[cfg(not(unix))]
    let _ = seed;
}

/// Codex's fourth review, finding 4, its R4, and the fifth review's
/// finding 1: a check of A, whose record owns its connection, waits for
/// its fetch; the page connects A again (after a disconnect, or replacing
/// it), before the fetch is answered or just as the prune's journal is
/// published, or not at all. The journal's commit fails and the process
/// dies: the next start's replay keeps the page's connection, and takes
/// the record's when none came since.
fn journal_and_later_connection(seed: u64) {
    let mut rng = Rng::new(seed);
    let records = format!(r#"{{"version":1,"records":{{"{A}":{MANAGED}}}}}"#);
    let mut world = World::new(&records, FeedStore::empty());
    let control = rng.control();
    noise(&mut rng, &mut world, control, 2);
    connect_page(&mut world, A);
    let fetch = world.check_out(1);
    let case = rng.below(4);
    let connected = match case {
        // Disconnected and connected again, before the answer.
        0 => {
            disconnect_user(&mut world, A);
            connect_page(&mut world, A);
            Some(true)
        }
        // Replaced, before the answer.
        1 => {
            connect_page(&mut world, A);
            Some(true)
        }
        // At the journal's publication.
        2 => {
            let vault = Arc::clone(&world.vault);
            let landed = Arc::new(Mutex::new(None));
            let slot = Arc::clone(&landed);
            world.engine.shared_mut().before_publish = Some(Box::new(move || {
                let out = loop_request(
                    &vault,
                    "approval.grant",
                    &grant(serde_json::json!({ "op": "connect" })),
                    &page(A),
                );
                *slot.lock().unwrap() = Some(loop_ok(&out));
            }));
            world.io.fail_saves_from = Some(world.io.manifest_saves.len() + 1);
            world.fetched(1, fetch, None);
            let landed = landed.lock().unwrap().expect("the connect ran");
            Some(landed)
        }
        _ => Some(false),
    };
    if case != 2 {
        world.io.fail_saves_from = Some(world.io.manifest_saves.len() + 1);
        world.fetched(1, fetch, None);
    }
    let connected = connected.unwrap();
    let journal = world.io.manifest_saves.last().unwrap().clone();
    assert!(journal.contains(r#""pending""#), "case {case}: {journal}");
    let (_engine, io) = restart_over(&world, &journal, FeedStore::empty());
    assert!(
        !io.manifest_saves.last().unwrap().contains(r#""pending""#),
        "case {case}: replayed"
    );
    assert_eq!(
        reloaded(world.dir.path()).entry(A).is_some(),
        connected,
        "case {case}: a connection the page made since survives, the record's goes"
    );
}

/// Codex's third review, finding 8, its R5a: A's and the control's grants
/// on, the control owing a revoke, the debts unlisted at the start. A's
/// direct grant is refused without touching A's bit; once listed, the
/// control's revoke is made and paid, A's bit never touched, and A's
/// grant goes through.
fn grant_over_unlisted_debts(seed: u64) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mut rng = Rng::new(seed);
        let control = rng.control();
        let feeds = pair(true, control, true);
        let world = World::new(START_RECORDS, feeds.clone());
        let (ledger, owed) = world.shared();
        assert!(owed.owe_feed(control, ledger.seq()));
        let debts = world.dir.path().join(crate::grants::OWED_REVOKES_DIR);
        std::fs::set_permissions(&debts, std::fs::Permissions::from_mode(0o000)).unwrap();
        let mut grants = Grants::new();
        grants.configure(world.dir.path().to_owned(), vec![StoreKind::Swarm], 0);
        grants.connect_swarm(A, 5).unwrap();
        let (mut engine, mut io) = started(&mut grants, feeds.clone(), true, true);
        let tries = 1 + rng.below(2);
        for id in 0..tries {
            let text = op_on(
                &mut engine,
                &mut io,
                1 + id as u64,
                ops::IDENTITIES,
                &grant_params(A),
            );
            assert!(storage(&text), "refused: {text}");
            assert_eq!(
                feed(&mut engine, A),
                (true, false),
                "A's bit untouched, withheld"
            );
            assert!(durable_feeds(&io, &feeds).feed_granted_on_file(&JsString::from(A)));
        }
        std::fs::set_permissions(&debts, std::fs::Permissions::from_mode(0o700)).unwrap();
        tick_until(&mut engine, &mut io, 8, |_, _| {
            owed_in(world.dir.path()).is_empty()
        });
        assert!(owed_in(world.dir.path()).is_empty(), "the control's paid");
        assert!(!feed(&mut engine, control).0, "the control's revoked");
        assert!(feed(&mut engine, A).0, "A's bit never touched");
        let text = op_on(&mut engine, &mut io, 9, ops::IDENTITIES, &grant_params(A));
        assert!(!text.contains("error_typed"), "{text}");
        assert!(feed(&mut engine, A).1);
    }
    #[cfg(not(unix))]
    let _ = seed;
}

/// Codex's third review's progress and fourth's finding 5, its R5c: a
/// feeds allow whose debt can't be settled (paid, its record not
/// removable) is refused, `storage`, the rule left off and nothing
/// waiting; another site's get goes on. Once the record can go, a fresh
/// allow is made.
fn allow_over_an_unpaid_debt(seed: u64) {
    let mut rng = Rng::new(seed);
    let mut world = World::new(START_RECORDS, site_feeds_granted(false));
    let control = rng.control();
    noise(&mut rng, &mut world, control, 2);
    connect_page(&mut world, A);
    let (ledger, owed) = world.shared();
    owed.fail(false, false, true);
    assert!(owed.owe_feed(A, ledger.seq()));
    world.engine.shared_mut().settle_owed(&mut world.io);
    assert_eq!(owed_on_disk(&world), [A], "paid, its record still there");
    for attempt in 0..1 + rng.below(2) {
        let token = consent_token(&mut world.engine, &mut world.io, FEEDS_MANIFEST);
        let admitted = world.accept();
        let text = world.deliver(2, &decide_params(&token), admitted);
        assert!(
            storage(&text) && text.contains(fc_swarm_provider::ops::DEBT_WAITS),
            "attempt {attempt}: {text}"
        );
        assert!(!world.journal_waits(), "committed");
        for (store, read) in [(world.memory(), "memory"), (world.file(), "the file")] {
            assert!(!store.flag(A, SwarmFlag::Feeds), "no rule, in {read}");
        }
        assert!(!feed(&mut world.engine, A).0);
    }
    let text = world.manifest_op(3, &get_params(control), ops::Caller::Shell);
    assert!(text.contains("result_typed"), "the control's get goes on");
    owed.fail(false, false, false);
    let token = consent_token(&mut world.engine, &mut world.io, FEEDS_MANIFEST);
    let admitted = world.accept();
    let text = world.deliver(4, &decide_params(&token), admitted);
    assert!(!text.contains("error_typed"), "{text}");
    assert!(feed(&mut world.engine, A).1);
    assert!(world.file().flag(A, SwarmFlag::Feeds));
}

/// Codex's fourth review's progress, its P1: a feed store not known to be
/// the file's (holding A's entry) takes no change but a revoke: the
/// control's new identity and A's direct grant are refused, nothing
/// written over the file, for as long as it can't be read. Read again, the
/// identity is written beside A's entry.
fn unknown_feed_store(seed: u64) {
    let mut rng = Rng::new(seed);
    let control = rng.control();
    let mut world = World::new(START_RECORDS, FeedStore::empty());
    world.engine.shared_mut().keeper = Keeper::with_evidence(FeedStore::empty(), false);
    connect_page(&mut world, control);
    connect_page(&mut world, A);
    let ensure = format!(
        r#"{{"op":"ensureAntWalletIdentity","key":{{"string":"{control}"}},"options":{{"object":[["activate",{{"boolean":true}}]]}}}}"#
    );
    let mut id = 1;
    for _ in 0..1 + rng.below(3) {
        let params = if rng.one_in(2) {
            ensure.clone()
        } else {
            grant_params(A)
        };
        let text = identities_op(&mut world, id, &params, ops::Caller::Shell);
        id += 1;
        assert!(storage(&text), "{params}: {text}");
        assert!(
            world.io.feed_texts.is_empty(),
            "nothing written over the file"
        );
    }
    world.io.reloads = Some(site_feeds());
    let text = identities_op(&mut world, id, &ensure, ops::Caller::Shell);
    assert!(!text.contains("error_typed"), "{text}");
    let after = durable_feeds(&world.io, &FeedStore::empty());
    assert!(
        after.feed_granted_on_file(&JsString::from(A)),
        "A's entry kept"
    );
    assert!(
        after.has_identity_mode(&JsString::from(control)),
        "the identity"
    );
}

/// Codex's fourth review's durability, its D5: the chrome's feed revoke
/// whose write fails answers made, is owed durably and withheld at once;
/// once writes work it is made, in place or at the next start.
fn revoke_whose_write_fails(seed: u64) {
    let mut rng = Rng::new(seed);
    let mut world = World::new(START_RECORDS, site_feeds());
    let control = rng.control();
    noise(&mut rng, &mut world, control, 2);
    connect_page(&mut world, A);
    world.io.fail_feeds = true;
    let text = identities_op(&mut world, 1, &revoke_params(A), ops::Caller::Chrome);
    assert_eq!(text, TRUE);
    assert!(!feed(&mut world.engine, A).1, "withheld");
    assert!(
        durable_feeds(&world.io, &site_feeds()).feed_granted_on_file(&JsString::from(A)),
        "the old file still on"
    );
    assert_eq!(owed_on_disk(&world), [A], "owed");
    world.io.fail_feeds = false;
    if rng.one_in(2) {
        let due = world.engine.next_due().expect("tried again");
        world.engine.tick(&mut world.io, due).unwrap();
        assert!(!durable_feeds(&world.io, &site_feeds()).feed_granted_on_file(&JsString::from(A)));
    } else {
        let (_, io, _) = restart(&world, durable_feeds(&world.io, &site_feeds()));
        assert!(!durable_feeds(&io, &site_feeds()).feed_granted_on_file(&JsString::from(A)));
    }
    assert!(owed_on_disk(&world).is_empty(), "paid");
}

/// Codex's fourth review's matrix, its C3: the user's manifest disconnect
/// over a feed store not known to be the file's, its transaction's save
/// failing: the debt it owed first stands, and the next healthy start
/// revokes the old grant.
fn disconnect_over_an_unknown_store(seed: u64) {
    let mut rng = Rng::new(seed);
    let mut world = World::new(START_RECORDS, FeedStore::empty());
    world.engine.shared_mut().keeper = Keeper::with_evidence(FeedStore::empty(), false);
    let control = rng.control();
    noise(&mut rng, &mut world, control, 2);
    connect_page(&mut world, A);
    world.io.fail_saves_from = Some(world.io.manifest_saves.len() + rng.below(2));
    let admitted = world.accept();
    let text = world.deliver(1, &disconnect_params(A), admitted);
    world.io.fail_saves_from = None;
    assert_eq!(
        owed_on_disk(&world),
        [A],
        "owed before its transaction: {text}"
    );
    let (mut engine, io, _) = restart(&world, site_feeds());
    assert!(!durable_feeds(&io, &site_feeds()).feed_granted_on_file(&JsString::from(A)));
    assert!(!feed(&mut engine, A).1);
}

/// Codex's fourth review's matrix, its C4: a manifest dropping feeds takes
/// back a grant the feed store can't write off (no write fits): owed
/// durably, withheld at once, and made once the file is one the core
/// writes.
fn removal_the_feed_store_cant_take(seed: u64) {
    let mut rng = Rng::new(seed);
    let mut world = World::new(START_RECORDS, site_feeds_granted(false));
    let control = rng.control();
    noise(&mut rng, &mut world, control, 2);
    connect_page(&mut world, A);
    let token = consent_token(&mut world.engine, &mut world.io, FEEDS_MANIFEST);
    let admitted = world.accept();
    world.deliver(2, &decide_params(&token), admitted);
    assert!(feed(&mut world.engine, A).1);
    world.engine.shared_mut().keeper = Keeper::new(compact_feeds_past_the_room());
    let fetch = world.check_out(3);
    world.fetched(3, fetch, Some(MANIFEST));
    assert_eq!(owed_on_disk(&world), [A], "owed");
    assert!(!feed(&mut world.engine, A).1, "withheld");
    assert!(!world.journal_waits(), "committed");
    let (mut engine, _, _) = restart(&world, site_feeds());
    assert!(owed_on_disk(&world).is_empty(), "paid at the next start");
    assert!(!feed(&mut engine, A).0);
}

/// Codex's second review, finding 1, its M1: an allow waits in the mailbox
/// while the loop turns the rule it would make off (numbered on a
/// connected entry even if already off), disconnects the site, or
/// replaces its entry. The older allow, run first, makes nothing of it:
/// the rule off in memory and in the file before the loop's report runs.
fn decision_and_a_later_change(seed: u64) {
    let mut rng = Rng::new(seed);
    let mut world = World::new(START_RECORDS, site_feeds_granted(false));
    let control = rng.control();
    noise(&mut rng, &mut world, control, 2);
    connect_page(&mut world, A);
    let (manifest, flag, rule) = if rng.one_in(2) {
        (MANIFEST, "publish", SwarmFlag::Publish)
    } else {
        (FEEDS_MANIFEST, "feeds", SwarmFlag::Feeds)
    };
    let token = consent_token(&mut world.engine, &mut world.io, manifest);
    let admitted = world.accept();
    let change = rng.below(3);
    let reported = match change {
        0 => world.approve(
            "approval.revoke",
            &revoke(A, serde_json::json!({ "flag": flag })),
            &Context::chrome(),
        ),
        1 => disconnect_user(&mut world, A),
        _ => world.approve(
            "approval.grant",
            &grant(serde_json::json!({ "op": "connect" })),
            &page(A),
        ),
    };
    let text = world.deliver(2, &decide_params(&token), admitted);
    assert!(!text.contains("error_typed"), "change {change}: {text}");
    for (store, read) in [(world.memory(), "memory"), (world.file(), "the file")] {
        assert!(
            !store.flag(A, rule),
            "change {change}: the {flag} rule, in {read}"
        );
        assert_eq!(
            store.entry(A).is_some(),
            change != 1,
            "change {change}, in {read}"
        );
    }
    // A disconnect narrows the feed grant too; a rule off or a
    // replacement, only the rules.
    if flag == "feeds" && change == 1 {
        assert!(!feed(&mut world.engine, A).0, "change {change}: no grant");
    }
    world.send(reported);
    for (store, read) in [(world.memory(), "memory"), (world.file(), "the file")] {
        assert!(
            !store.flag(A, rule),
            "change {change}: after the report, in {read}"
        );
    }
}

/// Codex's F7: the user's manifest disconnect of A waits in the mailbox
/// while the page connects A again (or doesn't): the older disconnect
/// leaves the later connection, in memory and on reload; with no connect
/// since, A is disconnected.
fn disconnect_and_a_later_connect(seed: u64) {
    let mut rng = Rng::new(seed);
    let records = if rng.one_in(2) {
        format!(r#"{{"version":1,"records":{{"{A}":{MANAGED}}}}}"#)
    } else {
        START_RECORDS.to_owned()
    };
    let mut world = World::new(&records, site_feeds_granted(false));
    let control = rng.control();
    noise(&mut rng, &mut world, control, 2);
    connect_page(&mut world, A);
    let admitted = world.accept();
    let later = !rng.one_in(3);
    if later {
        if rng.one_in(2) {
            let reported = disconnect_user(&mut world, A);
            world.send(reported);
        }
        connect_page(&mut world, A);
    }
    let text = world.deliver(1, &disconnect_params(A), admitted);
    assert!(!text.contains("error_typed"), "{text}");
    assert_eq!(world.memory().entry(A).is_some(), later, "in memory");
    assert_eq!(world.file().entry(A).is_some(), later, "on reload");
}

/// Codex's F2: A connected, its identity active, its grant off, no debt.
/// Main's direct grant (or a feeds allow) runs; between its admission and
/// its debt's settlement, the user disconnects A through the loop, whose
/// debt is recorded at the number the request came at. The older grant
/// never pays the later debt: nothing turns A's grant on before the
/// disconnect's report runs, nor after.
fn payment_and_a_disconnect_inside_it(seed: u64) {
    let mut rng = Rng::new(seed);
    let mut world = World::new(START_RECORDS, site_feeds_granted(false));
    let control = rng.control();
    noise(&mut rng, &mut world, control, 2);
    connect_page(&mut world, A);
    let by_consent = rng.one_in(2);
    let token = by_consent.then(|| consent_token(&mut world.engine, &mut world.io, FEEDS_MANIFEST));
    let admitted = if by_consent {
        world.accept()
    } else {
        world.accept_for(ops::IDENTITIES)
    };
    let vault = Arc::clone(&world.vault);
    let reported = Arc::new(Mutex::new(None));
    let slot = Arc::clone(&reported);
    world.engine.shared_mut().before_owes = Some(Box::new(move || {
        let out = loop_request(
            &vault,
            "approval.revoke",
            &revoke(A, serde_json::json!("grant")),
            &Context::chrome(),
        );
        *slot.lock().unwrap() = Some(changes_of(out, "approval.revoke"));
    }));
    match &token {
        Some(token) => {
            world.deliver(2, &decide_params(token), admitted);
        }
        None => {
            world.deliver_to(2, ops::IDENTITIES, &grant_params(A), admitted);
        }
    }
    let reported = reported
        .lock()
        .unwrap()
        .take()
        .expect("the disconnect ran inside it");
    let key = JsString::from(A);
    assert!(
        !feed(&mut world.engine, A).0,
        "consent {by_consent}: no grant before the report"
    );
    assert!(
        !durable_feeds(&world.io, &site_feeds_granted(false)).feed_granted_on_file(&key),
        "consent {by_consent}: none written"
    );
    world.send(reported);
    assert!(
        !feed(&mut world.engine, A).0,
        "consent {by_consent}: nor after"
    );
    connect_page(&mut world, A);
    let (mut engine, _, _) = restart(&world, durable_feeds(&world.io, &site_feeds_granted(false)));
    assert!(
        !feed(&mut engine, A).1,
        "consent {by_consent}: nor after a restart"
    );
}

/// Codex's fifth review, finding 2: the chrome's feed revoke and main's
/// feed grant, both accepted before the thread runs either, run in the
/// loop's order; the one last stands (a grant positively), in memory, on
/// disk and after a restart.
fn two_direct_requests(seed: u64) {
    let mut rng = Rng::new(seed);
    let site = if rng.one_in(2) { A } else { rng.control() };
    let other = if site == A { rng.control() } else { A };
    let feeds = pair(true, if site == A { other } else { site }, true);
    let mut world = World::new(START_RECORDS, feeds.clone());
    noise(&mut rng, &mut world, other, 2);
    connect_page(&mut world, site);
    let case = rng.below(4);
    let granted = case != 1;
    let (revoke_p, grant_p) = (revoke_params(site), grant_params(site));
    match case {
        0 => {
            let r = world.accept_for(ops::IDENTITIES);
            let g = world.accept_for(ops::IDENTITIES);
            world.deliver_as(1, ops::IDENTITIES, &revoke_p, r, ops::Caller::Chrome);
            world.deliver_as(2, ops::IDENTITIES, &grant_p, g, ops::Caller::Shell);
        }
        1 => {
            let g = world.accept_for(ops::IDENTITIES);
            let r = world.accept_for(ops::IDENTITIES);
            world.deliver_as(1, ops::IDENTITIES, &grant_p, g, ops::Caller::Shell);
            world.deliver_as(2, ops::IDENTITIES, &revoke_p, r, ops::Caller::Chrome);
        }
        2 => {
            let r = world.accept_for(ops::IDENTITIES);
            let g = world.accept_for(ops::IDENTITIES);
            world.io.fail_feeds = true;
            let text = world.deliver_as(1, ops::IDENTITIES, &revoke_p, r, ops::Caller::Chrome);
            world.io.fail_feeds = false;
            assert_eq!(text, TRUE);
            world.deliver_as(2, ops::IDENTITIES, &grant_p, g, ops::Caller::Shell);
        }
        _ => {
            let r = world.accept_for(ops::IDENTITIES);
            world.deliver_as(1, ops::IDENTITIES, &revoke_p, r, ops::Caller::Chrome);
            let g = world.accept_for(ops::IDENTITIES);
            world.deliver_as(2, ops::IDENTITIES, &grant_p, g, ops::Caller::Shell);
        }
    }
    let key = JsString::from(site);
    assert_eq!(feed(&mut world.engine, site).1, granted, "case {case}");
    let on_disk = durable_feeds(&world.io, &feeds);
    assert_eq!(
        on_disk.feed_granted_on_file(&key),
        granted,
        "case {case}: on disk"
    );
    let (mut engine, _, _) = restart(&world, on_disk);
    assert_eq!(feed(&mut engine, site).1, granted, "case {case}: restarted");
}

/// Codex's fifth review, finding 3: while the permissions can't be read, a
/// check of A whose manifest is gone is refused (once or more), and A's
/// record keeps its owners; once they read, the same check prunes A in
/// the same process, its connection gone from the file, B left.
fn refused_prune(seed: u64) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mut rng = Rng::new(seed);
        let records = format!(r#"{{"version":1,"records":{{"{A}":{MANAGED}}}}}"#);
        let mut world = over_unread_permissions(&records, true);
        let mut id = 1;
        for _ in 0..1 + rng.below(2) {
            let fetch = world.check_out(id);
            world.fetched(id, fetch, None);
            id += 1;
        }
        let record = world.manifest_op(id, &get_params(A), ops::Caller::Shell);
        id += 1;
        assert!(
            record.contains("autoApprove.publish") && record.contains("connection"),
            "owners kept: {record}"
        );
        let file = world.dir.path().join("swarm-permissions.json");
        std::fs::set_permissions(world.dir.path(), std::fs::Permissions::from_mode(0o755)).unwrap();
        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o600)).unwrap();
        let fetch = world.check_out(id);
        let text = world.fetched(id, fetch, None);
        assert!(text.contains(r#"["pruned",{"boolean":true}]"#), "{text}");
        let on_disk = reloaded(world.dir.path());
        assert!(on_disk.entry(A).is_none(), "its connection gone");
        assert!(on_disk.entry("https://b.example").is_some(), "B left");
    }
    #[cfg(not(unix))]
    let _ = seed;
}

/// Codex's fifth review, finding 4, and its sixth's findings 1 and 2: a
/// feeds allow never owns what it didn't make. A's own grant under
/// unlisted debts, or a feed store not known: the allow is refused before
/// its journal; once read, it leaves A's own grant A's (dropping feeds
/// leaves it), or makes the grant (dropping feeds takes it). The control:
/// a grant the manifest made goes when feeds go.
fn allow_ownership(seed: u64) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mut rng = Rng::new(seed);
        let case = rng.below(3);
        let own = case == 0;
        let dir = tempfile::tempdir().unwrap();
        let debts = dir.path().join(crate::grants::OWED_REVOKES_DIR);
        if own {
            malformed_debt(dir.path(), "https://other.example");
            std::fs::set_permissions(&debts, std::fs::Permissions::from_mode(0o000)).unwrap();
        }
        let mut world = World::in_dir(dir, START_RECORDS, site_feeds_granted(own));
        if case == 1 {
            world.engine.shared_mut().keeper = Keeper::with_evidence(FeedStore::empty(), false);
        }
        let control = rng.control();
        noise(&mut rng, &mut world, control, 2);
        connect_page(&mut world, A);
        let token = consent_token(&mut world.engine, &mut world.io, FEEDS_MANIFEST);
        let saves = world.io.manifest_saves.len();
        let admitted = world.accept();
        let text = world.deliver(2, &decide_params(&token), admitted);
        if case == 2 {
            assert!(!text.contains("error_typed"), "control: {text}");
        } else {
            assert!(storage(&text), "case {case}: {text}");
            assert_eq!(
                world.io.manifest_saves.len(),
                saves,
                "case {case}: refused before its journal"
            );
            if own {
                std::fs::set_permissions(&debts, std::fs::Permissions::from_mode(0o700)).unwrap();
                tick_until(&mut world.engine, &mut world.io, 8, |engine, _| {
                    feed(engine, A).1
                });
            } else {
                world.io.reloads = Some(site_feeds_granted(false));
            }
            let token = consent_token(&mut world.engine, &mut world.io, FEEDS_MANIFEST);
            let admitted = world.accept();
            let text = world.deliver(3, &decide_params(&token), admitted);
            assert!(!text.contains("error_typed"), "case {case}: {text}");
        }
        let owns =
            saved_record(&world.io, A).is_some_and(|record| record.contains(r#""feedGrant""#));
        assert_eq!(owns, !own, "case {case}: owns only what it made");
        assert!(feed(&mut world.engine, A).1, "case {case}: on");
        let fetch = world.check_out(4);
        world.fetched(4, fetch, Some(MANIFEST));
        assert_eq!(
            feed(&mut world.engine, A).0,
            own,
            "case {case}: after feeds are dropped"
        );
    }
    #[cfg(not(unix))]
    let _ = seed;
}

/// Codex's fifth review, finding 4, the first run: an allow waits while
/// the page replaces A's entry (after which no enable of it stands), and
/// the page turns the rule on itself just as the allow's journal is
/// published. The allow's rule enable is left undone at its first run, so
/// the record never owns the rule the user turned on: a manifest dropping
/// publish leaves it.
fn first_run_ownership(seed: u64) {
    let mut rng = Rng::new(seed);
    let mut world = World::new(START_RECORDS, site_feeds_granted(false));
    let control = rng.control();
    noise(&mut rng, &mut world, control, 2);
    connect_page(&mut world, A);
    let token = consent_token(&mut world.engine, &mut world.io, MANIFEST);
    let admitted = world.accept();
    connect_page(&mut world, A);
    let vault = Arc::clone(&world.vault);
    let landed = Arc::new(Mutex::new(None));
    let slot = Arc::clone(&landed);
    world.engine.shared_mut().before_publish = Some(Box::new(move || {
        let out = loop_request(
            &vault,
            "approval.grant",
            &grant(serde_json::json!({ "op": "flag", "flag": "publish" })),
            &page(A),
        );
        *slot.lock().unwrap() = Some(loop_ok(&out));
    }));
    let text = world.deliver(2, &decide_params(&token), admitted);
    assert!(!text.contains("error_typed"), "{text}");
    assert_eq!(*landed.lock().unwrap(), Some(true), "the page's rule on");
    assert!(world.file().flag(A, SwarmFlag::Publish), "the user's rule");
    let record = saved_record(&world.io, A).unwrap_or_default();
    assert!(
        !record.contains(r#""autoApprove.publish""#),
        "the record owns no rule it didn't make: {record}"
    );
    let fetch = world.check_out(3);
    world.fetched(3, fetch, Some(FEEDS_MANIFEST));
    assert!(
        world.file().flag(A, SwarmFlag::Publish),
        "left when publish goes"
    );
}

/// Codex's fifth review, finding 5: debts unlisted at the start, listed
/// again while A's (its grant on, in a feed store no write fits) can't be
/// paid: A stays withheld by its debt, the mask naming it.
fn debt_read_again(seed: u64) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = seed;
        let world = World::new(START_RECORDS, FeedStore::empty());
        let (ledger, owed) = world.shared();
        assert!(owed.owe_feed(A, ledger.seq()));
        let debts = world.dir.path().join(crate::grants::OWED_REVOKES_DIR);
        std::fs::set_permissions(&debts, std::fs::Permissions::from_mode(0o000)).unwrap();
        let mut grants = Grants::new();
        grants.configure(world.dir.path().to_owned(), vec![StoreKind::Swarm], 0);
        let (mut engine, mut io) = started(&mut grants, compact_feeds_past_the_room(), true, true);
        assert!(!feed(&mut engine, A).1, "withheld, all");
        std::fs::set_permissions(&debts, std::fs::Permissions::from_mode(0o700)).unwrap();
        for _ in 0..2 {
            let due = engine.next_due().expect("listed again");
            engine.tick(&mut io, due).unwrap();
            assert_eq!(feed(&mut engine, A), (true, false), "withheld by its debt");
        }
    }
    #[cfg(not(unix))]
    let _ = seed;
}

/// Codex's fifth review, finding 6: after a restart with A's debt
/// outstanding and no user change since, main's direct grant, or a feeds
/// allow (the store read only as it runs), pays it and is made.
fn debt_from_disk(seed: u64) {
    let mut rng = Rng::new(seed);
    let by = if rng.one_in(2) { "direct" } else { "consent" };
    let mut world = World::new(START_RECORDS, site_feeds());
    let control = rng.control();
    noise(&mut rng, &mut world, control, 2);
    connect_page(&mut world, A);
    disconnect_user(&mut world, A);
    connect_page(&mut world, A);
    assert_eq!(owed_on_disk(&world), [A]);
    let mut grants = Grants::new();
    grants.configure(world.dir.path().to_owned(), vec![StoreKind::Swarm], 0);
    let refused = Arc::new(AtomicBool::new(false));
    let parts = parts_of(&mut grants);
    let ledger = parts.2.0.clone();
    let mut engine = engine_over(parts, START_RECORDS, site_feeds(), &refused);
    let mut io = Fake::default();
    if by == "direct" {
        io.fail_feeds = true;
    } else {
        engine.shared_mut().keeper = Keeper::with_evidence(FeedStore::empty(), false);
    }
    engine.begin(&mut io, 0);
    io.fail_feeds = false;
    assert_eq!(owed_in(world.dir.path()), [A], "{by}: still owed");
    let text = if by == "direct" {
        let admitted = crate::swarm::thread::admission(&ledger, ops::IDENTITIES);
        engine
            .op_numbered(
                &mut io,
                0,
                1,
                ops::IDENTITIES,
                Some(&grant_params(A)),
                ops::Caller::Shell,
                admitted,
            )
            .unwrap();
        result_of(io.answer_of(1))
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
        result_of(io.answer_of(2))
    };
    assert!(!text.contains("error_typed"), "{by}: {text}");
    assert!(feed(&mut engine, A).1, "{by}: made");
    assert!(owed_in(world.dir.path()).is_empty(), "{by}: paid");
}

/// Codex's fifth review, finding 7: the permissions loaded unread (A and B
/// on disk); the page's connect of the control is the first change. While
/// the file can't be read it is refused, nothing written over it; once it
/// can, it is read again first, and the connect is written beside A and B.
fn loop_connect_over_unread_permissions(seed: u64) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mut rng = Rng::new(seed);
        let readable = !rng.one_in(3);
        let site = if rng.one_in(2) {
            "https://c.example"
        } else {
            "https://d.example"
        };
        let world = over_unread_permissions(START_RECORDS, !readable);
        let flag = rng.one_in(3);
        let out = loop_request(
            &world.vault,
            "approval.grant",
            &grant(serde_json::json!({ "op": "connect" })),
            &page(site),
        );
        assert_eq!(loop_ok(&out), readable, "readable {readable}");
        if flag && readable {
            let out = loop_request(
                &world.vault,
                "approval.grant",
                &grant(serde_json::json!({ "op": "flag", "flag": "publish" })),
                &page(site),
            );
            assert!(loop_ok(&out));
        }
        if !readable {
            let file = world.dir.path().join("swarm-permissions.json");
            std::fs::set_permissions(world.dir.path(), std::fs::Permissions::from_mode(0o755))
                .unwrap();
            std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o600)).unwrap();
        }
        let on_disk = reloaded(world.dir.path());
        assert!(on_disk.entry(A).is_some(), "readable {readable}: A");
        assert!(
            on_disk.flag(A, SwarmFlag::Publish),
            "readable {readable}: A's rule"
        );
        assert!(
            on_disk.entry("https://b.example").is_some(),
            "readable {readable}: B"
        );
        assert_eq!(
            on_disk.entry(site).is_some(),
            readable,
            "readable {readable}"
        );
    }
    #[cfg(not(unix))]
    let _ = seed;
}

/// Codex's sixth review, finding 1: A's grant on and withheld while the
/// debts can't be listed; the bit is A's own disconnect's (A connected
/// again since) or the control owes the debt. The feeds allow is refused,
/// claiming nothing; once listed, A's own debt is paid or the control's,
/// the next allow makes the grant or leaves A's own, which survive a
/// restart, and dropping feeds takes back only the manifest's.
fn allow_over_unlisted_debts(seed: u64) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mut rng = Rng::new(seed);
        let own = rng.one_in(2);
        let control = rng.control();
        let feeds = pair(true, control, true);
        let mut world = World::new(START_RECORDS, feeds.clone());
        connect_page(&mut world, A);
        if own {
            disconnect_user(&mut world, A);
            connect_page(&mut world, A);
        } else {
            let (ledger, owed) = world.shared();
            assert!(owed.owe_feed(control, ledger.seq()));
        }
        let debts = world.dir.path().join(crate::grants::OWED_REVOKES_DIR);
        std::fs::set_permissions(&debts, std::fs::Permissions::from_mode(0o000)).unwrap();
        let mut grants = Grants::new();
        grants.configure(world.dir.path().to_owned(), vec![StoreKind::Swarm], 0);
        let (mut engine, mut io) = started(&mut grants, feeds.clone(), true, true);
        io.reads_saves = true;
        let token = consent_token(&mut engine, &mut io, FEEDS_MANIFEST);
        let text = op_on(
            &mut engine,
            &mut io,
            2,
            ops::MANIFEST,
            &decide_params(&token),
        );
        assert!(storage(&text), "own {own}: {text}");
        let record = io
            .manifest_saves
            .last()
            .map_or(serde_json::Value::Null, |saved| record_in(saved, A));
        assert!(
            record["acknowledged"].get("feeds").is_none()
                && record["managed"].get("feedGrant").is_none(),
            "own {own}: nothing claimed: {record}"
        );
        std::fs::set_permissions(&debts, std::fs::Permissions::from_mode(0o700)).unwrap();
        tick_until(&mut engine, &mut io, 8, |_, _| {
            owed_in(world.dir.path()).is_empty()
        });
        assert_eq!(
            feed(&mut engine, A).0,
            !own,
            "own {own}: the old bit goes with its own debt only"
        );
        let token = consent_token(&mut engine, &mut io, FEEDS_MANIFEST);
        let text = op_on(
            &mut engine,
            &mut io,
            3,
            ops::MANIFEST,
            &decide_params(&token),
        );
        assert!(!text.contains("error_typed"), "own {own}: {text}");
        assert!(feed(&mut engine, A).1, "own {own}: granted");
        let saved = io.manifest_saves.last().unwrap().clone();
        assert_eq!(
            record_in(&saved, A)["managed"].get("feedGrant").is_some(),
            own,
            "own {own}: owns only the grant it made"
        );
        let on_disk = durable_feeds(&io, &feeds);
        drop((engine, io));
        let (mut engine, mut io) = restart_over(&world, &saved, on_disk);
        assert!(feed(&mut engine, A).1, "own {own}: after a restart");
        check_with(&mut engine, &mut io, 4, MANIFEST);
        assert_eq!(feed(&mut engine, A).0, !own, "own {own}: dropping feeds");
    }
    #[cfg(not(unix))]
    let _ = seed;
}

/// Codex's sixth review, finding 2: a journal names only the feed grants
/// it can tell. A's own grant over an unknown feed store: the allow is
/// refused before its journal; once read, its journal names no grant, and
/// A's grant survives its replay and feeds dropping. A's grant off, the
/// journal's first effect failing: the next start can't read the feed
/// store, so the replay waits; once read, the grant is let go, and the
/// next allow makes it.
fn journal_evidence(seed: u64) {
    let mut rng = Rng::new(seed);
    let control = rng.control();
    if rng.one_in(2) {
        let mut world = World::new(START_RECORDS, FeedStore::empty());
        world.engine.shared_mut().keeper = Keeper::with_evidence(FeedStore::empty(), false);
        noise(&mut rng, &mut world, control, 2);
        connect_page(&mut world, A);
        let token = consent_token(&mut world.engine, &mut world.io, FEEDS_MANIFEST);
        let saves = world.io.manifest_saves.len();
        let admitted = world.accept();
        let text = world.deliver(2, &decide_params(&token), admitted);
        assert!(storage(&text), "{text}");
        assert_eq!(
            world.io.manifest_saves.len(),
            saves,
            "no journal from an unknown store"
        );
        world.io.reloads = Some(site_feeds());
        let token = consent_token(&mut world.engine, &mut world.io, FEEDS_MANIFEST);
        world.io.fail_saves_from = Some(world.io.manifest_saves.len() + 1);
        let admitted = world.accept();
        world.deliver(3, &decide_params(&token), admitted);
        world.io.fail_saves_from = None;
        let journal = world.io.manifest_saves.last().unwrap().clone();
        let doc: serde_json::Value = serde_json::from_str(&journal).unwrap();
        let managed = &doc["pending"]["record"]["managed"];
        assert!(
            managed.get("feedGrant").is_none() && managed.get("identity").is_none(),
            "{journal}"
        );
        let (mut engine, mut io) = restart_over(&world, &journal, site_feeds());
        assert!(
            !io.manifest_saves.last().unwrap().contains(r#""pending""#),
            "replayed"
        );
        check_with(&mut engine, &mut io, 4, MANIFEST);
        assert!(feed(&mut engine, A).1, "A's own grant left");
    } else {
        let mut world = World::new(START_RECORDS, site_feeds_granted(false));
        noise(&mut rng, &mut world, control, 2);
        connect_page(&mut world, A);
        let token = consent_token(&mut world.engine, &mut world.io, FEEDS_MANIFEST);
        world.io.fail_feeds = true;
        let admitted = world.accept();
        let text = world.deliver(2, &decide_params(&token), admitted);
        world.io.fail_feeds = false;
        assert!(text.contains("error_typed"), "{text}");
        let journal = world.io.manifest_saves.last().unwrap().clone();
        assert!(journal.contains(r#""feedGrant""#) && journal.contains(r#""pending""#));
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
        io.manifest_saves.push(journal);
        engine.begin(&mut io, 0);
        tick_until(&mut engine, &mut io, 1 + rng.below(3), |_, _| false);
        assert!(
            io.manifest_saves.last().unwrap().contains(r#""pending""#),
            "the replay waits for the feed store"
        );
        io.reloads = Some(site_feeds_granted(false));
        tick_until(&mut engine, &mut io, 4, |_, io| {
            !io.manifest_saves.last().unwrap().contains(r#""pending""#)
        });
        let saved = io.manifest_saves.last().unwrap().clone();
        assert!(!saved.contains(r#""pending""#), "replayed once read");
        assert!(
            record_in(&saved, A)["managed"].get("feedGrant").is_none(),
            "{saved}"
        );
        let text = check_with(&mut engine, &mut io, 5, FEEDS_MANIFEST);
        if let Some(token) = text
            .split(r#"["token",{"string":""#)
            .nth(1)
            .and_then(|rest| rest.split('"').next())
        {
            let text = op_on(
                &mut engine,
                &mut io,
                6,
                ops::MANIFEST,
                &decide_params(token),
            );
            assert!(!text.contains("error_typed"), "{text}");
        }
        assert!(feed(&mut engine, A).1, "the grant made at last");
    }
}

/// Codex's sixth review, finding 2, the debt: a feeds allow for A, whose
/// old grant is on with its revoke owed, saves its journal and the process
/// dies before any effect. At the next start the revoke can't be written
/// (no write fits), so the debt and the bit are there at the replay: that
/// bit is the debt's, never the journal's, and the record lets it go;
/// once paid, the next allow makes the grant.
fn replay_over_an_owed_bit(seed: u64) {
    let _ = seed;
    let mut world = World::new(START_RECORDS, site_feeds());
    connect_page(&mut world, A);
    disconnect_user(&mut world, A);
    connect_page(&mut world, A);
    let before = tempfile::tempdir().unwrap();
    copy_dir(world.dir.path(), before.path());
    let token = consent_token(&mut world.engine, &mut world.io, FEEDS_MANIFEST);
    let admitted = world.accept();
    world.deliver(2, &decide_params(&token), admitted);
    let journal = world
        .io
        .manifest_saves
        .iter()
        .rev()
        .find(|saved| saved.contains(r#""pending""#))
        .unwrap()
        .clone();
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
    io.manifest_saves.push(journal);
    engine.begin(&mut io, 0);
    tick_until(&mut engine, &mut io, 6, |_, io| {
        !io.manifest_saves.last().unwrap().contains(r#""pending""#)
    });
    let saved = io.manifest_saves.last().unwrap().clone();
    assert!(!saved.contains(r#""pending""#), "replayed");
    assert_eq!(owed_in(before.path()), [A], "the debt still there");
    assert!(
        record_in(&saved, A)["managed"].get("feedGrant").is_none(),
        "{saved}"
    );
    engine.shared_mut().keeper = Keeper::new(site_feeds());
    tick_until(&mut engine, &mut io, 4, |_, _| {
        owed_in(before.path()).is_empty()
    });
    let token = consent_token(&mut engine, &mut io, FEEDS_MANIFEST);
    let text = op_on(
        &mut engine,
        &mut io,
        3,
        ops::MANIFEST,
        &decide_params(&token),
    );
    assert!(!text.contains("error_typed"), "{text}");
    assert!(feed(&mut engine, A).1, "the next allow makes the grant");
}

/// Codex's seventh review, finding 1: a widening's detach for one site,
/// its report reaching the thread while another site's journal waits on
/// the feed store, waits too, and runs once the journal is replayed; a
/// manifest dropping the rule's capability then leaves the user's rule.
/// The rule (publish or signing) and the user's unrelated changes of the
/// control drawn from the seed.
fn widening_while_a_journal_waits(seed: u64) {
    let mut rng = Rng::new(seed);
    let rule = if rng.one_in(2) { "publish" } else { "signing" };
    let most = rng.below(3);
    widening_detach_waits(rule, &mut |world: &mut World| {
        noise(&mut rng, world, SITES[2], most);
    });
}

/// Codex's seventh review, finding 2: an earlier allow's owner of the feed
/// grant, the grant gone since (its debt paid after a lost detach), or the
/// debts unlisted: a new capability sharing the grant plans it, or is
/// refused until it can tell. Which capability came first, whether the
/// debts are listed, and the user's unrelated changes drawn from the seed.
fn earlier_owner_and_a_new_capability(seed: u64) {
    let mut rng = Rng::new(seed);
    let (from, add) = if rng.one_in(2) {
        ("signing", "feeds")
    } else {
        ("feeds", "signing")
    };
    let unlisted = cfg!(unix) && rng.one_in(2);
    let most = rng.below(3);
    previous_owner(from, add, unlisted, &mut |world: &mut World| {
        noise(&mut rng, world, SITES[2], most);
    });
}

/// Codex's eighth review, finding 1: an older rule-off's detach, its report
/// delivered after the page turned the rule on again, leaves the later on;
/// a final off stands. Whether a record manages the rule, the order of the
/// reports and the user's unrelated changes drawn from the seed.
fn older_off_and_a_later_rule_on(seed: u64) {
    let mut rng = Rng::new(seed);
    let managed = rng.one_in(2);
    let case = ["in order", "between", "a final off"][rng.below(3)];
    let most = rng.below(3);
    rule_on_after_an_off(managed, case, &mut |world: &mut World| {
        noise(&mut rng, world, SITES[2], most);
    });
}

/// Codex's eighth review, finding 2: a check already fetching leaves the
/// rule the page turned on after it came, live, after a crash, and in its
/// journal's replay. What the fetch finds, the route and the user's
/// unrelated changes drawn from the seed.
fn check_fetching_and_a_later_rule(seed: u64) {
    let mut rng = Rng::new(seed);
    let found = if rng.one_in(2) {
        Some(FEEDS_MANIFEST)
    } else {
        None
    };
    let case = ["later rule", "after a crash", "control"][rng.below(3)];
    let most = rng.below(3);
    check_and_a_later_rule(found, case, &mut |world: &mut World| {
        noise(&mut rng, world, SITES[2], most);
    });
}

/// Codex's eighth review, finding 3: a disconnect's detach waiting behind a
/// check leaves main's direct grant made after the page connected again.
fn old_disconnect_and_a_later_direct_grant(seed: u64) {
    let mut rng = Rng::new(seed);
    let most = rng.below(3);
    old_disconnect_and_a_later_grant(&mut |world: &mut World| {
        noise(&mut rng, world, SITES[2], most);
    });
}

/// Codex's eighth review, R3: a replay reads what an earlier run made from
/// the live debts, with the loop's disconnect landing at the debt's read,
/// or not (the converse).
fn replay_reading_the_live_debt(seed: u64) {
    let mut rng = Rng::new(seed);
    let disconnect = !rng.one_in(3);
    let most = rng.below(3);
    replay_reads_the_live_debt(disconnect, &mut |world: &mut World| {
        noise(&mut rng, world, SITES[2], most);
    });
}

/// Codex's eighth review, the split start: a direct grant whose inline
/// detach can't run past another site's journal is refused before it is
/// made, and made once a full start replays that journal.
fn split_starts_widening(seed: u64) {
    let mut rng = Rng::new(seed);
    let most = rng.below(3);
    split_start_refusal(&mut |world: &mut World| {
        noise(&mut rng, world, SITES[2], most);
    });
}

/// Codex's ninth review: an allow waits for a check of its site that came
/// before it, refused when that check finds the manifest changed, made
/// when it doesn't; a check after the allow may take it away.
fn allow_and_an_earlier_check_of_its_site(seed: u64) {
    let mut rng = Rng::new(seed);
    let case = ["changed", "unchanged", "later check"][(seed % 3) as usize];
    let most = rng.below(3);
    allow_and_an_earlier_check(case, &mut |world: &mut World| {
        noise(&mut rng, world, SITES[2], most);
    });
}

/// Codex's ninth review: a manifest disconnect queued behind a check owes
/// no revoke of a direct grant accepted after it, which ran first.
fn queued_disconnect_and_a_later_direct_grant(seed: u64) {
    let mut rng = Rng::new(seed);
    let most = rng.below(3);
    queued_disconnect_and_a_later_grant(&mut |world: &mut World| {
        noise(&mut rng, world, SITES[2], most);
    });
}

/// Codex's ninth review: an acknowledgement made by the grant on goes when
/// a check takes that grant with another capability's last owner.
fn existing_grant_acknowledgement_and_its_grant(seed: u64) {
    let mut rng = Rng::new(seed);
    let most = rng.below(3);
    // Each route in turn, so every seed count covers them all.
    let route = [
        "drop",
        "ask each time",
        "ask each time, feeds owns it too",
        "individual on a sheet",
    ][(seed % 4) as usize];
    existing_grant_acknowledgement(route, &mut |world: &mut World| {
        noise(&mut rng, world, SITES[2], most);
    });
}
