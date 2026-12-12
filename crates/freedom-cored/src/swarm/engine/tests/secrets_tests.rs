//! `deriveSharedSecrets`' secrets from the vault to the frame (AGENTS.md
//! rule 3, design 0001's "Secrets in memory"): the vault derives them for
//! its ask, the machine holds them until the guard, which refuses them or
//! answers them, and the thread writes the answer as the writer sends it.
//! On Linux, nothing on that way leaves an unwiped copy of them behind
//! ([`crate::residue`]).

use super::*;
use fc_swarm_provider::machine::keeper::Keeper;
use fc_swarm_provider::stores::feeds::FeedStore;
use zeroize::Zeroizing;

/// A site keys.json gives an encryption key for.
const KEYED: &str = "https://app.example";
/// The keys its page names: the generator, and the point of private key 2.
const G: &str = "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798";
const G2: &str = "02c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5";

/// The vault, unlocked with the test mnemonic, and an engine whose stores
/// have moved, holding the vault's own Swarm grants, moved too (under the
/// directory given back): `KEYED` connected and holding its feed grant.
fn world() -> (crate::vault::Vault, Engine, tempfile::TempDir) {
    let mut vault = crate::vault::tests::unlocked();
    let root = tempfile::tempdir().unwrap();
    vault.configure_grants(
        root.path().to_owned(),
        vec![fc_approval::stores::StoreKind::Swarm],
    );
    let (grants, _) = vault.swarm_grants();
    let _ = grants.lock().unwrap().connect(KEYED, 1);
    let mut shared = Shared::new(grants, Bindings::default());
    shared.stores_moved = true;
    let feeds = format!(
        r#"{{"version":2,"nextPublisherKeyIndex":0,"origins":{{"{KEYED}":{{"activeIdentityId":"bee-wallet","identities":{{"bee-wallet":{{"id":"bee-wallet","mode":"bee-wallet","publisherKeyIndex":null,"walletIndex":null,"label":"Bee","createdAt":1,"lastUsedAt":null}}}},"feedGranted":true,"grantedAt":1,"feeds":{{}}}}}}}}"#
    );
    shared.keeper = Keeper::new(FeedStore::load(Some(feeds.as_bytes()), 0, |_| false).store);
    (vault, Engine::new(Bounds::default(), shared, true), root)
}

/// What `KEYED`'s encryption key shares with `G` and `G2`, derived here,
/// held on the stack.
fn expected() -> [Zeroizing<[u8; 32]>; 2] {
    let seed = fc_keys::Mnemonic::parse(crate::vault::tests::ABANDON)
        .unwrap()
        .to_seed();
    let site = fc_swarm_provider::site_keys::encryption_site(KEYED);
    let key = fc_keys::freedom::derive_site_encryption(&seed, &site).unwrap();
    [G, G2].map(|public| {
        let public: [u8; 33] = fc_swarm_provider::chunks::unhex(public).unwrap();
        key.shared_x(&public).unwrap()
    })
}

/// A secret's lowercase hex, on the stack.
fn hex_of(secret: &[u8; 32]) -> [u8; 64] {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut out = [0u8; 64];
    for (i, byte) in secret.iter().enumerate() {
        out[2 * i] = DIGITS[usize::from(byte >> 4)];
        out[2 * i + 1] = DIGITS[usize::from(byte & 15)];
    }
    out
}

/// Request `id`, `deriveSharedSecrets` for `G` and `G2`: its vault ask
/// answered by the vault, then the guard's live facts, the document `live`
/// or gone.
fn derive(
    engine: &mut Engine,
    io: &mut Fake,
    vault: &mut crate::vault::Vault,
    id: u64,
    live: bool,
) {
    let page = PageContext {
        origin: KEYED.to_owned(),
        top_origin: KEYED.to_owned(),
        frame: 1,
        navigation: 1,
        agent: Some(false),
        transport_key: None,
    };
    let keys = Value::array([Value::str(G), Value::str(G2)]);
    let asked = params(
        "swarm_deriveSharedSecrets",
        Value::object([("publicKeys", keys)]),
        Some(60_000),
    );
    engine.request(io, 0, id, asked, Some(page)).unwrap();
    let (tag, ask) = io.vaults.pop().unwrap();
    assert!(matches!(&ask, VaultAsk::Encryption(ask) if ask.feed_grant));
    let answer = vault.swarm_vault(&ask);
    engine.vaulted(io, 0, tag, answer).unwrap();
    let (recheck, method, _) = io.last();
    assert_eq!(method, "approval.recheck");
    let facts = if live {
        r#"{"live":true,"agent":false}"#
    } else {
        r#"{"live":false,"agent":false}"#
    };
    engine.response(io, 0, recheck, Ok(facts)).unwrap();
}

/// One answered and one refused, each to its frame, as the thread writes
/// it; then every request retires. The answer holds both secrets' hex in
/// the page's order.
fn answered_and_refused(secrets: &[Zeroizing<[u8; 32]>; 2]) {
    let (mut vault, mut engine, _root) = world();
    let mut io = Fake::default();
    let link = crate::transport::Link::new();

    derive(&mut engine, &mut io, &mut vault, 1, true);
    let answer = io.answer_of(1);
    assert!(
        matches!(&answer, Answer::Secrets(s) if s.len() == 2),
        "{answer:?}"
    );
    let payload = crate::swarm::thread::response(1, &answer).unwrap();
    drop(answer);
    assert!(payload.starts_with(br#"{"type":"response","id":1,"result":{"result_typed":"#));
    let at = |hex: &[u8; 64]| payload.windows(64).position(|w| w == hex.as_slice());
    let (first, second) = (at(&hex_of(&secrets[0])), at(&hex_of(&secrets[1])));
    assert!(first.is_some() && first < second, "{first:?} {second:?}");
    let reply = crate::transport::Reply::new(&link, 1, payload).unwrap();
    assert!(matches!(&reply, crate::transport::Reply::Whole(_)));
    drop(reply);

    // The document gone once the vault answered: refused, the secrets
    // dropped with the machine's stage.
    derive(&mut engine, &mut io, &mut vault, 2, false);
    let answer = io.answer_of(2);
    let Answer::Result(text) = &answer else {
        panic!("{answer:?}")
    };
    assert!(text.contains("no_address"), "{text}");
    let payload = crate::swarm::thread::response(2, &answer).unwrap();
    drop(crate::transport::Reply::new(&link, 2, payload));

    for id in [1, 2] {
        engine.written(&mut io, 0, id).unwrap();
    }
    assert_eq!((engine.memory_used(), engine.requests()), (0, 0));
}

#[test]
fn shared_secrets_reach_the_frame_and_a_refusal_drops_them() {
    answered_and_refused(&expected());
}

/// Nothing from the vault's derivation to the frame leaves an unwiped copy
/// of the secrets, raw or hex, in a request answered or one the guard
/// refused: the vault's buffer, the machine's events and outcome, the
/// answer, the response and the frame are each wiped when dropped. Before
/// #667's review the secrets passed through an ordinary `Vec`, a value's
/// strings and the answer's string, each freed unwiped. Watched in a child
/// process whose allocator looks in each block it frees, from the first
/// request to the vault's and the engine's drop.
#[cfg(target_os = "linux")]
#[test]
fn no_unwiped_copy_of_shared_secrets() {
    if !crate::residue::in_child(
        "swarm::engine::tests::secrets_tests::no_unwiped_copy_of_shared_secrets",
    ) {
        return;
    }
    let secrets = expected();
    crate::residue::start();
    // Each secret's bytes in halves, and its hex in quarters.
    let mut pieces = [[0u8; 16]; 12];
    for (secret, pieces) in secrets.iter().zip(pieces.chunks_mut(6)) {
        let hex = hex_of(secret);
        for (piece, part) in pieces
            .iter_mut()
            .zip(secret.chunks(16).chain(hex.chunks(16)))
        {
            piece.copy_from_slice(part);
        }
    }
    crate::residue::watch(&pieces);

    answered_and_refused(&secrets);
    let (copies, sizes) = crate::residue::found();
    assert_eq!(
        copies, 0,
        "unwiped copies of the shared secrets, in blocks of {sizes:?}"
    );

    // The watch sees a copy freed unwiped.
    drop(std::hint::black_box(fc_swarm_provider::chunks::hex(
        &secrets[1][..],
    )));
    assert!(crate::residue::found().0 > 0, "the watch sees nothing");
}
