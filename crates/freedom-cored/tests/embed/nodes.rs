//! The nodes in an app's own process, and the keys they start with (design
//! 0020).

use fc_keystore::OldItem;
use freedom_cored::embed::{Node, NodeKey, NodeStart, NodeStartError};

use super::*;

// abandon-12 in vectors/keys.json: `beeWallet` and `radicleKey`.
const SWARM_KEY: &str = "9a983cb3d832fbde5ab49d692b7a8bf5b5d232479c99333d0fc8e1d21f1b55b6";
const SWARM_ADDRESS: &str = "0x6Fac4D18c912343BF86fa7049364Dd4E424Ab9C0";
const RADICLE_KEY: &str = "b262e62fc6a558fd045ca68dd7000e30a135f678bc0816935e13ebe6a97e14bd";
const RADICLE_PUBLIC: [u8; 32] = [
    0x1f, 0xbc, 0x19, 0xd1, 0xe3, 0x86, 0xf9, 0x96, 0x9c, 0x5e, 0x79, 0x25, 0xd7, 0x1c, 0xe5, 0xb3,
    0x32, 0xb3, 0x99, 0xee, 0x63, 0x2b, 0x17, 0xf4, 0x74, 0x3a, 0x32, 0x48, 0x82, 0x3e, 0x24, 0x8b,
];
/// A key of nobody's here.
const OTHER_KEY: &str = "4646464646464646464646464646464646464646464646464646464646464646";

/// `own`, `after_unlock`, the key in hex, one that was kept as `kept` and the
/// key, or the error's name.
fn start(shell: &Shell, node: Node) -> String {
    started(shell.engine.as_ref().unwrap().node_start(node))
}

fn started(answer: Result<NodeStart, NodeStartError>) -> String {
    let hex =
        |key: NodeKey| -> String { key.expose().iter().map(|b| format!("{b:02x}")).collect() };
    match answer {
        Ok(NodeStart::Own) => "own".into(),
        Ok(NodeStart::AfterUnlock) => "after_unlock".into(),
        Ok(NodeStart::Wallet(key)) => hex(key),
        Ok(NodeStart::Kept(key)) => format!("kept {}", hex(key)),
        Err(error) => format!("{error:?}"),
    }
}

fn bytes(hex: &str) -> Vec<u8> {
    let digits = |pair: &[u8]| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16);
    let bytes = hex.as_bytes().chunks(2).map(digits);
    bytes.collect::<Result<_, _>>().unwrap()
}

/// What both start with, Swarm's first.
fn starts(shell: &Shell) -> [String; 2] {
    [start(shell, Node::Swarm), start(shell, Node::Radicle)]
}

fn both(what: &str) -> [String; 2] {
    [what.into(), what.into()]
}

fn wallets() -> [String; 2] {
    [SWARM_KEY.into(), RADICLE_KEY.into()]
}

fn identities(shell: &mut Shell) -> Value {
    shell.chrome("nodes.identities", json!({}))["result"].clone()
}

/// The entries of the secrets file.
fn entries(shell: &Shell) -> Vec<String> {
    let secrets = shell.file("secrets.json").unwrap_or("{}".into());
    let secrets: Value = serde_json::from_str(&secrets).unwrap();
    let entries = secrets["entries"].as_object();
    entries.map_or(Vec::new(), |entries| entries.keys().cloned().collect())
}

fn set_api_key(shell: &mut Shell) -> Value {
    let params = json!({ "id": "alchemy", "api_key": "a key of the user's" });
    shell.chrome("secrets.set_rpc_api_key", params)
}

/// The RPC API keys that are kept, by their providers.
fn api_keys(shell: &mut Shell) -> Vec<String> {
    let status = shell.chrome("secrets.rpc_api_key_status", json!({}));
    let providers = status["result"]["providers"].as_array().unwrap();
    providers
        .iter()
        .filter(|provider| provider["present"] == true)
        .map(|provider| provider["id"].as_str().unwrap().to_owned())
        .collect()
}

/// The next `times` that the shared key is asked for, it isn't found.
fn misses(keys: &Memory, times: usize) {
    keys.misses.store(times, Ordering::Relaxed);
}

/// No frame and no line of the log that `app` got has either key.
fn says_no_key(app: &Calls) {
    let said = app.lines.lock().unwrap().join("\n").into_bytes();
    let frames = app.frames.lock().unwrap();
    assert!(!frames.is_empty() && !said.is_empty());
    for key in [SWARM_KEY, RADICLE_KEY] {
        let bytes = bytes(key);
        let base64 = base64::engine::general_purpose::STANDARD_NO_PAD.encode(&bytes);
        let list = json!(bytes).to_string();
        for form in [
            key.as_bytes(),
            key.to_uppercase().as_bytes(),
            // Its last sign may stand for something else, too.
            &base64.as_bytes()[..42],
            &list.as_bytes()[1..list.len() - 1],
            &bytes,
        ] {
            let has = |text: &[u8]| text.windows(form.len()).any(|part| part == form);
            assert!(!has(&said) && !frames.iter().any(|frame| has(frame)));
        }
    }
}

/// The shared key goes, as the phone lost it.
fn lose_the_shared_key(keys: &Memory) {
    let mut items = keys.items.lock().unwrap();
    items.retain(|_, (policy, _)| *policy != Policy::Unattended);
}

/// Both nodes start with the wallet's keys, over a new start and before
/// anyone has opened it, and with their own identity when there is none. No
/// answer, no line of the log and no file has a key.
#[test]
fn nodes_start_with_the_wallets_keys() {
    let _alone = alone();
    let (root, ..) = dirs();
    let keys = Arc::new(Memory::default());
    let mut shell = Shell::over(root.path(), keys.stores());
    assert_eq!(starts(&shell), both("NotReady"));
    shell.hello();
    assert_eq!(starts(&shell), both("own"));
    let own = json!({ "swarm": { "from": "own" }, "radicle": { "from": "own" } });
    assert_eq!(identities(&mut shell), own);
    for caller in ["page", "shell"] {
        let answer = shell.call(caller, "nodes.identities", json!({}));
        let expected = if caller == "page" {
            "forbidden"
        } else {
            "none"
        };
        assert_eq!(code(&answer), expected, "{answer}");
    }

    let imported = shell.chrome("vault.import", import());
    let addresses = &imported["result"]["addresses"];
    assert_eq!(addresses["bee_wallet"], SWARM_ADDRESS, "{imported}");
    assert_eq!(starts(&shell), wallets());
    let did = fc_keys::multiformats::did_key(&RADICLE_PUBLIC);
    let wallet = json!({
        "swarm": { "from": "wallet", "address": SWARM_ADDRESS },
        "radicle": { "from": "wallet", "did": did },
    });
    assert_eq!(identities(&mut shell), wallet);
    let app = Arc::clone(&shell.app);
    assert_eq!(shell.close(), End::Closed);
    says_no_key(&app);

    let mut shell = Shell::over(root.path(), keys.stores());
    shell.hello();
    assert_eq!(shell.status()["unlocked"], false);
    assert_eq!(starts(&shell), wallets());
    let asked = keys.times_asked();
    assert_eq!(identities(&mut shell), wallet);
    assert_eq!(keys.times_asked(), asked);
    // An unlock that finds both writes nothing.
    let before = shell.file("secrets.json").unwrap();
    assert_eq!(shell.opens()["result"]["addresses"], *addresses);
    assert_eq!(shell.file("secrets.json").unwrap(), before);
    for key in [SWARM_KEY, RADICLE_KEY] {
        assert!(!before.contains(key));
    }

    let fingerprint = shell.status()["fingerprint"].clone();
    let deleted = shell.chrome("quick_unlock.delete", discard(&fingerprint));
    assert_eq!(deleted["result"], json!({}), "{deleted}");
    assert_eq!(starts(&shell), both("own"));
    assert_eq!(entries(&shell), Vec::<String>::new());
    shell.keeps_no_key(&keys);

    shell.engine.as_ref().unwrap().stop();
    assert_eq!(shell.ended(), End::Closed);
    assert_eq!(starts(&shell), both("Ended"));
    says_no_key(&shell.app);
}

/// The key store takes its time over a start, and the engine ends before it
/// has answered: the profile may be another engine's by then.
#[test]
fn a_start_that_outlasts_the_engine_hands_nothing_out() {
    let _alone = alone();
    let (root, ..) = dirs();
    let keys = Arc::new(Memory::default());
    let mut shell = Shell::over(root.path(), keys.stores());
    shell.hello();
    shell.chrome("vault.import", import());
    let (is_up, answer) = Memory::held(&keys.slow);
    std::thread::scope(|scope| {
        let engine = shell.engine.as_ref().unwrap();
        let pending = scope.spawn(|| engine.node_start(Node::Swarm).map(|_| ()));
        is_up.recv_timeout(READ_TIMEOUT).unwrap();
        engine.stop();
        assert_eq!(shell.ended(), End::Closed);
        answer.send(()).unwrap();
        let ended = pending.join().unwrap();
        assert_eq!(format!("{ended:?}"), "Err(Ended)");
    });
}

/// The same, and the wallet is deleted before it has answered, or the user
/// leaves the old app's identity: the node starts with what goes for it then.
#[test]
fn a_start_that_waited_goes_by_what_is_there_now() {
    let _alone = alone();
    for (key, method, expected) in [
        (RADICLE_KEY, "quick_unlock.delete", "own"),
        (OTHER_KEY, "nodes.use_wallet", RADICLE_KEY),
    ] {
        let (root, ..) = dirs();
        let keys = Arc::new(Memory::default());
        let mut shell = Shell::over(root.path(), keys.stores());
        shell.hello();
        shell.chrome("vault.import", import());
        keys.old_app.put_radicle_key(&bytes(key));
        let params = match method {
            "nodes.use_wallet" => json!({}),
            _ => discard(&shell.status()["fingerprint"]),
        };
        shell.id += 1;
        let asks = json!({
            "type": "request", "id": shell.id, "method": method, "params": params,
            "context": { "caller": "chrome" },
        });
        let (is_up, answer) = Memory::held(&keys.slow);
        std::thread::scope(|scope| {
            let engine = shell.engine.as_ref().unwrap();
            let pending = scope.spawn(|| started(engine.node_start(Node::Radicle)));
            is_up.recv_timeout(READ_TIMEOUT).unwrap();
            shell.send(&asks);
            let answered = shell.answer(shell.id).unwrap();
            assert_eq!(code(&answered), "none", "{answered}");
            answer.send(()).unwrap();
            assert_eq!(pending.join().unwrap(), expected, "{method}");
        });
        assert_eq!(start(&shell, Node::Radicle), expected, "{method}");
        assert_eq!(shell.close(), End::Closed);
    }
}

/// Every way to a wallet, under both policies: its nodes' keys are there
/// with it, and only those.
#[test]
fn every_wallet_brings_its_nodes_keys() {
    let _alone = alone();
    let agrees = |shell: &mut Shell, made: &Value| {
        let bee = &made["result"]["addresses"]["bee_wallet"];
        assert!(bee.is_string(), "{made}");
        let said = identities(shell);
        assert_eq!(said["swarm"]["address"], *bee, "{said}");
        assert!(said["radicle"]["did"].is_string(), "{said}");
        let kept = ["node-key.radicle", "node-key.swarm", "quick-unlock"];
        assert_eq!(entries(shell), kept);
    };
    for policy in ["user_presence", "unattended"] {
        let with = |mut params: Value| {
            params["policy"] = json!(policy);
            params
        };
        let (root, ..) = dirs();
        let keys = Arc::new(Memory::default());
        let mut shell = Shell::over(root.path(), keys.stores());
        shell.hello();
        let mut params = with(create());
        params["copy"] = json!(true);
        let made = shell.chrome("vault.create", params);
        agrees(&mut shell, &made);
        let first = starts(&shell);
        let copy = made["result"]["copy"].clone();
        let fingerprint = shell.status()["fingerprint"].clone();
        shell.chrome("quick_unlock.delete", discard(&fingerprint));
        assert_eq!(starts(&shell), both("own"));

        let imported = shell.chrome("vault.import", with(import()));
        agrees(&mut shell, &imported);
        assert_eq!(starts(&shell), wallets());
        let fingerprint = shell.status()["fingerprint"].clone();
        shell.chrome("quick_unlock.delete", discard(&fingerprint));

        let from = json!({
            "from_copy": { "id": copy["id"], "place": copy["place"] }, "policy": policy,
        });
        let back = shell.chrome("vault.import", from);
        agrees(&mut shell, &back);
        assert_eq!(starts(&shell), first);
        assert_eq!(shell.close(), End::Closed);

        // The phone's keys are gone, and both come back with the wallet.
        let (root, ..) = dirs();
        let (mut shell, fingerprint, _) = restored(root.path(), policy);
        assert_eq!(starts(&shell), both("after_unlock"));
        let after = json!({ "from": "after_unlock" });
        assert_eq!(
            identities(&mut shell),
            json!({ "swarm": after, "radicle": after })
        );
        let recovered = shell.chrome("vault.recover", with(recover(&fingerprint)));
        agrees(&mut shell, &recovered);
        assert_eq!(starts(&shell), wallets());
        assert_eq!(shell.close(), End::Closed);

        let (root, ..) = dirs();
        let (mut shell, fingerprint, keys) = restored(root.path(), policy);
        let discarded = shell.chrome("vault.discard", discard(&fingerprint));
        assert_eq!(discarded["result"], json!({}), "{discarded}");
        assert_eq!(starts(&shell), both("own"));
        assert_eq!(entries(&shell), Vec::<String>::new());
        shell.keeps_no_key(&keys);
        assert_eq!(shell.close(), End::Closed);
    }
}

/// A vault that is another one now, or none, from outside: no key of the one
/// before is handed out, and the next look at the disk removes them.
#[test]
fn a_key_is_only_ever_that_of_the_vault_there() {
    let _alone = alone();
    let (root, data, _) = dirs();
    let vault = data.join("identity-vault.json");
    let mut shell = Shell::open(root.path());
    shell.hello();
    shell.chrome("vault.create", create());
    let first = std::fs::read(&vault).unwrap();
    let fingerprint = shell.status()["fingerprint"].clone();
    shell.chrome("quick_unlock.delete", discard(&fingerprint));
    shell.chrome("vault.import", import());
    assert_eq!(starts(&shell), wallets());

    std::fs::write(&vault, &first).unwrap();
    assert_eq!(starts(&shell), both("after_unlock"));
    std::fs::remove_file(&vault).unwrap();
    assert_eq!(starts(&shell), both("own"));
    assert_eq!(entries(&shell).len(), 3);
    shell.chrome("vault.refresh", json!({}));
    assert_eq!(entries(&shell), Vec::<String>::new());
    assert_eq!(shell.close(), End::Closed);
}

/// While iOS waits for the user, in a job that holds what it needs, both
/// answers come at once.
#[test]
fn a_node_waits_for_no_face() {
    let _alone = alone();
    let (root, ..) = dirs();
    let keys = Arc::new(Memory::default());
    let mut shell = Shell::over(root.path(), keys.stores());
    shell.hello();
    let during = |shell: &mut Shell, method: &str, params: Value, expected: [String; 2]| {
        let (is_up, answer) = keys.holds();
        let id = shell.begin("chrome", method, params);
        is_up.recv_timeout(READ_TIMEOUT).unwrap();
        assert_eq!(starts(shell), expected, "{method}");
        answer.send(()).unwrap();
        let answered = shell.answer(id).unwrap();
        assert_eq!(code(&answered), "none", "{answered}");
    };
    during(&mut shell, "vault.import", import(), both("own"));
    shell.chrome("vault.lock", json!({}));
    during(&mut shell, "quick_unlock.unlock", json!({}), wallets());
    let fingerprint = shell.status()["fingerprint"].clone();
    let delete = discard(&fingerprint);
    during(&mut shell, "quick_unlock.delete", delete, wallets());
    assert_eq!(starts(&shell), both("own"));
    assert_eq!(shell.close(), End::Closed);
}

/// A phone that is locked gives nothing out: that is said, and nothing is
/// taken for gone.
#[test]
fn a_locked_phone_is_not_a_lost_key() {
    let _alone = alone();
    let (root, ..) = dirs();
    let keys = Arc::new(Memory::default());
    let mut shell = Shell::over(root.path(), keys.stores());
    shell.hello();
    shell.chrome("vault.import", import());
    keys.locked.store(true, Ordering::Relaxed);
    assert_eq!(starts(&shell), both("Unavailable"));
    let refused = shell.chrome("nodes.identities", json!({}));
    assert_eq!(code(&refused), "key_store_unavailable", "{refused}");
    keys.locked.store(false, Ordering::Relaxed);
    assert_eq!(starts(&shell), wallets());
    assert_eq!(shell.close(), End::Closed);
}

/// Design 0020, "A shared key that is gone": the unlock and a new RPC API key
/// each replace it, and what was under it goes: the nodes' keys, which come
/// back with the next unlock, and the RPC API keys.
#[test]
fn a_lost_shared_key_is_replaced() {
    let _alone = alone();
    let (root, ..) = dirs();
    let keys = Arc::new(Memory::default());
    let mut shell = Shell::over(root.path(), keys.stores());
    shell.hello();
    shell.chrome("vault.import", import());
    assert_eq!(code(&set_api_key(&mut shell)), "none");
    let whole = shell.file("secrets.json").unwrap();

    // Not found once, or by a store that loses what it is given, isn't gone.
    misses(&keys, 2);
    assert_eq!(code(&shell.opens()), "none");
    assert_eq!(starts(&shell), wallets());
    assert_eq!(api_keys(&mut shell), ["alchemy"]);
    let shared = {
        let mut items = keys.items.lock().unwrap();
        let item = *items
            .iter()
            .find(|(_, (policy, _))| *policy == Policy::Unattended)
            .unwrap()
            .0;
        (item, items.remove(&item).unwrap())
    };
    keys.loses.store(true, Ordering::Relaxed);
    assert_eq!(code(&shell.opens()), "none");
    assert_eq!(starts(&shell), both("after_unlock"));
    keys.loses.store(false, Ordering::Relaxed);
    keys.items.lock().unwrap().insert(shared.0, shared.1);
    assert_eq!(starts(&shell), wallets());
    assert_eq!(entries(&shell).len(), 4);
    let items = |text: &str| serde_json::from_str::<Value>(text).unwrap()["keys"].clone();
    let now = shell.file("secrets.json").unwrap();
    assert_eq!(items(&now), items(&whole));

    lose_the_shared_key(&keys);
    assert_eq!(starts(&shell), both("after_unlock"));
    assert_eq!(code(&shell.opens()), "none");
    assert_eq!(starts(&shell), wallets());
    assert_eq!(api_keys(&mut shell), Vec::<String>::new());
    assert_eq!(keys.policies(), [Policy::Unattended, Policy::UserPresence]);

    // The wallet that is open gives its nodes their keys back at once.
    lose_the_shared_key(&keys);
    assert_eq!(code(&set_api_key(&mut shell)), "none");
    assert_eq!(api_keys(&mut shell), ["alchemy"]);
    assert_eq!(starts(&shell), wallets());

    shell.chrome("vault.lock", json!({}));
    lose_the_shared_key(&keys);
    assert_eq!(code(&set_api_key(&mut shell)), "none");
    assert_eq!(api_keys(&mut shell), ["alchemy"]);
    assert_eq!(starts(&shell), both("after_unlock"));
    assert_eq!(code(&shell.opens()), "none");
    assert_eq!(starts(&shell), wallets());
    assert_eq!(api_keys(&mut shell), ["alchemy"]);
    assert_eq!(shell.close(), End::Closed);
}

/// The credential lies under the shared key too, on a phone without a
/// passcode. It isn't given up for a node's key or an RPC API key, and the
/// recovery takes all of it down.
#[test]
fn a_credential_goes_only_by_its_own_ways() {
    let _alone = alone();
    for policy in ["unattended", "user_presence"] {
        let (root, ..) = dirs();
        let keys = Arc::new(Memory::default());
        let mut shell = Shell::over(root.path(), keys.stores());
        shell.hello();
        let mut params = import();
        params["policy"] = json!("unattended");
        shell.chrome("vault.import", params);
        assert_eq!(code(&set_api_key(&mut shell)), "none");
        let fingerprint = shell.status()["fingerprint"].clone();

        lose_the_shared_key(&keys);
        set_api_key(&mut shell);
        let kept = [
            "node-key.radicle",
            "node-key.swarm",
            "quick-unlock",
            "rpc-api-key.alchemy",
        ];
        assert_eq!(entries(&shell), kept);
        assert_eq!(starts(&shell), both("after_unlock"));

        let mut params = recover(&fingerprint);
        params["policy"] = json!(policy);
        let back = shell.chrome("vault.recover", params);
        assert_eq!(code(&back), "none", "{back}");
        assert_eq!(starts(&shell), wallets());
        assert_eq!(entries(&shell), kept[..3]);
        assert_eq!(shell.opens()["result"]["addresses"]["user_wallet"], WALLET);
        assert_eq!(shell.close(), End::Closed);
    }
}

/// Keys that can't be written leave the wallet open, and the next unlock
/// writes them. What the old app left stays until then.
#[cfg(feature = "testhooks")]
#[test]
fn keys_that_were_not_written_are_written_later() {
    if !in_child(
        "nodes::keys_that_were_not_written_are_written_later",
        &[(
            "FREEDOM_CORED_TEST_SECRETS_FAIL",
            std::ffi::OsStr::new("node-keys"),
        )],
    ) {
        return;
    }
    let (root, ..) = dirs();
    let file = old_file(root.path(), &wrote(SWARM_KEY));
    let mut shell = Shell::open(root.path());
    shell.hello();
    let imported = shell.chrome("vault.import", import());
    assert_eq!(imported["result"]["addresses"]["user_wallet"], WALLET);
    assert_eq!(shell.status()["unlocked"], true);
    assert_eq!(starts(&shell), both("after_unlock"));
    assert!(file.exists());
    assert_eq!(code(&shell.opens()), "none");
    assert_eq!(starts(&shell), wallets());
    assert!(!file.exists());
    assert_eq!(shell.close(), End::Closed);
}

/// While what an interrupted write left stands, nobody knows which vault it
/// will be: no node starts, on its own identity neither.
#[cfg(feature = "testhooks")]
#[test]
fn no_node_starts_over_a_journal() {
    let files = tempfile::tempdir().unwrap();
    let fails = files.path().join("fails");
    if !in_child(
        "nodes::no_node_starts_over_a_journal",
        &[("FREEDOM_CORED_TEST_GRANT_WRITE_FAIL", fails.as_os_str())],
    ) {
        return;
    }
    let fails =
        std::path::PathBuf::from(std::env::var_os("FREEDOM_CORED_TEST_GRANT_WRITE_FAIL").unwrap());
    let (root, ..) = dirs();
    let mut shell = Shell::open(root.path());
    shell.hello();
    std::fs::write(&fails, "vault_meta_journal:vault-rename").unwrap();
    let imported = shell.chrome("vault.import", import());
    assert_eq!(imported["result"]["durable"], false, "{imported}");
    assert_eq!(starts(&shell), both("Storage"));
    let refused = shell.chrome("nodes.identities", json!({}));
    assert_eq!(code(&refused), "storage", "{refused}");
    assert_eq!(shell.close(), End::Closed);

    let mut shell = Shell::open(root.path());
    shell.hello();
    assert_eq!(starts(&shell), both("Storage"));
    std::fs::write(&fails, "").unwrap();
    assert_eq!(code(&shell.chrome("vault.refresh", json!({}))), "none");
    assert_eq!(starts(&shell), both("after_unlock"));
    assert_eq!(code(&shell.opens()), "none");
    assert_eq!(starts(&shell), wallets());
    assert_eq!(shell.close(), End::Closed);
}

/// Runs the test named `name` again in a process of its own, with `act` to
/// do there, and checks that it died at `step`.
#[cfg(feature = "testhooks")]
fn dies_at(step: &str, name: &str, act: &str, root: &Path) {
    let output = std::process::Command::new(std::env::current_exe().unwrap())
        .args([name, "--exact", "--nocapture"])
        .env(ACT, act)
        .env(ROOT, root)
        .env("FREEDOM_CORED_TEST_SECRETS_CRASH", step)
        .stdin(std::process::Stdio::null())
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert_eq!(output.status.code(), Some(99), "{act}, {step}:\n{stdout}");
}

#[cfg(feature = "testhooks")]
const ACT: &str = "FREEDOM_CORED_TEST_EMBED_ACT";
#[cfg(feature = "testhooks")]
const ROOT: &str = "FREEDOM_CORED_TEST_EMBED_ROOT";

/// The app killed at every write that has to do with a node's key: whatever
/// it left, each node starts with what goes with the vault there, the next
/// unlock or deletion finishes the rest, and the key store has no key too
/// many.
#[cfg(feature = "testhooks")]
#[test]
fn a_crash_at_any_write_leaves_no_wrong_key() {
    const NAME: &str = "nodes::a_crash_at_any_write_leaves_no_wrong_key";
    let act = |shell: &mut Shell, act: &str| match act {
        "import" => shell.chrome("vault.import", import()),
        "unlock" => shell.opens(),
        "delete" => {
            let fingerprint = shell.status()["fingerprint"].clone();
            shell.chrome("quick_unlock.delete", discard(&fingerprint))
        }
        other => panic!("{other}"),
    };
    let open = |root: &Path| {
        let keys = Memory::on(&root.join("keychain"));
        let mut shell = Shell::over(root, keys.stores());
        shell.hello();
        (shell, keys)
    };
    if let Some(root) = std::env::var_os(ROOT) {
        let (mut shell, _keys) = open(Path::new(&root));
        act(&mut shell, &std::env::var(ACT).unwrap());
        return;
    }
    let _alone = alone();
    let around = |steps: &[&str]| -> Vec<String> {
        let both = |step: &&str| [format!("before-{step}"), format!("after-{step}")];
        steps.iter().flat_map(both).collect()
    };
    // What each step leaves: whether there is a vault, what the nodes start
    // with, and whether the old app's file is there.
    let left = |job: &str, step: &str| match (job, step) {
        ("delete", "before-node-file" | "after-node-file") => (false, both("own"), false),
        ("delete", step) if step.starts_with("after-delete") => (false, both("own"), false),
        (_, "after-node-file") => (true, wallets(), false),
        ("delete", _) | (_, "after-node-keys" | "before-node-file") => (true, wallets(), true),
        _ => (true, both("after_unlock"), true),
    };
    let writes = around(&["node-keys-pending", "node-keys", "node-file"]);
    let mut making = vec!["after-meta-journal".into(), "after-meta-done".into()];
    making.extend(writes.clone());
    let mut deleting = around(&["node-note", "node-file"]);
    deleting.extend(
        [
            "before-delete-stage",
            "before-delete-journal",
            "after-delete-journal",
            "after-delete-secrets",
            "after-delete-vault",
            "after-delete-done",
        ]
        .map(String::from),
    );
    let mut replacing = around(&["probe-pending", "probe"]);
    replacing.extend(writes);
    for (job, steps) in [
        ("import", making),
        ("unlock", replacing),
        ("delete", deleting),
    ] {
        for step in steps {
            let (root, ..) = dirs();
            let root = root.path();
            std::fs::create_dir_all(root).unwrap();
            if job != "import" {
                let (mut shell, keys) = open(root);
                act(&mut shell, "import");
                assert_eq!(shell.close(), End::Closed);
                if job == "unlock" {
                    // The shared key alone is gone.
                    lose_the_shared_key(&keys);
                    keys.keep(&keys.items.lock().unwrap());
                }
            }
            let text = wrote(SWARM_KEY);
            let file = old_file(root, &text);
            dies_at(&step, NAME, job, root);

            let (mut shell, keys) = open(root);
            let there = shell.status()["exists"] == true;
            let kept = std::fs::read_to_string(&file).ok();
            assert!(kept.is_none() || kept == Some(text), "{job}, {step}");
            let now = (there, starts(&shell), kept.is_some());
            assert_eq!(now, left(job, &step), "{job}, {step}");
            assert_eq!(shell.file("leaving-node.json"), None, "{job}, {step}");
            if there {
                if job != "delete" {
                    assert_eq!(code(&shell.opens()), "none", "{job}, {step}");
                    assert!(!file.exists(), "{job}, {step}");
                }
                assert_eq!(starts(&shell), wallets(), "{job}, {step}");
                wait_for("the end of a key too many", || {
                    keys.policies() == beside_the_nodes(Policy::UserPresence)
                });
                assert_eq!(code(&act(&mut shell, "delete")), "none", "{job}, {step}");
            }
            assert!(!file.exists(), "{job}, {step}");
            assert_eq!(starts(&shell), both("own"), "{job}, {step}");
            assert_eq!(entries(&shell), Vec::<String>::new());
            shell.keeps_no_key(&keys);
            assert_eq!(shell.close(), End::Closed);
        }
    }
}

/// Ant's folder with an `identity.json`.
fn old_file(root: &Path, text: &str) -> std::path::PathBuf {
    let folder = root.join("swarm");
    std::fs::create_dir_all(&folder).unwrap();
    let file = folder.join("identity.json");
    std::fs::write(&file, text).unwrap();
    file
}

/// `identity.json` as the app before this core wrote it, always from a
/// phrase (`SwarmNode.writeInjectedIdentity`).
fn wrote(key: &str) -> String {
    let zeros = "0".repeat(64);
    format!("{{\n  \"overlay_nonce\" : \"{zeros}\",\n  \"signing_key\" : \"{key}\"\n}}")
}

/// Files that no job of the wallet's may touch: what Ant writes for an
/// identity of its own, or something nobody wrote.
fn not_ours() -> Vec<String> {
    let nonce = "1f".repeat(32);
    let ants = |key: &str, nonce: &str| {
        format!(
            "{{\n  \"signing_key\": \"{key}\",\n  \"overlay_nonce\": \"{nonce}\",\n  \
             \"libp2p_keypair\": \"0802122000\"\n}}"
        )
    };
    vec![
        ants(OTHER_KEY, &nonce),
        ants(SWARM_KEY, &nonce),
        ants(SWARM_KEY, &"0".repeat(64)),
        wrote(SWARM_KEY).replace(&"0".repeat(64), &nonce),
        wrote("not a key"),
        wrote(&"0".repeat(64)),
        "{".into(),
        String::new(),
    ]
}

/// Design 0020, "The identity file of the old app": each job that has the
/// phrase takes off the file of this wallet's node, and leaves any other as
/// it was.
#[test]
fn the_old_apps_file_goes_with_the_first_unlock() {
    let _alone = alone();
    let kept = |root: &Path, text: &str| {
        let now = std::fs::read_to_string(root.join("swarm/identity.json")).unwrap();
        assert_eq!(now, text);
    };
    let (root, ..) = dirs();
    let mut shell = Shell::open(root.path());
    shell.hello();
    let jobs = [
        ("quick_unlock.unlock", json!({})),
        ("quick_unlock.export_mnemonic", json!({})),
        ("quick_unlock.export_private_key", json!({ "account": 0 })),
    ];
    // Ant's own, through a whole life of a wallet.
    let ants = &not_ours()[0];
    old_file(root.path(), ants);
    shell.chrome("vault.import", import());
    assert_eq!(starts(&shell), wallets());
    kept(root.path(), ants);
    for (method, params) in jobs.clone() {
        assert_eq!(code(&shell.chrome(method, params)), "none", "{method}");
        kept(root.path(), ants);
    }
    let fingerprint = shell.status()["fingerprint"].clone();
    let deleted = shell.chrome("quick_unlock.delete", discard(&fingerprint));
    assert_eq!(code(&deleted), "none", "{deleted}");
    kept(root.path(), ants);
    assert_eq!(starts(&shell), both("own"));

    let file = old_file(root.path(), &wrote(SWARM_KEY));
    shell.chrome("vault.import", import());
    assert!(!file.exists());
    for (method, params) in jobs {
        old_file(root.path(), &wrote(&SWARM_KEY.to_uppercase()));
        assert_eq!(code(&shell.chrome(method, params)), "none", "{method}");
        assert!(!file.exists(), "{method}");
    }
    for text in not_ours().iter().chain([&wrote(OTHER_KEY)]) {
        old_file(root.path(), text);
        assert_eq!(code(&shell.opens()), "none");
        kept(root.path(), text);
    }
    // Hands off what a link points at.
    #[cfg(unix)]
    {
        std::fs::remove_file(&file).unwrap();
        let elsewhere = root.path().join("elsewhere");
        std::fs::write(&elsewhere, wrote(SWARM_KEY)).unwrap();
        std::os::unix::fs::symlink(&elsewhere, &file).unwrap();
        assert_eq!(code(&shell.opens()), "none");
        assert!(elsewhere.exists() && file.exists());
    }
    assert_eq!(shell.close(), End::Closed);
}

/// Deleting a wallet takes the old app's file with it, and one that fails
/// leaves both. Ant's own stays.
#[cfg(unix)]
#[test]
fn a_wallet_goes_with_the_old_apps_file() {
    use std::os::unix::fs::PermissionsExt;
    let _alone = alone();
    let mode = |path: &Path, mode| {
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
    };
    for method in ["quick_unlock.delete", "vault.discard"] {
        let (root, data, _) = dirs();
        let (mut shell, wallet) = with_a_wallet(root.path(), method);
        let fingerprint = shell.status()["fingerprint"].clone();
        let text = wrote(SWARM_KEY);
        let file = old_file(root.path(), &text);
        let staged = data.join("secrets.json.freedom-new");
        // The file can't be read; then the vault can't be deleted.
        for unread in [true, false] {
            if unread {
                mode(&file, 0o000);
            } else {
                std::fs::create_dir(&staged).unwrap();
                std::fs::write(staged.join("in the way"), "").unwrap();
            }
            let refused = shell.chrome(method, discard(&fingerprint));
            assert_eq!(code(&refused), "storage", "{method}: {refused}");
            assert_eq!(shell.status()["fingerprint"], fingerprint);
            assert_eq!(starts(&shell), wallet, "{method}");
            mode(&file, 0o600);
            assert_eq!(std::fs::read_to_string(&file).unwrap(), text);
            assert_eq!(shell.file("leaving-node.json"), None, "{method}");
            if !unread {
                std::fs::remove_dir_all(&staged).unwrap();
            }
        }
        // The vault goes, and the file can't be removed: the node waits.
        let folder = file.parent().unwrap();
        mode(folder, 0o500);
        let deleted = shell.chrome(method, discard(&fingerprint));
        assert_eq!(deleted["result"], json!({ "durable": false }), "{method}");
        assert_eq!(shell.status()["exists"], false);
        let waits = ["Storage".to_owned(), "own".to_owned()];
        assert_eq!(starts(&shell), waits, "{method}");
        assert_eq!(code(&shell.chrome("vault.refresh", json!({}))), "none");
        assert_eq!(starts(&shell), waits, "{method}");
        // A new start of the app finds it too.
        assert_eq!(shell.close(), End::Closed);
        let mut shell = Shell::open(root.path());
        shell.hello();
        assert_eq!(starts(&shell), waits, "{method}");
        assert!(file.exists());
        // No wallet comes before it is gone.
        let refused = shell.chrome("vault.import", import());
        assert_eq!(code(&refused), "storage", "{method}: {refused}");
        assert_eq!(shell.status()["exists"], false);
        mode(folder, 0o700);
        assert_eq!(code(&shell.chrome("vault.refresh", json!({}))), "none");
        assert_eq!(starts(&shell), both("own"), "{method}");
        assert!(!file.exists());
        assert_eq!(shell.file("leaving-node.json"), None, "{method}");
        assert_eq!(shell.close(), End::Closed);
    }
}

/// A wallet that `method` can delete, and what its nodes start with.
#[cfg(unix)]
fn with_a_wallet(root: &Path, method: &str) -> (Shell, [String; 2]) {
    if method == "vault.discard" {
        let (shell, ..) = restored(root, "user_presence");
        return (shell, both("after_unlock"));
    }
    let mut shell = Shell::open(root);
    shell.hello();
    shell.chrome("vault.import", import());
    (shell, wallets())
}

/// `vault.discard` hasn't the phrase. The metadata says which file is this
/// wallet's, or the key that is kept for its node.
#[test]
fn a_discard_takes_its_own_wallets_file() {
    let _alone = alone();
    let ants = &not_ours()[0];
    for by_the_key in [false, true] {
        for (text, stays) in [
            (ants, true),
            (&wrote(OTHER_KEY), true),
            (&wrote(SWARM_KEY), false),
        ] {
            let (root, data, _) = dirs();
            let (mut shell, fingerprint) = if by_the_key {
                let keys = Arc::new(Memory::default());
                let mut shell = Shell::over(root.path(), keys.stores());
                shell.hello();
                shell.chrome("vault.import", import());
                let mut items = keys.items.lock().unwrap();
                items.retain(|_, (policy, _)| *policy == Policy::Unattended);
                drop(items);
                std::fs::remove_file(data.join("vault-meta.json")).unwrap();
                let fingerprint = shell.status()["fingerprint"].clone();
                (shell, fingerprint)
            } else {
                let (shell, fingerprint, _) = restored(root.path(), "user_presence");
                (shell, fingerprint)
            };
            let file = old_file(root.path(), text);
            let discarded = shell.chrome("vault.discard", discard(&fingerprint));
            assert_eq!(code(&discarded), "none", "{discarded}");
            assert_eq!(file.exists(), stays, "{by_the_key}: {text}");
            assert_eq!(starts(&shell), both("own"));
            assert_eq!(shell.close(), End::Closed);
        }
    }

    // A key that is there after all: neither goes.
    let (root, ..) = dirs();
    let mut shell = Shell::open(root.path());
    shell.hello();
    shell.chrome("vault.import", import());
    let file = old_file(root.path(), &wrote(SWARM_KEY));
    let fingerprint = shell.status()["fingerprint"].clone();
    let refused = shell.chrome("vault.discard", discard(&fingerprint));
    assert_eq!(code(&refused), "key_present", "{refused}");
    assert!(file.exists());
    assert_eq!(shell.close(), End::Closed);
}

/// The address of [`OTHER_KEY`].
const OTHER_ADDRESS: &str = "0x9d8A62f656a8d1615C1294fd71e9CFb3E4855A4F";

/// Where nothing says whose the file is, the user does: it may have the only
/// key of another wallet's node.
#[test]
fn a_file_of_nobody_we_know_goes_only_if_the_user_says_so() {
    let _alone = alone();
    let says = |fingerprint: &Value, address: &str, delete: bool| {
        json!({
            "fingerprint": fingerprint,
            "identity": { "address": address, "delete": delete },
        })
    };
    for meta in [None, Some(json!("")), Some(json!("0x12")), Some(json!(7))] {
        for (key, address, delete) in [
            (SWARM_KEY, SWARM_ADDRESS, true),
            (OTHER_KEY, OTHER_ADDRESS, false),
        ] {
            let (root, data, _) = dirs();
            let (mut shell, fingerprint, _) = restored(root.path(), "user_presence");
            let path = data.join("vault-meta.json");
            let text = std::fs::read_to_string(&path).unwrap();
            let mut there: Value = serde_json::from_str(&text).unwrap();
            assert_eq!(there["addresses"]["beeWallet"], SWARM_ADDRESS, "{there}");
            match &meta {
                None => std::fs::remove_file(&path).unwrap(),
                Some(address) => {
                    there["addresses"]["beeWallet"] = address.clone();
                    std::fs::write(&path, meta_text(&there)).unwrap();
                }
            }
            let file = old_file(root.path(), &wrote(key));
            for params in [
                discard(&fingerprint),
                says(&fingerprint, WALLET, true),
                says(&fingerprint, WALLET, false),
            ] {
                let refused = shell.chrome("vault.discard", params);
                assert_eq!(code(&refused), "other_wallet", "{meta:?}: {refused}");
                assert_eq!(refused["error"]["data"], json!({ "identity": address }));
                assert_eq!(shell.status()["fingerprint"], fingerprint);
                assert_eq!(starts(&shell), both("after_unlock"));
                assert!(file.exists());
            }
            let refused = shell.chrome("vault.discard", says(&fingerprint, "mine", true));
            assert_eq!(code(&refused), "invalid_argument", "{refused}");
            let discarded = shell.chrome("vault.discard", says(&fingerprint, address, delete));
            assert_eq!(code(&discarded), "none", "{discarded}");
            assert_eq!(file.exists(), !delete, "{meta:?}");
            assert_eq!(starts(&shell), both("own"));
            assert_eq!(shell.close(), End::Closed);
        }
    }
    // The user keeps it, and something says by now that it was this wallet's.
    let (root, ..) = dirs();
    let (mut shell, fingerprint, _) = restored(root.path(), "user_presence");
    let file = old_file(root.path(), &wrote(SWARM_KEY));
    let kept = shell.chrome("vault.discard", says(&fingerprint, SWARM_ADDRESS, false));
    assert_eq!(code(&kept), "none", "{kept}");
    assert!(file.exists());
    assert_eq!(starts(&shell), both("own"));
    assert_eq!(shell.close(), End::Closed);
    // Ant's own, or none, is no question.
    for text in [Some(&not_ours()[0]), None] {
        let (root, data, _) = dirs();
        let (mut shell, fingerprint, _) = restored(root.path(), "user_presence");
        std::fs::remove_file(data.join("vault-meta.json")).unwrap();
        let file = text.map(|text| old_file(root.path(), text));
        let discarded = shell.chrome("vault.discard", discard(&fingerprint));
        assert_eq!(code(&discarded), "none", "{discarded}");
        assert!(file.is_none_or(|file| file.exists()));
        assert_eq!(shell.close(), End::Closed);
    }
}

/// The note of a deletion that was cut off says nothing for the next one: the
/// vault is still there, and the user may say something else now.
#[cfg(unix)]
#[test]
fn a_note_that_is_left_does_not_decide_a_later_deletion() {
    use std::os::unix::fs::PermissionsExt;
    let _alone = alone();
    let (root, data, _) = dirs();
    let (mut shell, fingerprint, _) = restored(root.path(), "user_presence");
    std::fs::remove_file(data.join("vault-meta.json")).unwrap();
    let file = old_file(root.path(), &wrote(OTHER_KEY));
    let note = data.join("leaving-node.json");
    let says = |vault: &Value| json!({ "vault": vault, "address": OTHER_ADDRESS }).to_string();
    let mode = |mode| {
        std::fs::set_permissions(&note, std::fs::Permissions::from_mode(mode)).unwrap();
    };
    let keep = json!({
        "fingerprint": fingerprint,
        "identity": { "address": OTHER_ADDRESS, "delete": false },
    });

    // One that can't be read stops it.
    std::fs::write(&note, says(&fingerprint)).unwrap();
    mode(0o000);
    let refused = shell.chrome("vault.discard", keep.clone());
    assert_eq!(code(&refused), "storage", "{refused}");
    assert_eq!(shell.status()["fingerprint"], fingerprint);
    mode(0o600);
    assert_eq!(shell.close(), End::Closed);

    // One that names no vault, also at a start.
    for vault in ["", "0", &"g".repeat(64)] {
        std::fs::write(&note, says(&json!(vault))).unwrap();
        let mut shell = Shell::open(root.path());
        shell.hello();
        assert!(file.exists(), "{vault:?}");
        assert_eq!(shell.close(), End::Closed);
    }

    let mut shell = Shell::open(root.path());
    shell.hello();
    std::fs::write(&note, says(&fingerprint)).unwrap();
    let kept = shell.chrome("vault.discard", keep);
    assert_eq!(code(&kept), "none", "{kept}");
    assert!(file.exists());
    assert!(!note.exists());
    assert_eq!(starts(&shell), both("own"));
    assert_eq!(shell.close(), End::Closed);
}

const OTHER_PUBLIC: [u8; 32] = [
    0xee, 0x93, 0xa4, 0xf6, 0x6f, 0x8d, 0x16, 0xb8, 0x19, 0xbb, 0x9b, 0xeb, 0x9f, 0xfc, 0xcd, 0xfc,
    0xdc, 0x14, 0x12, 0xe8, 0x7f, 0xee, 0x6a, 0x32, 0x4c, 0x2a, 0x99, 0xa1, 0xe0, 0xe6, 0x71, 0x48,
];

fn radicle(shell: &mut Shell) -> Value {
    identities(shell)["radicle"].clone()
}

/// Design 0021, "The nodes until then": the node goes on with the identity
/// the old app gave it. The wallet's own is the core's from the first unlock.
#[test]
fn radicle_goes_on_with_the_old_apps_key() {
    let _alone = alone();
    let (root, ..) = dirs();
    let keys = Arc::new(Memory::default());
    let old = &keys.old_app;
    old.put_radicle_key(&bytes(RADICLE_KEY));
    let mut shell = Shell::over(root.path(), keys.stores());
    shell.hello();
    let kept = format!("kept {RADICLE_KEY}");
    assert_eq!(starts(&shell), ["own".to_owned(), kept.clone()]);
    let did = fc_keys::multiformats::did_key(&RADICLE_PUBLIC);
    assert_eq!(
        radicle(&mut shell),
        json!({ "from": "old_app", "did": did })
    );
    let none = shell.chrome("nodes.use_wallet", json!({}));
    assert_eq!(code(&none), "no_vault", "{none}");

    // The Keychain won't let go of it: the node has it either way, and the
    // next unlock tries again.
    old.fail(OldItem::RadicleKey, Some(KeyStoreError::Denied));
    let imported = shell.chrome("vault.import", import());
    assert_eq!(imported["result"]["addresses"]["user_wallet"], WALLET);
    assert_eq!(start(&shell, Node::Radicle), "Unavailable");
    old.fail(OldItem::RadicleKey, None);
    assert_eq!(starts(&shell), wallets());
    assert_eq!(old.radicle_key(), Some(bytes(RADICLE_KEY)));
    shell.opens();
    assert_eq!(old.radicle_key(), None);
    assert_eq!(starts(&shell), wallets());
    let wallet = json!({ "from": "wallet", "did": did });
    assert_eq!(radicle(&mut shell), wallet);
    // There is nothing to leave.
    let same = shell.chrome("nodes.use_wallet", json!({}));
    assert_eq!(same["result"]["radicle"], wallet, "{same}");
    let app = Arc::clone(&shell.app);
    assert_eq!(shell.close(), End::Closed);
    says_no_key(&app);
}

/// One of another wallet stays until the user leaves it, and is there
/// afterwards all the same.
#[test]
fn radicle_leaves_another_wallets_key_only_when_the_user_says_so() {
    let _alone = alone();
    let (root, ..) = dirs();
    let keys = Arc::new(Memory::default());
    let old = &keys.old_app;
    old.put_radicle_key(&bytes(OTHER_KEY));
    let open = || {
        let mut shell = Shell::over(root.path(), keys.stores());
        shell.hello();
        shell
    };
    let mut shell = open();
    shell.chrome("vault.import", import());
    let other = fc_keys::multiformats::did_key(&OTHER_PUBLIC);
    let ours = fc_keys::multiformats::did_key(&RADICLE_PUBLIC);
    let both_known = json!({ "from": "old_app", "did": other, "wallet": ours });
    let kept = [SWARM_KEY.to_owned(), format!("kept {OTHER_KEY}")];
    for _ in 0..2 {
        assert_eq!(starts(&shell), kept);
        assert_eq!(radicle(&mut shell), both_known);
        shell.opens();
        assert_eq!(shell.close(), End::Closed);
        shell = open();
    }
    // The core lost its own: the node has one to go on with.
    lose_the_shared_key(&keys);
    assert_eq!(starts(&shell), ["after_unlock".to_owned(), kept[1].clone()]);
    assert_eq!(
        radicle(&mut shell),
        json!({ "from": "old_app", "did": other })
    );
    shell.opens();
    assert_eq!(radicle(&mut shell), both_known);

    let shells = shell.call("shell", "nodes.use_wallet", json!({}));
    assert_eq!(code(&shells), "forbidden", "{shells}");
    let left = shell.chrome("nodes.use_wallet", json!({}));
    let wallet = json!({ "from": "wallet", "did": ours });
    assert_eq!(left["result"]["radicle"], wallet, "{left}");
    for _ in 0..2 {
        assert_eq!(starts(&shell), wallets());
        assert_eq!(old.radicle_key(), Some(bytes(OTHER_KEY)));
        assert_eq!(shell.close(), End::Closed);
        shell = open();
    }
    // Not after the wallet, either.
    let asked = json!({ "fingerprint": shell.status()["fingerprint"] });
    let deleted = shell.chrome("quick_unlock.delete", asked);
    assert_eq!(deleted["result"], json!({}), "{deleted}");
    assert_eq!(starts(&shell), both("own"));
    assert_eq!(old.radicle_key(), Some(bytes(OTHER_KEY)));
    assert_eq!(shell.close(), End::Closed);
}

/// What isn't a key is none, as it was for the old app. A Keychain that
/// doesn't answer isn't an empty one.
#[test]
fn radicle_starts_on_nothing_it_can_not_read() {
    let _alone = alone();
    let (root, ..) = dirs();
    let keys = Arc::new(Memory::default());
    let mut shell = Shell::over(root.path(), keys.stores());
    shell.hello();
    for bad in [&[][..], &[7; 31], &[7; 33]] {
        keys.old_app.put_radicle_key(bad);
        assert_eq!(starts(&shell), both("own"));
    }
    keys.old_app.put_radicle_key(&bytes(OTHER_KEY));
    let locked = KeyStoreError::Unavailable(UnavailableReason::new("locked"));
    keys.old_app.fail(OldItem::RadicleKey, Some(locked));
    assert_eq!(starts(&shell), ["own", "Unavailable"]);
    let refused = shell.chrome("nodes.identities", json!({}));
    assert_eq!(code(&refused), "key_store_unavailable", "{refused}");
    assert_eq!(shell.close(), End::Closed);
}

/// The key store finds the shared key and then, for one of the reads of a
/// deletion, doesn't: whichever it is, the node doesn't go on as the wallet
/// that went.
#[test]
fn radicle_goes_with_its_wallet_whatever_the_key_store_says() {
    let _alone = alone();
    for finds in 0..6 {
        let (root, ..) = dirs();
        let keys = Arc::new(Memory::default());
        let mut shell = Shell::over(root.path(), keys.stores());
        shell.hello();
        shell.chrome("vault.import", import());
        keys.old_app.put_radicle_key(&bytes(RADICLE_KEY));
        let asked = discard(&shell.status()["fingerprint"]);
        keys.finds.store(finds, Ordering::Relaxed);
        keys.misses.store(1, Ordering::Relaxed);
        let deleted = shell.chrome("quick_unlock.delete", asked);
        keys.finds.store(0, Ordering::Relaxed);
        keys.misses.store(0, Ordering::Relaxed);
        assert_eq!(deleted["result"], json!({}), "{finds}: {deleted}");
        assert_eq!(keys.old_app.radicle_key(), None, "{finds}");
        assert_eq!(starts(&shell), both("own"), "{finds}");
        assert_eq!(shell.close(), End::Closed);
    }
}

/// Nor does the node go on as a wallet that is deleted, or discarded, before
/// an unlock could take the old app's item off.
#[test]
fn radicle_does_not_outlive_its_wallet() {
    let _alone = alone();
    for method in ["quick_unlock.delete", "vault.discard"] {
        for (key, stays) in [(RADICLE_KEY, false), (OTHER_KEY, true)] {
            let (root, ..) = dirs();
            let keys = Arc::new(Memory::default());
            let mut shell = Shell::over(root.path(), keys.stores());
            shell.hello();
            shell.chrome("vault.import", import());
            keys.old_app.put_radicle_key(&bytes(key));
            if method == "vault.discard" {
                let mut items = keys.items.lock().unwrap();
                items.retain(|_, (policy, _)| *policy == Policy::Unattended);
            } else {
                // The core lost its own, too.
                lose_the_shared_key(&keys);
            }
            let before = starts(&shell);
            let asked = json!({ "fingerprint": shell.status()["fingerprint"] });

            // It can't be taken off: the wallet stays, too.
            keys.old_app
                .fail(OldItem::RadicleKey, Some(KeyStoreError::Denied));
            let refused = shell.chrome(method, asked.clone());
            assert_eq!(code(&refused), "key_store_unavailable", "{refused}");
            assert_eq!(shell.status()["exists"], true);
            keys.old_app.fail(OldItem::RadicleKey, None);
            assert_eq!(starts(&shell), before);

            let deleted = shell.chrome(method, asked);
            assert_eq!(code(&deleted), "none", "{deleted}");
            let kept = format!("kept {OTHER_KEY}");
            let radicle = if stays { kept } else { "own".into() };
            assert_eq!(starts(&shell), ["own".to_owned(), radicle], "{method}");
            assert_eq!(keys.old_app.radicle_key().is_some(), stays);
            assert_eq!(shell.close(), End::Closed);
        }
    }
}
