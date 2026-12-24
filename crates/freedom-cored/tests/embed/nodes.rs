//! The nodes in an app's own process, and the keys they start with (design
//! 0020).

use freedom_cored::embed::{Node, NodeStart};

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

/// `own`, `after_unlock`, the key in hex, or the error's name.
fn start(shell: &Shell, node: Node) -> String {
    match shell.engine.as_ref().unwrap().node_start(node) {
        Ok(NodeStart::Own) => "own".into(),
        Ok(NodeStart::AfterUnlock) => "after_unlock".into(),
        Ok(NodeStart::Wallet(key)) => key.expose().iter().map(|b| format!("{b:02x}")).collect(),
        Err(error) => format!("{error:?}"),
    }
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
    assert_eq!(shell.close(), End::Closed);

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
        let lines = shell.app.lines.lock().unwrap();
        assert!(!lines.iter().any(|line| line.contains(key)));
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
    let writes = around(&["node-keys-pending", "node-keys", "node-file"]);
    let mut making = vec!["after-meta-journal".into(), "after-meta-done".into()];
    making.extend(writes.clone());
    let mut deleting = around(&["node-file"]);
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
            let file = old_file(root, &wrote(SWARM_KEY));
            dies_at(&step, NAME, job, root);

            let (mut shell, keys) = open(root);
            let there = shell.status()["exists"] == true;
            let now = starts(&shell);
            let expected = if there {
                [wallets(), both("after_unlock")]
            } else {
                [both("own"), both("own")]
            };
            assert!(expected.contains(&now), "{job}, {step}: {now:?}");
            match (job, there) {
                ("delete", true) => assert_eq!(now, wallets(), "{step}"),
                ("delete", false) => assert!(!file.exists(), "{step}"),
                (_, true) => {
                    assert_eq!(code(&shell.opens()), "none", "{job}, {step}");
                }
                (_, false) => {
                    assert_eq!(code(&act(&mut shell, "import")), "none", "{step}");
                }
            }
            if there || job != "delete" {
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
    std::fs::remove_file(&file).unwrap();
    let elsewhere = root.path().join("elsewhere");
    std::fs::write(&elsewhere, wrote(SWARM_KEY)).unwrap();
    std::os::unix::fs::symlink(&elsewhere, &file).unwrap();
    assert_eq!(code(&shell.opens()), "none");
    assert!(elsewhere.exists() && file.exists());
    assert_eq!(shell.close(), End::Closed);
}

/// The two that delete a wallet take the file with it, first, and delete
/// nothing where they can't.
#[test]
fn a_wallet_goes_with_the_old_apps_file() {
    use std::os::unix::fs::PermissionsExt;
    let _alone = alone();
    let mode = |path: &Path, mode| {
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
    };
    // Deleted, with the phrase at hand.
    let (root, ..) = dirs();
    let mut shell = Shell::open(root.path());
    shell.hello();
    shell.chrome("vault.import", import());
    let fingerprint = shell.status()["fingerprint"].clone();
    let file = old_file(root.path(), &wrote(SWARM_KEY));
    for path in [file.as_path(), file.parent().unwrap()] {
        let before = std::fs::metadata(path).unwrap().permissions().mode();
        // Neither read, nor removed from where it is.
        mode(path, if path == file { 0o000 } else { 0o500 });
        let refused = shell.chrome("quick_unlock.delete", discard(&fingerprint));
        assert_eq!(code(&refused), "storage", "{refused}");
        assert_eq!(shell.status()["fingerprint"], fingerprint);
        assert_eq!(starts(&shell), wallets());
        mode(path, before);
        assert!(file.exists());
    }
    let deleted = shell.chrome("quick_unlock.delete", discard(&fingerprint));
    assert_eq!(code(&deleted), "none", "{deleted}");
    assert!(!file.exists());
    assert_eq!(shell.close(), End::Closed);

    // Discarded, by what the metadata says of the vault. Without any, the
    // form alone tells the file from the node's own.
    let ants = &not_ours()[0];
    for named in [true, false] {
        for (text, stays) in [
            (ants, true),
            (&wrote(OTHER_KEY), named),
            (&wrote(SWARM_KEY), false),
        ] {
            let (root, data, _) = dirs();
            let (mut shell, fingerprint, _) = restored(root.path(), "user_presence");
            let file = old_file(root.path(), text);
            if !named {
                std::fs::remove_file(data.join("vault-meta.json")).unwrap();
            }
            let discarded = shell.chrome("vault.discard", discard(&fingerprint));
            assert_eq!(code(&discarded), "none", "{discarded}");
            assert_eq!(file.exists(), stays, "{named}: {text}");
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
