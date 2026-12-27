//! A phone's list of accounts (design 0021, "Accounts"): in the user's order,
//! with some of them hidden.

use super::*;

const SITE: &str = "https://app.example";

/// The numbers of the accounts, and which of them are hidden.
fn list(shell: &mut Shell) -> Vec<(u64, bool)> {
    let list = shell.chrome("accounts.list", json!({}));
    let wallets = list["result"]["wallets"].as_array().unwrap().iter();
    let account = |wallet: &Value| (wallet["index"].as_u64().unwrap(), wallet["hidden"] == true);
    wallets.map(account).collect()
}

fn sites(shell: &mut Shell) -> Vec<Value> {
    let records = shell.chrome("approval.grants", json!({ "store": "dapp" }));
    records["result"]["records"].as_array().unwrap().clone()
}

/// Hiding an account lets go of its sites, and showing it again doesn't bring
/// them back. No other account ever gets its number.
#[test]
fn a_hidden_account_lets_go_of_its_sites() {
    let _alone = alone();
    let (root, ..) = dirs();
    let keys = Arc::new(Memory::default());
    let mut shell = Shell::over(root.path(), keys.stores());
    shell.hello();
    shell.chrome("vault.import", import());
    assert_eq!(shell.close(), End::Closed);
    let data = root.path().join("userData");
    let grant = |account: u32, site: &str| {
        json!({
            "origin": site, "connectedAt": 1, "lastUsed": 1, "walletIndex": account, "chainId": 100,
        })
    };
    let grants = json!({ SITE: grant(1, SITE), "ens://a.eth": grant(0, "ens://a.eth") });
    std::fs::write(data.join("dapp-permissions.json"), grants.to_string()).unwrap();
    let mut shell = Shell::over(root.path(), keys.stores());
    shell.grants = vec!["dapp"];
    shell.hello();
    shell.opens();
    for _ in 0..2 {
        shell.chrome("accounts.add_mnemonic", json!({}));
    }
    assert_eq!(list(&mut shell), [(0, false), (1, false), (2, false)]);
    assert_eq!(sites(&mut shell).len(), 2);

    let hide = |index: u32, hidden: bool| json!({ "index": index, "hidden": hidden });
    shell.chrome("accounts.set_active", json!({ "index": 1 }));
    for refused in [
        hide(0, true),
        hide(1, true),
        hide(7, true),
        json!({ "index": 2 }),
    ] {
        let answer = shell.chrome("accounts.set_hidden", refused);
        assert_eq!(code(&answer), "invalid_argument", "{answer}");
    }
    assert_eq!(sites(&mut shell).len(), 2);
    shell.chrome("accounts.set_active", json!({ "index": 0 }));
    let hidden = shell.chrome("accounts.set_hidden", hide(1, true));
    assert_eq!(hidden["result"], json!({}), "{hidden}");
    let left = sites(&mut shell);
    assert_eq!(left.len(), 1);
    assert_eq!(left[0]["walletIndex"], 0);
    let refused = shell.chrome("accounts.set_active", json!({ "index": 1 }));
    assert_eq!(code(&refused), "invalid_argument", "{refused}");

    let order = json!({ "indices": [0, 2, 1] });
    let ordered = shell.chrome("accounts.reorder", order);
    assert_eq!(ordered["result"], json!({}), "{ordered}");
    for wrong in [
        json!([0, 2]),
        json!([2, 0, 1]),
        json!([0, 1, 1]),
        json!([0, "1", 2]),
        json!(0),
    ] {
        let refused = shell.chrome("accounts.reorder", json!({ "indices": wrong }));
        assert_eq!(code(&refused), "invalid_argument", "{refused}");
    }
    assert_eq!(list(&mut shell), [(0, false), (2, false), (1, true)]);
    shell.chrome("accounts.add_mnemonic", json!({}));
    let all = [(0, false), (2, false), (1, true), (3, false)];
    assert_eq!(list(&mut shell), all);
    let removed = shell.chrome(
        "accounts.remove",
        json!({ "index": 3, "swarm_references": [] }),
    );
    assert_eq!(code(&removed), "unknown_method", "{removed}");
    assert_eq!(shell.close(), End::Closed);

    let mut shell = Shell::over(root.path(), keys.stores());
    shell.grants = vec!["dapp"];
    shell.hello();
    assert_eq!(list(&mut shell), all);
    let shown = shell.chrome("accounts.set_hidden", hide(1, false));
    assert_eq!(shown["result"], json!({}), "{shown}");
    assert_eq!(list(&mut shell)[2], (1, false));
    assert_eq!(sites(&mut shell), left);
    assert_eq!(shell.close(), End::Closed);
}
