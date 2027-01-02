//! `builtins.list` through the real binary (design 0005, "Built-in chains
//! and tokens"; #784): the chains and tokens every app has built in, to main
//! and the chrome, with no vault, and to no page.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use common::*;
use serde_json::{Value, json};

/// The whole answer, as the wire carries it: key order included.
fn expected() -> Value {
    let chain = |chain_id: u64, name: &str, symbol: &str, native: &str, explorer: &str| {
        json!({
            "chain_id": chain_id,
            "name": name,
            "native": { "symbol": symbol, "name": native, "decimals": 18 },
            "explorer": explorer,
        })
    };
    let token = |chain_id: u64, address: &str, symbol: &str, name: &str, decimals: u8| {
        json!({
            "chain_id": chain_id,
            "address": address,
            "symbol": symbol,
            "name": name,
            "decimals": decimals,
        })
    };
    json!({
        "chains": [
            chain(1, "Ethereum", "ETH", "Ether", "https://etherscan.io"),
            chain(100, "Gnosis Chain", "xDAI", "xDAI", "https://gnosisscan.io"),
            chain(8453, "Base", "ETH", "Ether", "https://basescan.org"),
        ],
        "tokens": [
            token(1, "0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48", "USDC", "USD Coin", 6),
            token(1, "0xdAC17F958D2ee523a2206206994597C13D831ec7", "USDT", "Tether USD", 6),
            token(1, "0x6B175474E89094C44Da98b954EedeAC495271d0F", "DAI", "Dai Stablecoin", 18),
            token(1, "0x1aBaEA1f7C830bD89Acc67eC4af516284b1bC33c", "EURC", "Euro Coin", 6),
            token(1, "0x19062190B1925b5b6689D7073fDfC8c2976EF8Cb", "BZZ", "Swarm Token", 16),
            token(100, "0x9C58BAcC331c9aa871AFD802DB6379a98e80CEdb", "GNO", "Gnosis Token on xDai", 18),
            token(100, "0xdBF3Ea6F5beE45c02255B2c26a16F300502F68da", "xBZZ", "Swarm Token", 16),
            token(100, "0x420CA0f9B9b604cE0fd9C18EF134C705e5Fa3430", "EURe", "Monerium EUR emoney", 18),
            token(100, "0x2a22f9c3b484c3629090FeED35F17Ff8F88f76F0", "USDC.e", "Bridged USDC (Gnosis)", 6),
            token(100, "0xDDAfbb505ad214D7b80b1f830fcCc89B60fb7A83", "USDC", "USD//C on xDai", 6),
            token(8453, "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913", "USDC", "USD Coin", 6),
        ],
    })
}

fn call_as(core: &mut Core, id: u64, context: Value, params: Option<Value>) -> Value {
    let mut message = json!({
        "type": "request", "id": id, "method": "builtins.list", "context": context,
    });
    if let Some(params) = params {
        message["params"] = params;
    }
    core.send(&message);
    core.response(id)
}

#[test]
fn main_and_the_chrome_read_the_list_and_a_page_doesnt() {
    let (_root, data, locks) = dirs();
    let mut core = spawn("serve", &data, &locks, &[]);
    assert_eq!(core.hello_fragments()["result"]["protocol"], 2);
    // No vault exists: the list needs none.
    let status = core.call(2, "vault.status", json!({}));
    assert_eq!(status["result"]["exists"], false, "{status}");

    let mut id = 2;
    for caller in ["shell", "chrome"] {
        for params in [None, Some(json!({}))] {
            id += 1;
            let reply = call_as(&mut core, id, json!({ "caller": caller }), params);
            assert!(reply.get("error").is_none(), "{caller}: {reply}");
            // Compared as text, so the members' order is the wire's too.
            assert_eq!(
                reply["result"].to_string(),
                expected().to_string(),
                "{caller}"
            );
        }
    }

    let page = json!({ "caller": "page", "page": {
        "origin": "https://a.example", "top_origin": "https://a.example",
        "frame": 1, "navigation": 1, "agent": false,
    } });
    let refused = call_as(&mut core, 10, page, Some(json!({})));
    assert_eq!(refused["error"]["code"], "forbidden", "{refused}");

    for (offset, params) in [json!({ "chain_id": 1 }), json!([]), json!(null), json!(1)]
        .into_iter()
        .enumerate()
    {
        let id = 20 + offset as u64;
        let refused = call_as(&mut core, id, json!({ "caller": "shell" }), Some(params));
        assert_eq!(refused["error"]["code"], "invalid_argument", "{refused}");
    }

    // Still serving afterwards.
    let reply = call_as(&mut core, 30, json!({ "caller": "shell" }), None);
    assert_eq!(reply["result"], expected());
    core.call_shell(31, "core.shutdown", json!({}));
    assert_eq!(core.exit_code(std::time::Duration::from_secs(5)), 0);
}
