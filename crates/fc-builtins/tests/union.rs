//! The list is the union of what the three apps had built in on 2027-01-01
//! (#784), and each token is what its contract answers on its chain.
//!
//! - **The apps' lists** are copied here as each app had them:
//!   - desktop: `src/shared/chains.json` and `src/shared/tokens.json` on
//!     freedom-browser's `integration/rust-core` at `066a2a42`;
//!   - the iPhone app: `Chain.swift` and `TokenRegistry.swift` on
//!     freedom-browser-ios's `main` at `1edf4ede`, the same on its newest
//!     open pull request (`claude/core-rule-signer`, `5c082900`);
//!   - the Android app: `Chain.kt`'s `BuiltInChains` and `Tokens.kt` on
//!     freedom-browser-android's `main` at `62a15332`.
//! - **The contracts' answers** were read on 2027-01-01 with `eth_call` from
//!   two public endpoints per chain, each first asked `eth_chainId`: for
//!   Ethereum `ethereum-rpc.publicnode.com` and `cloudflare-eth.com` (block
//!   26,760,015), for Gnosis Chain `rpc.gnosischain.com` and
//!   `gnosis-rpc.publicnode.com` (block 50,094,469), for Base
//!   `mainnet.base.org` and `base-rpc.publicnode.com` (block 78,238,474).
//!   The two endpoints agreed on every answer, and every address holds code.

use std::collections::HashSet;

use fc_builtins::{CHAINS, Chain, TOKENS, chain, token_at};

/// A chain as an app had it: ID, name, native symbol, name and decimals,
/// explorer.
#[rustfmt::skip]
type AppChain = (u64, &'static str, &'static str, &'static str, u8, &'static str);

/// A token as an app had it: chain, address (in the app's own case), symbol,
/// name, decimals.
type AppToken = (u64, &'static str, &'static str, &'static str, u8);

#[rustfmt::skip]
const ETHEREUM: AppChain = (1, "Ethereum", "ETH", "Ether", 18, "https://etherscan.io");
#[rustfmt::skip]
const GNOSIS: AppChain = (100, "Gnosis Chain", "xDAI", "xDAI", 18, "https://gnosisscan.io");
#[rustfmt::skip]
const BASE: AppChain = (8453, "Base", "ETH", "Ether", 18, "https://basescan.org");

const DESKTOP_CHAINS: &[AppChain] = &[ETHEREUM, GNOSIS, BASE];
const IPHONE_CHAINS: &[AppChain] = &[GNOSIS, ETHEREUM];
const ANDROID_CHAINS: &[AppChain] = &[ETHEREUM, GNOSIS, BASE];

#[rustfmt::skip]
const DESKTOP_TOKENS: &[AppToken] = &[
    (1, "0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48", "USDC", "USD Coin", 6),
    (1, "0xdAC17F958D2ee523a2206206994597C13D831ec7", "USDT", "Tether USD", 6),
    (1, "0x6B175474E89094C44Da98b954EedeAC495271d0F", "DAI", "Dai Stablecoin", 18),
    (1, "0x1aBaEA1f7C830bD89Acc67eC4af516284b1bC33c", "EURC", "Euro Coin", 6),
    (1, "0x19062190B1925b5b6689D7073fDfC8c2976EF8Cb", "BZZ", "Swarm Token", 16),
    (100, "0x9C58BAcC331c9aa871AFD802DB6379a98e80CEdb", "GNO", "Gnosis Token on xDai", 18),
    (100, "0xdBF3Ea6F5beE45c02255B2c26a16F300502F68da", "xBZZ", "Swarm Token", 16),
    (100, "0x420CA0f9B9b604cE0fd9C18EF134C705e5Fa3430", "EURe", "Monerium EUR emoney", 18),
    // Desktop's is in lower case, not checksummed.
    (100, "0x2a22f9c3b484c3629090feed35f17ff8f88f76f0", "USDC.e", "Bridged USDC (Gnosis)", 6),
    (8453, "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913", "USDC", "USD Coin", 6),
];

#[rustfmt::skip]
const IPHONE_TOKENS: &[AppToken] = &[
    (1, "0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48", "USDC", "USD Coin", 6),
    (1, "0xdAC17F958D2ee523a2206206994597C13D831ec7", "USDT", "Tether USD", 6),
    (1, "0x6B175474E89094C44Da98b954EedeAC495271d0F", "DAI", "Dai Stablecoin", 18),
    (1, "0x1aBaEA1f7C830bD89Acc67eC4af516284b1bC33c", "EURC", "Euro Coin", 6),
    (1, "0x19062190B1925b5b6689D7073fDfC8c2976EF8Cb", "BZZ", "Swarm Token", 16),
    (100, "0xdBF3Ea6F5beE45c02255B2c26a16F300502F68da", "xBZZ", "Swarm Token", 16),
    (100, "0x420CA0f9B9b604cE0fd9C18EF134C705e5Fa3430", "EURe", "Monerium EUR emoney", 18),
    (100, "0xDDAfbb505ad214D7b80b1f830fcCc89B60fb7A83", "USDC", "USD//C on xDai", 6),
    (100, "0x2a22f9c3b484c3629090FeED35F17Ff8F88f76F0", "USDC.e", "Bridged USDC (Gnosis)", 6),
    (100, "0x9C58BAcC331c9aa871AFD802DB6379a98e80CEdb", "GNO", "Gnosis Token on xDai", 18),
];

#[rustfmt::skip]
const ANDROID_TOKENS: &[AppToken] = &[
    (1, "0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48", "USDC", "USD Coin", 6),
    (1, "0xdAC17F958D2ee523a2206206994597C13D831ec7", "USDT", "Tether USD", 6),
    (1, "0x6B175474E89094C44Da98b954EedeAC495271d0F", "DAI", "Dai Stablecoin", 18),
    (1, "0x1aBaEA1f7C830bD89Acc67eC4af516284b1bC33c", "EURC", "Euro Coin", 6),
    (1, "0x19062190B1925b5b6689D7073fDfC8c2976EF8Cb", "BZZ", "Swarm Token", 16),
    (100, "0xdBF3Ea6F5beE45c02255B2c26a16F300502F68da", "xBZZ", "Swarm Token", 16),
    (100, "0x420CA0f9B9b604cE0fd9C18EF134C705e5Fa3430", "EURe", "Monerium EUR emoney", 18),
];

/// What each contract answered: chain, address, `symbol()`, `decimals()`.
/// Its `name()` differed from the apps' for three: `BZZ` on Ethereum, `BZZ on
/// xDai` for Gnosis Chain's, and `Monerium EURe`; the list keeps the name
/// every app showed.
#[rustfmt::skip]
const ON_CHAIN: &[(u64, &str, &str, u8)] = &[
    (1, "0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48", "USDC", 6),
    (1, "0xdAC17F958D2ee523a2206206994597C13D831ec7", "USDT", 6),
    (1, "0x6B175474E89094C44Da98b954EedeAC495271d0F", "DAI", 18),
    (1, "0x1aBaEA1f7C830bD89Acc67eC4af516284b1bC33c", "EURC", 6),
    (1, "0x19062190B1925b5b6689D7073fDfC8c2976EF8Cb", "BZZ", 16),
    (100, "0xdBF3Ea6F5beE45c02255B2c26a16F300502F68da", "BZZ", 16),
    (100, "0x420CA0f9B9b604cE0fd9C18EF134C705e5Fa3430", "EURe", 18),
    (100, "0x9C58BAcC331c9aa871AFD802DB6379a98e80CEdb", "GNO", 18),
    (100, "0x2a22f9c3b484c3629090FeED35F17Ff8F88f76F0", "USDC.e", 6),
    (100, "0xDDAfbb505ad214D7b80b1f830fcCc89B60fb7A83", "USDC", 6),
    (8453, "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913", "USDC", 6),
];

/// The one symbol the list keeps apart from its contract's: every app shows
/// Gnosis Chain's bridged BZZ as `xBZZ`.
#[rustfmt::skip]
const SHOWN_APART: &[(u64, &str, &str)] =
    &[(100, "0xdBF3Ea6F5beE45c02255B2c26a16F300502F68da", "xBZZ")];

fn as_app_chain(chain: &Chain) -> AppChain {
    (
        chain.chain_id,
        chain.name,
        chain.native.symbol,
        chain.native.name,
        chain.native.decimals,
        chain.explorer,
    )
}

fn key(chain_id: u64, address: &str) -> (u64, String) {
    (chain_id, address.to_ascii_lowercase())
}

/// Every chain any app had, as it had it, and nothing else. Two apps that
/// disagreed on a chain would fail here until the list decided.
#[test]
fn the_chains_are_the_apps_union() {
    let apps = [DESKTOP_CHAINS, IPHONE_CHAINS, ANDROID_CHAINS];
    for app in apps {
        for had in app {
            let listed = chain(had.0).map(as_app_chain);
            assert_eq!(listed, Some(*had), "chain {}", had.0);
        }
    }
    for listed in CHAINS {
        assert!(
            apps.iter()
                .any(|app| app.iter().any(|had| had.0 == listed.chain_id)),
            "chain {} is no app's",
            listed.chain_id
        );
    }
    assert_eq!(CHAINS.len(), 3);
}

/// Every token any app had, with the symbol, name and decimals it had, and
/// nothing else. Two apps that disagreed on a token would fail here until
/// the list decided.
#[test]
fn the_tokens_are_the_apps_union() {
    let apps = [DESKTOP_TOKENS, IPHONE_TOKENS, ANDROID_TOKENS];
    let mut union = HashSet::new();
    for app in apps {
        for &(chain_id, address, symbol, name, decimals) in app {
            let listed =
                token_at(chain_id, address).map(|t| (t.chain_id, t.symbol, t.name, t.decimals));
            assert_eq!(
                listed,
                Some((chain_id, symbol, name, decimals)),
                "{chain_id}:{address}"
            );
            union.insert(key(chain_id, address));
        }
    }
    let listed: HashSet<_> = TOKENS.iter().map(|t| key(t.chain_id, t.address)).collect();
    assert_eq!(listed, union);
    assert_eq!(TOKENS.len(), 11);
}

/// Each token's decimals are its contract's, and so is its symbol, but for
/// the one shown apart. Every token was read, and nothing else.
#[test]
fn each_token_is_what_its_contract_answers() {
    for &(chain_id, address, symbol, decimals) in ON_CHAIN {
        let Some(listed) = token_at(chain_id, address) else {
            panic!("{chain_id}:{address} was read and isn't listed");
        };
        assert_eq!(listed.address, address, "read at its checksummed address");
        assert_eq!(listed.decimals, decimals, "{chain_id}:{address}");
        let shown = SHOWN_APART
            .iter()
            .find(|(c, a, _)| *c == chain_id && *a == address)
            .map_or(symbol, |(_, _, shown)| shown);
        assert_eq!(listed.symbol, shown, "{chain_id}:{address}");
    }
    let read: HashSet<_> = ON_CHAIN.iter().map(|(c, a, _, _)| key(*c, a)).collect();
    let listed: HashSet<_> = TOKENS.iter().map(|t| key(t.chain_id, t.address)).collect();
    assert_eq!(read, listed);
}

/// No chain twice; no contract twice on a chain, in any case; and no symbol
/// twice on a chain, its native currency's included, so no two assets on
/// one chain read alike.
#[test]
fn nothing_is_listed_twice() {
    let ids: HashSet<u64> = CHAINS.iter().map(|c| c.chain_id).collect();
    assert_eq!(ids.len(), CHAINS.len());
    let contracts: HashSet<_> = TOKENS.iter().map(|t| key(t.chain_id, t.address)).collect();
    assert_eq!(contracts.len(), TOKENS.len());
    let mut symbols: HashSet<(u64, String)> = CHAINS
        .iter()
        .map(|c| (c.chain_id, c.native.symbol.to_ascii_lowercase()))
        .collect();
    for t in TOKENS {
        assert!(
            symbols.insert((t.chain_id, t.symbol.to_ascii_lowercase())),
            "{} twice on chain {}",
            t.symbol,
            t.chain_id
        );
    }
}

/// Each address is EIP-55 checksummed, as fc-evm writes it.
#[test]
fn addresses_are_checksummed() {
    for t in TOKENS {
        let parsed = fc_evm::parse_address(t.address).unwrap();
        assert_eq!(fc_evm::checksum_address(&parsed), t.address);
    }
}

/// Whether `text` is a bare `https` origin: `https://` and a host of
/// lower-case DNS labels, and nothing else (no port, path, query, fragment
/// or credentials). Its last label isn't a number (digits, or `0x` and hex
/// digits), which the WHATWG URL parser would read as an IPv4 address and
/// rewrite (`https://127.1` is `https://127.0.0.1`).
///
/// Desktop refuses an explorer whose `new URL(text).origin` isn't the text
/// itself, or that has credentials. This test covers those of its
/// constraints listed here, not the parser's IDNA rules: a `xn--` label
/// that isn't valid Punycode (`https://xn--a.example`) passes here and
/// fails there. Every explorer in the list has plain ASCII labels.
fn bare_https_origin(text: &str) -> bool {
    let Some(host) = text.strip_prefix("https://") else {
        return false;
    };
    let labels: Vec<&str> = host.split('.').collect();
    let numeric = |label: &str| {
        label.bytes().all(|b| b.is_ascii_digit())
            || label
                .strip_prefix("0x")
                .is_some_and(|hex| hex.bytes().all(|b| b.is_ascii_hexdigit()))
    };
    !host.is_empty()
        && labels.iter().all(|label| {
            !label.is_empty()
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        })
        && labels.last().is_some_and(|last| !numeric(last))
}

#[test]
fn an_explorer_is_a_bare_https_origin() {
    for good in [
        "https://etherscan.io",
        "https://gnosisscan.io",
        "https://a-b.example",
        "https://x1.example",
        "https://0xabc.example",
    ] {
        assert!(bare_https_origin(good), "{good}");
    }
    for bad in [
        "https://etherscan.io/",
        "https://etherscan.io/tx",
        "https://etherscan.io?x=1",
        "https://etherscan.io#x",
        "https://u:p@etherscan.io",
        "https://u@etherscan.io",
        "https://etherscan.io:443",
        "https://etherscan.io:8443",
        "http://etherscan.io",
        "https://Etherscan.io",
        "https://",
        "https://.io",
        "https://etherscan..io",
        "https://-etherscan.io",
        "https://ether scan.io",
        "etherscan.io",
        // A number last: an IPv4 address the parser rewrites.
        "https://127.1",
        "https://1.2.3.4",
        "https://example.123",
        "https://example.0x1f",
        "https://example.0x",
    ] {
        assert!(!bare_https_origin(bad), "{bad}");
    }
}

/// What the apps rely on: each token's chain is listed; IDs are EIP-155's
/// (positive, below 2^53); an explorer is a bare `https` origin the apps
/// append paths to; decimals are within what a `10^decimals` can hold;
/// texts are plain, printable and short.
#[test]
fn each_entry_is_well_formed() {
    fn plain(text: &str) -> bool {
        (1..=32).contains(&text.len()) && text.bytes().all(|b| (0x20..0x7f).contains(&b))
    }
    for c in CHAINS {
        assert!((1..1u64 << 53).contains(&c.chain_id), "{}", c.chain_id);
        assert!(bare_https_origin(c.explorer), "{}", c.explorer);
        assert!(plain(c.name) && plain(c.native.symbol) && plain(c.native.name));
        assert!(c.native.decimals <= 36);
    }
    // Desktop refuses a list without these two: Ethereum, whose policy
    // naming reads, and Gnosis Chain, which the core pins for Safes and Swarm.
    assert!(chain(1).is_some() && chain(100).is_some());
    for t in TOKENS {
        assert!(chain(t.chain_id).is_some(), "{}", t.chain_id);
        assert!(plain(t.symbol) && plain(t.name), "{}", t.symbol);
        assert!(t.decimals <= 36);
    }
}
