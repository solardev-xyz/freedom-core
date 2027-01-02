//! The chains and tokens every Freedom app has built in (#784; design 0005,
//! "Built-in chains and tokens").
//!
//! - **One list for every app.** Desktop, the iPhone app and the Android app
//!   each had their own, and they had drifted apart (#759). This one is
//!   their union on 2027-01-01, the user's decision: every chain and token
//!   any of them had. `builtins.list` serves it (freedom-cored).
//! - **What decides an amount or a destination:** each chain's ID, its native
//!   currency and its block explorer; each token's chain, contract and
//!   decimals, with the symbol and name shown beside the amount. Each token's
//!   symbol and decimals are what its contract answered on its chain
//!   (`tests/union.rs`), but for [`Token::symbol`]'s one exception.
//! - **What stays in each app:** artwork, display order, routing policy (read
//!   orders, quorum, provers: design 0005, [Configuration]), endpoints, and
//!   links of the app's own, such as desktop's swap link. The order here has
//!   no meaning.
//! - **The users' own chains and tokens** stay in each app (design 0013,
//!   Q14). This list never holds them.
//!
//! The crate does no I/O and has no dependencies.
//!
//! [Configuration]: https://github.com/solardev-xyz/freedom-core/blob/main/docs/design/0005-chain-data.md#configuration

/// Ethereum's chain ID.
pub const ETHEREUM: u64 = 1;
/// Gnosis Chain's.
pub const GNOSIS: u64 = 100;
/// Base's.
pub const BASE: u64 = 8453;

/// A chain's native currency.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Native {
    pub symbol: &'static str,
    pub name: &'static str,
    pub decimals: u8,
}

/// A built-in chain.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Chain {
    /// Its EIP-155 ID.
    pub chain_id: u64,
    pub name: &'static str,
    pub native: Native,
    /// The block explorer's origin, `https` and without a trailing slash:
    /// the apps add `/tx/<hash>` and `/address/<address>`.
    pub explorer: &'static str,
}

/// A built-in ERC-20 token.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Token {
    /// One of [`CHAINS`].
    pub chain_id: u64,
    /// Its contract, EIP-55 checksummed.
    pub address: &'static str,
    /// What its contract's `symbol()` answers, but for Gnosis Chain's bridged
    /// BZZ: every app shows it as `xBZZ`, as Swarm does, and its contract
    /// answers `BZZ`.
    pub symbol: &'static str,
    /// The name every app showed.
    pub name: &'static str,
    /// What its contract's `decimals()` answers.
    pub decimals: u8,
}

const ETHER: Native = Native {
    symbol: "ETH",
    name: "Ether",
    decimals: 18,
};

/// The built-in chains.
pub const CHAINS: &[Chain] = &[
    Chain {
        chain_id: ETHEREUM,
        name: "Ethereum",
        native: ETHER,
        explorer: "https://etherscan.io",
    },
    Chain {
        chain_id: GNOSIS,
        name: "Gnosis Chain",
        native: Native {
            symbol: "xDAI",
            name: "xDAI",
            decimals: 18,
        },
        explorer: "https://gnosisscan.io",
    },
    Chain {
        chain_id: BASE,
        name: "Base",
        native: ETHER,
        explorer: "https://basescan.org",
    },
];

const fn token(
    chain_id: u64,
    address: &'static str,
    symbol: &'static str,
    name: &'static str,
    decimals: u8,
) -> Token {
    Token {
        chain_id,
        address,
        symbol,
        name,
        decimals,
    }
}

/// The built-in tokens: each chain's in desktop's order, then the ones
/// desktop didn't have.
pub const TOKENS: &[Token] = &[
    token(
        ETHEREUM,
        "0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48",
        "USDC",
        "USD Coin",
        6,
    ),
    token(
        ETHEREUM,
        "0xdAC17F958D2ee523a2206206994597C13D831ec7",
        "USDT",
        "Tether USD",
        6,
    ),
    token(
        ETHEREUM,
        "0x6B175474E89094C44Da98b954EedeAC495271d0F",
        "DAI",
        "Dai Stablecoin",
        18,
    ),
    token(
        ETHEREUM,
        "0x1aBaEA1f7C830bD89Acc67eC4af516284b1bC33c",
        "EURC",
        "Euro Coin",
        6,
    ),
    token(
        ETHEREUM,
        "0x19062190B1925b5b6689D7073fDfC8c2976EF8Cb",
        "BZZ",
        "Swarm Token",
        16,
    ),
    token(
        GNOSIS,
        "0x9C58BAcC331c9aa871AFD802DB6379a98e80CEdb",
        "GNO",
        "Gnosis Token on xDai",
        18,
    ),
    token(
        GNOSIS,
        "0xdBF3Ea6F5beE45c02255B2c26a16F300502F68da",
        "xBZZ",
        "Swarm Token",
        16,
    ),
    token(
        GNOSIS,
        "0x420CA0f9B9b604cE0fd9C18EF134C705e5Fa3430",
        "EURe",
        "Monerium EUR emoney",
        18,
    ),
    // Circle's bridged USDC standard.
    token(
        GNOSIS,
        "0x2a22f9c3b484c3629090FeED35F17Ff8F88f76F0",
        "USDC.e",
        "Bridged USDC (Gnosis)",
        6,
    ),
    // The Omnibridge's USDC, the one most Gnosis apps call USDC. The
    // iPhone app's.
    token(
        GNOSIS,
        "0xDDAfbb505ad214D7b80b1f830fcCc89B60fb7A83",
        "USDC",
        "USD//C on xDai",
        6,
    ),
    token(
        BASE,
        "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913",
        "USDC",
        "USD Coin",
        6,
    ),
];

/// The built-in chain `chain_id`, if there is one.
pub fn chain(chain_id: u64) -> Option<&'static Chain> {
    CHAINS.iter().find(|chain| chain.chain_id == chain_id)
}

/// The built-in token at `address` on `chain_id`, if there is one. The
/// address matches in any case: EIP-55's is only a checksum.
pub fn token_at(chain_id: u64, address: &str) -> Option<&'static Token> {
    TOKENS
        .iter()
        .find(|token| token.chain_id == chain_id && token.address.eq_ignore_ascii_case(address))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lookups() {
        assert_eq!(chain(GNOSIS).map(|c| c.name), Some("Gnosis Chain"));
        assert_eq!(chain(5), None);
        let usdc = "0x833589fcd6edb6e08f4c7c32d4f71b54bda02913";
        assert_eq!(token_at(BASE, usdc).map(|t| t.symbol), Some("USDC"));
        assert_eq!(token_at(ETHEREUM, usdc), None);
        assert_eq!(token_at(BASE, &usdc[..41]), None);
    }
}
