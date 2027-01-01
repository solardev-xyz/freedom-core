//! `builtins.list` (design 0005, "Built-in chains and tokens"; #784): the
//! chains and tokens every Freedom app has built in, from `fc-builtins`, for
//! main and the apps to read instead of lists of their own.
//!
//! A read answered at once on the loop, from constants: no store, no lock
//! state, nothing a caller sends. An app's engine serves it before it has
//! what the app before it kept (design 0021), as it serves `keys.*`.

use fc_builtins::{CHAINS, TOKENS};
use fc_protocol::error::{ErrorBody, ErrorCode};
use serde_json::{Value, json};

const METHOD: &str = "builtins.list";

pub fn handles(method: &str) -> bool {
    method == METHOD
}

/// The answer: every chain, then every token, in the list's order, which
/// has no meaning. Its params are none, or an empty object.
pub fn answer(params: Option<&str>) -> Result<Value, ErrorBody> {
    let empty = match params.map(serde_json::from_str::<Value>) {
        None => true,
        Some(Ok(Value::Object(members))) => members.is_empty(),
        Some(_) => false,
    };
    if !empty {
        return Err(ErrorBody::new(
            ErrorCode::InvalidArgument,
            "Invalid parameters",
        ));
    }
    let chains: Vec<Value> = CHAINS
        .iter()
        .map(|chain| {
            json!({
                "chain_id": chain.chain_id,
                "name": chain.name,
                "native": {
                    "symbol": chain.native.symbol,
                    "name": chain.native.name,
                    "decimals": chain.native.decimals,
                },
                "explorer": chain.explorer,
            })
        })
        .collect();
    let tokens: Vec<Value> = TOKENS
        .iter()
        .map(|token| {
            json!({
                "chain_id": token.chain_id,
                "address": token.address,
                "symbol": token.symbol,
                "name": token.name,
                "decimals": token.decimals,
            })
        })
        .collect();
    Ok(json!({ "chains": chains, "tokens": tokens }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use fc_approval::x402::{DEFAULT_ASSETS, V1_ASSETS, V1_NETWORKS};

    /// The chains the core already pins are built in: Gnosis for Safes, for
    /// Swarm's storage and sign-in, and as the chrome's fallback; x402's V1
    /// networks. The list defines no chain the core names otherwise.
    #[test]
    fn the_chains_the_core_pins_are_built_in() {
        for chain_id in [
            fc_safe::constants::CHAIN_ID,
            fc_swarm_provider::sign_in::CHAIN_ID,
            fc_swarm_provider::methods::add_batch::GNOSIS_CHAIN_ID,
            fc_eip1193::FALLBACK_CHAIN_ID,
        ] {
            assert_eq!(chain_id, fc_builtins::GNOSIS);
        }
        for (_, chain_id) in V1_NETWORKS {
            assert!(fc_builtins::chain(chain_id).is_some(), "{chain_id}");
        }
    }

    /// x402's own lists, ported from its client library, agree with the
    /// built-in tokens wherever both name a token: a V1 entry's USDC is a
    /// built-in token, and a default asset that is one has its decimals.
    #[test]
    fn x402s_assets_agree_with_the_built_in_tokens() {
        for (chain_id, asset) in V1_ASSETS {
            let token = fc_builtins::token_at(chain_id, asset);
            assert_eq!(token.map(|t| (t.address, t.symbol)), Some((asset, "USDC")));
        }
        let mut shared = 0;
        for default in DEFAULT_ASSETS {
            if let Some(token) = fc_builtins::token_at(default.chain_id, default.asset) {
                assert_eq!(token.address, default.asset);
                assert_eq!(u32::from(token.decimals), default.decimals);
                shared += 1;
            }
        }
        assert_eq!(shared, 2);
    }

    #[test]
    fn the_answer_is_the_list() {
        let answer = answer(None).unwrap();
        assert_eq!(answer, super::answer(Some("{}")).unwrap());
        assert_eq!(answer["chains"].as_array().unwrap().len(), CHAINS.len());
        assert_eq!(answer["tokens"].as_array().unwrap().len(), TOKENS.len());
        assert_eq!(
            answer["chains"][1],
            json!({
                "chain_id": 100,
                "name": "Gnosis Chain",
                "native": { "symbol": "xDAI", "name": "xDAI", "decimals": 18 },
                "explorer": "https://gnosisscan.io",
            })
        );
        assert_eq!(
            answer["tokens"][9],
            json!({
                "chain_id": 100,
                "address": "0xDDAfbb505ad214D7b80b1f830fcCc89B60fb7A83",
                "symbol": "USDC",
                "name": "USD//C on xDai",
                "decimals": 6,
            })
        );
        for params in [r#"{"chain_id":1}"#, "[]", "null", "1", "{"] {
            let refused = super::answer(Some(params)).unwrap_err();
            assert_eq!(refused.code, ErrorCode::InvalidArgument, "{params}");
        }
    }
}
