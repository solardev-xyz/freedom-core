//! The path of a wallet account that follows another scheme than Freedom's
//! `m/44'/60'/{account}'/0/0`, with freedom-browser's rules for one
//! (`derivation.js`'s `normalizeWalletPath` and `deriveWalletAtPath`,
//! #1095).

use std::fmt;
use std::str::FromStr;

use crate::freedom::{BEE_WALLET, RESERVED_COIN_TYPES};
use crate::{ChildIndex, DerivationPath};

const MAX_DEPTH: usize = 10;
const MAX_DIGITS: usize = 10;

/// A path a wallet account may sit on. One parses only if no key Freedom
/// uses for something else is there: a page could otherwise ask the Swarm
/// node's key, a publisher's or a site's encryption key to sign as an
/// account, and the user export it. So parse it wherever it is read, from
/// the user or from `vault-meta.json`, which is outside the encrypted vault.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WalletPath(DerivationPath);

/// Why a wallet account can't sit on a path, in the reference's words.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WalletPathError {
    Malformed,
    /// The Swarm node's wallet, which is also MetaMask's second account.
    SwarmNode,
    Reserved,
}

impl WalletPathError {
    pub fn message(self) -> &'static str {
        match self {
            WalletPathError::Malformed => "Enter a path like m/44'/60'/0'/0/0",
            WalletPathError::SwarmNode => {
                "This path is your Swarm node's wallet, so it can't be added as an account"
            }
            WalletPathError::Reserved => {
                "This path is reserved for Freedom's node, publishing and encryption keys"
            }
        }
    }
}

impl fmt::Display for WalletPathError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.message())
    }
}

impl std::error::Error for WalletPathError {}

impl WalletPath {
    pub fn path(&self) -> &DerivationPath {
        &self.0
    }
}

/// The canonical text: with `m/`, and no leading zeros.
impl fmt::Display for WalletPath {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}

/// `m/44'/60'/0'/0/1`, or Ledger's form without the `m/`; spaces around it
/// are dropped. The rules below judge the path and not its text, so
/// `m/044'/…` can't slip past them.
impl FromStr for WalletPath {
    type Err = WalletPathError;

    fn from_str(text: &str) -> Result<Self, WalletPathError> {
        let text = text.trim_matches(is_js_space);
        let text = text.strip_prefix("m/").unwrap_or(text);
        let segments: Vec<&str> = text.split('/').collect();
        if segments.len() > MAX_DEPTH {
            return Err(WalletPathError::Malformed);
        }
        let path: DerivationPath = segments
            .into_iter()
            .map(|segment| child(segment).ok_or(WalletPathError::Malformed))
            .collect::<Result<_, _>>()?;
        if path.to_string() == BEE_WALLET {
            return Err(WalletPathError::SwarmNode);
        }
        if is_reserved(&path) {
            return Err(WalletPathError::Reserved);
        }
        Ok(WalletPath(path))
    }
}

/// `/^(\d{1,10})('?)$/`, at most 2^31 - 1.
fn child(segment: &str) -> Option<ChildIndex> {
    let (digits, hardened) = match segment.strip_suffix('\'') {
        Some(digits) => (digits, true),
        None => (segment, false),
    };
    if digits.is_empty()
        || digits.len() > MAX_DIGITS
        || !digits.bytes().all(|byte| byte.is_ascii_digit())
    {
        return None;
    }
    let index = digits.parse().ok()?;
    if hardened {
        ChildIndex::hardened(index).ok()
    } else {
        ChildIndex::normal(index).ok()
    }
}

/// `m/44'/{a reserved coin type}'`, or anything under it.
fn is_reserved(path: &DerivationPath) -> bool {
    let [purpose, coin_type, ..] = path.children() else {
        return false;
    };
    purpose.is_hardened()
        && purpose.index() == 44
        && coin_type.is_hardened()
        && RESERVED_COIN_TYPES.contains(&coin_type.index())
}

/// What JS's `trim` drops: Rust's whitespace, without U+0085 and with the
/// byte-order mark.
fn is_js_space(c: char) -> bool {
    (c.is_whitespace() && c != '\u{85}') || c == '\u{feff}'
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parsed(text: &str) -> Result<String, WalletPathError> {
        text.parse::<WalletPath>().map(|path| path.to_string())
    }

    #[test]
    fn a_path_is_made_canonical() {
        for (text, canonical) in [
            ("m/44'/60'/0'/0/0", "m/44'/60'/0'/0/0"),
            ("44'/60'/0'/0/2", "m/44'/60'/0'/0/2"),
            (" \u{feff}m/44'/60'/0'/2\n", "m/44'/60'/0'/2"),
            ("m/044'/0060'/00'/0/0000000007", "m/44'/60'/0'/0/7"),
            ("0", "m/0"),
            (
                "m/0/1/2/3/4/5/6/7/8/2147483647'",
                "m/0/1/2/3/4/5/6/7/8/2147483647'",
            ),
            // Not under a reserved coin type: another purpose, not
            // hardened, or no more than the same digits.
            ("m/49'/73404'/0'", "m/49'/73404'/0'"),
            ("m/44'/73406/0", "m/44'/73406/0"),
            ("m/44/73406'/0", "m/44/73406'/0"),
            ("m/44'/734060'/0'", "m/44'/734060'/0'"),
            // The Bee wallet's neighbours.
            ("m/44'/60'/0'/0/1'", "m/44'/60'/0'/0/1'"),
            ("m/44'/60'/0'/0/1/0", "m/44'/60'/0'/0/1/0"),
            ("m/44'/60'/1'/0/1", "m/44'/60'/1'/0/1"),
        ] {
            assert_eq!(parsed(text), Ok(canonical.to_owned()), "{text:?}");
        }
    }

    #[test]
    fn malformed_paths_are_refused() {
        for text in [
            "",
            " ",
            "m",
            "m/",
            "/0",
            "M/0",
            "m//0",
            "m/0/",
            "m/m/0",
            "m/0''",
            "m/'",
            "m/-1",
            "m/+1",
            "m/0h",
            "m/1.5",
            "m/ 1",
            "m/0x1",
            "m/\u{661}",
            "m/2147483648",
            "m/2147483648'",
            "m/00000000001",
            "m/99999999999999999999",
            "m/0/1/2/3/4/5/6/7/8/9/10",
            "\u{85}m/0",
        ] {
            assert_eq!(parsed(text), Err(WalletPathError::Malformed), "{text:?}");
        }
    }

    #[test]
    fn freedoms_own_keys_are_refused() {
        for text in [BEE_WALLET, "44'/060'/0'/0/01", " m/44'/60'/00'/0/1 "] {
            assert_eq!(parsed(text), Err(WalletPathError::SwarmNode), "{text:?}");
        }
        for text in [
            crate::freedom::RADICLE,
            crate::freedom::IPFS,
            "m/44'/73406'/0'/0/0",
            "m/44'/73407'/1'/2'/3'",
            "m/44'/73406'",
            "m/044'/073406'/0",
            "44'/73404'/9",
        ] {
            assert_eq!(parsed(text), Err(WalletPathError::Reserved), "{text:?}");
        }
    }
}
