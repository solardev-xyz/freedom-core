//! Freedom's derivation paths, as in freedom-browser's
//! `src/main/identity/derivation.js` (`PATHS`, `deriveAllKeys`,
//! `deriveUserWallet`, `derivePublisherKey`, `deriveSitePublisherKey`,
//! `deriveSiteEncryptionKey`).

use crate::{
    ChildIndex, DerivationPath, Ed25519Key, Error, Secp256k1Key, Seed, WalletPath, derive_ed25519,
    derive_secp256k1,
};

/// Bee (Swarm node) wallet: BIP-44 account 0, address index 1.
pub const BEE_WALLET: &str = "m/44'/60'/0'/0/1";
/// Radicle node key (did:key), SLIP-10 Ed25519.
pub const RADICLE: &str = "m/44'/73404'/0'/0'/0'";
/// IPFS PeerID key, SLIP-10 Ed25519.
pub const IPFS: &str = "m/44'/73405'/0'/0'/0'";

/// The coin types under `m/44'` whose keys are Freedom's own, where no
/// wallet account may sit ([`WalletPath`]): [`RADICLE`]'s, [`IPFS`]'s, the
/// Swarm publishers' ([`publisher_path`]) and the sites' encryption keys'
/// (freedom-browser #991), which agree on keys and never sign.
pub(crate) const RESERVED_COIN_TYPES: [u32; 4] = [73404, 73405, 73406, 73407];

/// `m/44'/60'/{account}'/0/0`: the user's wallet accounts.
pub fn user_wallet_path(account: u32) -> Result<DerivationPath, Error> {
    bip44(60, account)
}

/// `m/44'/73406'/{origin}'/0/0`: per-origin Swarm publisher keys.
pub fn publisher_path(origin: u32) -> Result<DerivationPath, Error> {
    bip44(73406, origin)
}

/// `m/44'/73406'/{a}'/{b}'/{c}'/{index}'`: a site's Swarm publisher key
/// number `index` (freedom-browser #1155), which the recovery phrase alone
/// restores. `site` is the SHA-256 the Swarm provider SWIP
/// (ethersphere/SWIPs#94) takes of the site's permission key under its own
/// domain; `a`, `b` and `c` are its first three big-endian 32-bit words,
/// each with its top bit cleared. The recipe can never change: it names the
/// owner of every feed these keys sign.
pub fn site_publisher_path(site: &[u8; 32], index: u32) -> Result<DerivationPath, Error> {
    let [a, b, c] = site_words(site);
    Ok([
        ChildIndex::hardened(44)?,
        ChildIndex::hardened(73406)?,
        ChildIndex::hardened(a)?,
        ChildIndex::hardened(b)?,
        ChildIndex::hardened(c)?,
        ChildIndex::hardened(index)?,
    ]
    .into_iter()
    .collect())
}

/// `m/44'/73407'/{a}'/{b}'/{c}'`: a site's encryption key (freedom-browser
/// #991), for key agreement alone: it signs nothing. `site` as for
/// [`site_publisher_path`], under the recipe's other domain. It can never
/// change either: what others encrypted to the key would be unreadable.
pub fn site_encryption_path(site: &[u8; 32]) -> Result<DerivationPath, Error> {
    let [a, b, c] = site_words(site);
    Ok([
        ChildIndex::hardened(44)?,
        ChildIndex::hardened(73407)?,
        ChildIndex::hardened(a)?,
        ChildIndex::hardened(b)?,
        ChildIndex::hardened(c)?,
    ]
    .into_iter()
    .collect())
}

fn site_words(site: &[u8; 32]) -> [u32; 3] {
    let word = |at: usize| {
        u32::from_be_bytes([site[at], site[at + 1], site[at + 2], site[at + 3]]) & 0x7fff_ffff
    };
    [word(0), word(4), word(8)]
}

fn bip44(coin_type: u32, account: u32) -> Result<DerivationPath, Error> {
    Ok([
        ChildIndex::hardened(44)?,
        ChildIndex::hardened(coin_type)?,
        ChildIndex::hardened(account)?,
        ChildIndex::normal(0)?,
        ChildIndex::normal(0)?,
    ]
    .into_iter()
    .collect())
}

/// The keys `deriveAllKeys` returns.
#[derive(Debug)]
pub struct FreedomKeys {
    pub user_wallet: Secp256k1Key,
    pub bee_wallet: Secp256k1Key,
    pub radicle: Ed25519Key,
    pub ipfs: Ed25519Key,
}

pub fn derive_all(seed: &Seed) -> Result<FreedomKeys, Error> {
    Ok(FreedomKeys {
        user_wallet: derive_user_wallet(seed, 0)?,
        bee_wallet: derive_secp256k1(seed, &BEE_WALLET.parse()?)?,
        radicle: derive_ed25519(seed, &RADICLE.parse()?)?,
        ipfs: derive_ed25519(seed, &IPFS.parse()?)?,
    })
}

pub fn derive_user_wallet(seed: &Seed, account: u32) -> Result<Secp256k1Key, Error> {
    derive_secp256k1(seed, &user_wallet_path(account)?)
}

/// A wallet account at its own path.
pub fn derive_wallet_at(seed: &Seed, path: &WalletPath) -> Result<Secp256k1Key, Error> {
    derive_secp256k1(seed, path.path())
}

pub fn derive_publisher(seed: &Seed, origin: u32) -> Result<Secp256k1Key, Error> {
    derive_secp256k1(seed, &publisher_path(origin)?)
}

pub fn derive_site_publisher(
    seed: &Seed,
    site: &[u8; 32],
    index: u32,
) -> Result<Secp256k1Key, Error> {
    derive_secp256k1(seed, &site_publisher_path(site, index)?)
}

pub fn derive_site_encryption(seed: &Seed, site: &[u8; 32]) -> Result<Secp256k1Key, Error> {
    derive_secp256k1(seed, &site_encryption_path(site)?)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn site_paths() {
        let mut site = [0xff; 32];
        site[..12].copy_from_slice(&[0x80, 0, 0, 1, 0x7f, 0xff, 0xff, 0xff, 0, 0, 0, 2]);
        assert_eq!(
            site_publisher_path(&site, 5).unwrap().to_string(),
            "m/44'/73406'/1'/2147483647'/2'/5'"
        );
        assert_eq!(
            site_encryption_path(&site).unwrap().to_string(),
            "m/44'/73407'/1'/2147483647'/2'"
        );
        assert_eq!(
            site_publisher_path(&site, 1 << 31).unwrap_err(),
            Error::IndexOutOfRange(1 << 31)
        );
    }

    #[test]
    fn paths() {
        assert_eq!(user_wallet_path(0).unwrap().to_string(), "m/44'/60'/0'/0/0");
        assert_eq!(
            publisher_path(7).unwrap().to_string(),
            "m/44'/73406'/7'/0/0"
        );
        assert_eq!(
            user_wallet_path((1 << 31) - 1).unwrap().to_string(),
            "m/44'/60'/2147483647'/0/0"
        );
        assert_eq!(
            user_wallet_path(1 << 31).unwrap_err(),
            Error::IndexOutOfRange(1 << 31)
        );
        assert_eq!(
            publisher_path(u32::MAX).unwrap_err(),
            Error::IndexOutOfRange(u64::from(u32::MAX))
        );
    }
}
