//! A site's own keys: its publisher keys (freedom-browser #1155) and its
//! encryption key (#991), by the recipe of the Swarm provider SWIP
//! (ethersphere/SWIPs#94), so a restored recovery phrase gives a site its
//! keys, and so its feeds and what was encrypted to it, back in any browser
//! that follows it. Each is named by the site's SHA-256 under its domain;
//! the vault derives it (`fc_keys::freedom::site_publisher_path`,
//! `site_encryption_path`).

use sha2::{Digest, Sha256};

/// `SITE_PUBLISHER_KEY_DOMAIN`: a change to it changes the owner of every
/// feed these keys sign.
const PUBLISHER_DOMAIN: &str = "swarm-provider/publisher-key/v1\n";

/// `SITE_ENCRYPTION_KEY_DOMAIN`: a change to it makes what was encrypted to
/// a site unreadable.
const ENCRYPTION_DOMAIN: &str = "swarm-provider/encryption-key/v1\n";

/// The site of an encryption key (`deriveSiteEncryptionKey`): SHA-256 of
/// its domain and the site's permission key.
pub fn encryption_site(site: &str) -> [u8; 32] {
    digest(ENCRYPTION_DOMAIN, site)
}

fn digest(domain: &str, site: &str) -> [u8; 32] {
    let mut hash = Sha256::new();
    hash.update(domain);
    hash.update(site);
    hash.finalize().into()
}

/// A site's publisher key number `index` (`siteKey: { site, index }`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SiteKey {
    /// SHA-256 of the domain and the site's permission key.
    pub site: [u8; 32],
    /// The site's identity number. One past BIP-32's hardened range is the
    /// vault's to refuse.
    pub index: u32,
}

impl SiteKey {
    /// `deriveSitePublisherKey`'s key for `site`, as the store kept it, and
    /// `index`, a non-negative integer.
    pub fn publisher(site: &str, index: f64) -> SiteKey {
        #[expect(
            clippy::cast_possible_truncation,
            clippy::cast_sign_loss,
            reason = "a non-negative integer, saturated"
        )]
        let index = index as u64;
        SiteKey {
            site: digest(PUBLISHER_DOMAIN, site),
            index: u32::try_from(index).unwrap_or(u32::MAX),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// freedom-core #319's first vector: `myapp.eth`'s path starts
    /// `m/44'/73406'/407696474'/1227618452'/2121415264'`.
    #[test]
    fn the_sites_words() {
        let key = SiteKey::publisher("myapp.eth", 1.0);
        let words: Vec<u32> = key.site[..12]
            .chunks(4)
            .map(|word| u32::from_be_bytes(word.try_into().unwrap_or_default()) & 0x7fff_ffff)
            .collect();
        assert_eq!(words, [407_696_474, 1_227_618_452, 2_121_415_264]);
        assert_eq!(key.index, 1);
        assert_eq!(SiteKey::publisher("myapp.eth", 1e300).index, u32::MAX);
        assert_ne!(SiteKey::publisher("myapp.eth ", 1.0).site, key.site);
    }
}
