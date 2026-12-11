//! A site's own publisher keys (freedom-browser #1155): the recipe of the
//! Swarm provider SWIP (ethersphere/SWIPs#94), so a restored recovery
//! phrase gives a site its keys, and so its feeds, back in any browser that
//! follows it. The machine names such a key by the site's SHA-256 and the
//! site's identity number; the vault derives it
//! (`fc_keys::freedom::site_publisher_path`).

use sha2::{Digest, Sha256};

/// `SITE_PUBLISHER_KEY_DOMAIN`: a change to it changes the owner of every
/// feed these keys sign.
const PUBLISHER_DOMAIN: &str = "swarm-provider/publisher-key/v1\n";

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
        let mut hash = Sha256::new();
        hash.update(PUBLISHER_DOMAIN);
        hash.update(site);
        #[expect(
            clippy::cast_possible_truncation,
            clippy::cast_sign_loss,
            reason = "a non-negative integer, saturated"
        )]
        let index = index as u64;
        SiteKey {
            site: hash.finalize().into(),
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
