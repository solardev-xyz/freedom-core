//! BIP-39 mnemonics with the exact acceptance rules of `@scure/bip39` 2.x,
//! which freedom-browser uses (`validateMnemonic`, `mnemonicToSeedSync`):
//!
//! - the input is normalized to NFKD;
//! - words are separated by single U+0020 spaces only, so leading, trailing
//!   or repeated spaces, tabs and newlines are rejected;
//! - 12, 15, 18, 21 or 24 words, each in the English list (case-sensitive);
//! - the checksum must match;
//! - the seed is PBKDF2-HMAC-SHA512 over the NFKD phrase, salt `"mnemonic"`
//!   followed by the NFKD passphrase (none by default), 2048 rounds.

use std::fmt;
use std::sync::OnceLock;

use rand_core::TryCryptoRng;
use sha2::{Digest, Sha256, Sha512};
use unicode_normalization::UnicodeNormalization;
use zeroize::Zeroizing;

use crate::Error;

const ENGLISH: &str = include_str!("wordlist/english.txt");
const VALID_WORD_COUNTS: [usize; 5] = [12, 15, 18, 21, 24];
/// Its last letter is a starter, so the NFKD of it and a passphrase is it and
/// the passphrase's NFKD.
const SALT_PREFIX: &str = "mnemonic";
const SEED_ROUNDS: std::num::NonZeroU32 = std::num::NonZeroU32::new(2048).unwrap();

fn wordlist() -> &'static [&'static str] {
    static WORDS: OnceLock<Vec<&'static str>> = OnceLock::new();
    WORDS.get_or_init(|| ENGLISH.lines().collect())
}

/// Number of words in a generated mnemonic. Freedom creates 12- or 24-word
/// phrases; the others exist for completeness.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WordCount {
    W12,
    W15,
    W18,
    W21,
    W24,
}

impl WordCount {
    fn entropy_len(self) -> usize {
        match self {
            WordCount::W12 => 16,
            WordCount::W15 => 20,
            WordCount::W18 => 24,
            WordCount::W21 => 28,
            WordCount::W24 => 32,
        }
    }
}

/// What keys come from: a validated mnemonic, and the BIP-39 passphrase when
/// the seed has one. Keeps both exactly as given, because that is what
/// freedom-browser stores in the vault and shows on export; derivation always
/// uses their NFKD forms.
///
/// The passphrase lives here, not beside the words, because the words alone
/// are a different wallet, and nothing says so: every passphrase is valid.
/// What copies, compares or stores a mnemonic has both or neither.
pub struct Mnemonic {
    phrase: Zeroizing<String>,
    /// Empty: none.
    passphrase: Zeroizing<String>,
}

/// A 64-byte BIP-39 seed.
pub struct Seed(Zeroizing<[u8; 64]>);

impl Mnemonic {
    /// Parses `input` with the rules of `@scure/bip39`'s `validateMnemonic`.
    pub fn parse(input: &str) -> Result<Self, Error> {
        let normalized = nfkd(input);
        decode_entropy(&normalized)?;
        Ok(Self::without_passphrase(Zeroizing::new(input.to_owned())))
    }

    fn without_passphrase(phrase: Zeroizing<String>) -> Self {
        Mnemonic {
            phrase,
            passphrase: Zeroizing::default(),
        }
    }

    /// The same words with `passphrase`, replacing any they had (`""`:
    /// none). Used exactly as typed: it must not be trimmed or lowercased,
    /// since any change is another wallet.
    pub fn with_passphrase(mut self, passphrase: &str) -> Self {
        self.passphrase = Zeroizing::new(passphrase.to_owned());
        self
    }

    /// Builds the mnemonic for `entropy` (16, 20, 24, 28 or 32 bytes).
    pub fn from_entropy(entropy: &[u8]) -> Result<Self, Error> {
        if !matches!(entropy.len(), 16 | 20 | 24 | 28 | 32) {
            return Err(Error::InvalidEntropyLength(entropy.len()));
        }
        Ok(Self::without_passphrase(encode_entropy(entropy)))
    }

    /// Generates a new mnemonic from `rng`, like `createMnemonic(strength)`.
    pub fn generate<R: TryCryptoRng + ?Sized>(
        rng: &mut R,
        words: WordCount,
    ) -> Result<Self, Error> {
        let mut entropy = Zeroizing::new([0u8; 32]);
        let entropy = &mut entropy[..words.entropy_len()];
        rng.try_fill_bytes(entropy).map_err(|_| Error::Randomness)?;
        Ok(Self::without_passphrase(encode_entropy(entropy)))
    }

    /// The phrase exactly as given (or as generated). Only for storing in
    /// the vault and for the user-requested export.
    pub fn phrase(&self) -> &str {
        &self.phrase
    }

    /// The BIP-39 passphrase exactly as given, `""` when there is none. Only
    /// for storing in the vault and for the user-requested export, always
    /// with [`Mnemonic::phrase`].
    pub fn passphrase(&self) -> &str {
        &self.passphrase
    }

    /// The same words and passphrase again, wiped on drop like these.
    pub fn duplicate(&self) -> Self {
        Mnemonic {
            phrase: self.phrase.clone(),
            passphrase: self.passphrase.clone(),
        }
    }

    /// Whether `other` has these words and this passphrase, character for
    /// character.
    pub fn same_as(&self, other: &Mnemonic) -> bool {
        self.phrase == other.phrase && self.passphrase == other.passphrase
    }

    /// The BIP-39 seed, passphrase included.
    pub fn to_seed(&self) -> Seed {
        let normalized = nfkd(&self.phrase);
        let passphrase = nfkd(&self.passphrase);
        let mut salt = Zeroizing::new(String::with_capacity(SALT_PREFIX.len() + passphrase.len()));
        salt.push_str(SALT_PREFIX);
        salt.push_str(&passphrase);
        Seed(crate::kdf::pbkdf2::<Sha512, 64>(
            normalized.as_bytes(),
            salt.as_bytes(),
            SEED_ROUNDS,
        ))
    }
}

/// NFKD into a `Zeroizing<String>` allocated at its exact final size, so no
/// reallocation leaves an unwiped copy of a prefix behind.
fn nfkd(input: &str) -> Zeroizing<String> {
    let len = input.nfkd().map(char::len_utf8).sum();
    let mut out = Zeroizing::new(String::with_capacity(len));
    out.extend(input.nfkd());
    out
}

/// Same result as `@scure/bip39`'s `validateMnemonic(input, english)`.
pub fn is_valid_mnemonic(input: &str) -> bool {
    Mnemonic::parse(input).is_ok()
}

/// Encodes entropy whose length is a multiple of 4 bytes as words.
fn encode_entropy(entropy: &[u8]) -> Zeroizing<String> {
    let checksum = Zeroizing::new(Sha256::digest(entropy));
    let entropy_bits = entropy.len() * 8;
    let total_bits = entropy_bits + entropy_bits / 32;
    let bit = |i: usize| -> u16 {
        let byte = if i < entropy_bits {
            entropy[i / 8]
        } else {
            checksum[(i - entropy_bits) / 8]
        };
        u16::from((byte >> (7 - (i % 8))) & 1)
    };
    let words = wordlist();
    // 11 bytes per word exceed the longest English word (8) plus a space, so
    // the string never reallocates.
    let mut phrase = Zeroizing::new(String::with_capacity(total_bits));
    for word_index in 0..total_bits / 11 {
        let mut index: u16 = 0;
        for offset in 0..11 {
            index = (index << 1) | bit(word_index * 11 + offset);
        }
        if word_index > 0 {
            phrase.push(' ');
        }
        phrase.push_str(words[usize::from(index)]);
    }
    phrase
}

/// Decodes an NFKD-normalized phrase to entropy, checking the checksum.
fn decode_entropy(normalized: &str) -> Result<Zeroizing<Vec<u8>>, Error> {
    let words: Vec<&str> = normalized.split(' ').collect();
    if !VALID_WORD_COUNTS.contains(&words.len()) {
        return Err(Error::InvalidMnemonic);
    }
    let list = wordlist();
    let mut bits: Zeroizing<Vec<bool>> = Zeroizing::new(Vec::with_capacity(words.len() * 11));
    for word in &words {
        let index = list
            .binary_search(word)
            .map_err(|_| Error::InvalidMnemonic)?;
        for offset in (0..11).rev() {
            bits.push((index >> offset) & 1 == 1);
        }
    }
    let checksum_bits = bits.len() / 33;
    let entropy_bits = bits.len() - checksum_bits;
    let mut entropy = Zeroizing::new(vec![0u8; entropy_bits / 8]);
    for (i, bit) in bits[..entropy_bits].iter().enumerate() {
        if *bit {
            entropy[i / 8] |= 1 << (7 - (i % 8));
        }
    }
    let checksum = Zeroizing::new(Sha256::digest(entropy.as_slice()));
    for i in 0..checksum_bits {
        let expected = (checksum[i / 8] >> (7 - (i % 8))) & 1 == 1;
        if bits[entropy_bits + i] != expected {
            return Err(Error::InvalidMnemonic);
        }
    }
    Ok(entropy)
}

impl Seed {
    /// The raw 64 seed bytes.
    pub fn as_bytes(&self) -> &[u8; 64] {
        &self.0
    }
}

impl fmt::Debug for Mnemonic {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Mnemonic(<redacted>)")
    }
}

impl fmt::Debug for Seed {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Seed(<redacted>)")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ABANDON_12: &str = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";

    #[test]
    fn wordlist_is_bip39_english() {
        // SHA-256 of bitcoin/bips bip-0039/english.txt.
        assert_eq!(
            hex::encode(Sha256::digest(ENGLISH.as_bytes())),
            "2f5eed53a4727b4bf8880d8f3f199efc90e58503646d9ff8eff3a2ed3b24dbda"
        );
        assert_eq!(wordlist().len(), 2048);
        assert!(
            wordlist().windows(2).all(|w| w[0] < w[1]),
            "sorted for binary search"
        );
    }

    #[test]
    fn known_seed() {
        let seed = Mnemonic::parse(ABANDON_12).unwrap().to_seed();
        assert_eq!(
            hex::encode(seed.as_bytes()),
            "5eb00bbddcf069084889a8ab9155568165f5c453ccb85e70811aaed6f6da5fc19a5ac40b389cd370d086206dec8aa6c43daea6690f20ad3d8d48b2d2ce9e38e4"
        );
    }

    #[test]
    fn bip39_trezor_vector_with_passphrase() {
        let m = Mnemonic::parse(
            "legal winner thank year wave sausage worth useful legal winner thank yellow",
        )
        .unwrap()
        .with_passphrase("TREZOR");
        assert_eq!(
            hex::encode(m.to_seed().as_bytes()),
            "2e8905819b8723fe2c1d161860e5ee1830318dbf49a83bd451cfb8440c28bd6fa457fe1296106559a3c80937a1c1069be3a3a5bd381ee6260e8d9739fce1f607"
        );
    }

    #[test]
    fn entropy_round_trip() {
        for len in [16, 20, 24, 28, 32] {
            let entropy: Vec<u8> = (0..len as u8).map(|i| i.wrapping_mul(37)).collect();
            let m = Mnemonic::from_entropy(&entropy).unwrap();
            assert_eq!(
                decode_entropy(m.phrase()).unwrap().as_slice(),
                entropy.as_slice()
            );
            assert!(is_valid_mnemonic(m.phrase()));
        }
        assert_eq!(
            Mnemonic::from_entropy(&[0; 17]).unwrap_err(),
            Error::InvalidEntropyLength(17)
        );
    }

    /// A deterministic RNG for tests; `fail` makes every call error.
    struct TestRng {
        next: u8,
        fail: bool,
    }

    #[derive(Debug)]
    struct TestRngError;

    impl fmt::Display for TestRngError {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str("test rng failure")
        }
    }

    impl std::error::Error for TestRngError {}

    impl rand_core::TryRng for TestRng {
        type Error = TestRngError;

        fn try_next_u32(&mut self) -> Result<u32, TestRngError> {
            let mut bytes = [0u8; 4];
            self.try_fill_bytes(&mut bytes)?;
            Ok(u32::from_le_bytes(bytes))
        }

        fn try_next_u64(&mut self) -> Result<u64, TestRngError> {
            let mut bytes = [0u8; 8];
            self.try_fill_bytes(&mut bytes)?;
            Ok(u64::from_le_bytes(bytes))
        }

        fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), TestRngError> {
            if self.fail {
                return Err(TestRngError);
            }
            for byte in dst {
                *byte = self.next;
                self.next = self.next.wrapping_add(1);
            }
            Ok(())
        }
    }

    impl rand_core::TryCryptoRng for TestRng {}

    #[test]
    fn generate_uses_requested_length() {
        let mut rng = TestRng {
            next: 0,
            fail: false,
        };
        for (words, count) in [
            (WordCount::W12, 12),
            (WordCount::W15, 15),
            (WordCount::W18, 18),
            (WordCount::W21, 21),
            (WordCount::W24, 24),
        ] {
            let mnemonic = Mnemonic::generate(&mut rng, words).unwrap();
            assert_eq!(mnemonic.phrase().split(' ').count(), count);
            assert!(is_valid_mnemonic(mnemonic.phrase()));
        }
    }

    #[test]
    fn generate_reports_rng_failure() {
        let mut rng = TestRng {
            next: 0,
            fail: true,
        };
        assert_eq!(
            Mnemonic::generate(&mut rng, WordCount::W24).unwrap_err(),
            Error::Randomness
        );
    }

    #[test]
    fn nfkd_never_reallocates() {
        for input in [ABANDON_12, "ａｂｏｕｔ", "abandon\u{3000}about", "e\u{301}"] {
            let out = nfkd(input);
            assert_eq!(out.capacity(), out.len(), "{input:?}");
        }
    }

    #[test]
    fn strict_spacing_and_case() {
        assert!(is_valid_mnemonic(ABANDON_12));
        assert!(!is_valid_mnemonic(&format!(" {ABANDON_12}")));
        assert!(!is_valid_mnemonic(&format!("{ABANDON_12} ")));
        assert!(!is_valid_mnemonic(&ABANDON_12.replacen(' ', "  ", 1)));
        assert!(!is_valid_mnemonic(&ABANDON_12.replacen(' ', "\t", 1)));
        assert!(!is_valid_mnemonic(&ABANDON_12.to_uppercase()));
        assert!(!is_valid_mnemonic(&ABANDON_12.replace("about", "abandon")));
        assert!(!is_valid_mnemonic(""));
    }

    #[test]
    fn nfkd_compatibility_forms_are_accepted() {
        // Fullwidth letters decompose to ASCII under NFKD, as in the JS.
        let fullwidth = ABANDON_12.replacen("about", "ａｂｏｕｔ", 1);
        let m = Mnemonic::parse(&fullwidth).unwrap();
        assert_eq!(m.phrase(), fullwidth, "the phrase is kept as given");
        assert_eq!(
            m.to_seed().as_bytes(),
            Mnemonic::parse(ABANDON_12).unwrap().to_seed().as_bytes()
        );
    }

    /// Composed and decomposed spellings are one wallet, as in the JS;
    /// spaces and case are kept, so each is another.
    #[test]
    fn a_passphrase_is_used_as_typed() {
        let seed = |passphrase: &str| {
            *Mnemonic::parse(ABANDON_12)
                .unwrap()
                .with_passphrase(passphrase)
                .to_seed()
                .as_bytes()
        };
        assert_eq!(seed("caf\u{e9}"), seed("cafe\u{301}"));
        let distinct = ["", "Secret", "secret", " Secret", "Secret ", "\u{301}x"];
        for (i, a) in distinct.iter().enumerate() {
            for b in &distinct[i + 1..] {
                assert_ne!(seed(a), seed(b), "{a:?} {b:?}");
            }
        }
    }

    #[test]
    fn copies_and_comparisons_include_the_passphrase() {
        let plain = Mnemonic::parse(ABANDON_12).unwrap();
        let with = plain.duplicate().with_passphrase("Secret ");
        assert_eq!((plain.passphrase(), with.passphrase()), ("", "Secret "));
        assert!(!plain.same_as(&with));
        let copy = with.duplicate();
        assert!(copy.same_as(&with));
        assert_eq!(copy.to_seed().as_bytes(), with.to_seed().as_bytes());
        assert!(copy.with_passphrase("").same_as(&plain));
    }

    #[test]
    fn debug_is_redacted() {
        let m = Mnemonic::parse(ABANDON_12)
            .unwrap()
            .with_passphrase("Secret");
        assert_eq!(format!("{m:?}"), "Mnemonic(<redacted>)");
        assert_eq!(format!("{:?}", m.to_seed()), "Seed(<redacted>)");
    }
}
