//! Outstanding tokens: minted for one request, spent once (design 0012,
//! "Tokens"; the reference's `issue` and `consume`).
//!
//! - **Life:** [`TOKEN_TTL_MS`] of the vault's clock, which the caller
//!   passes as `now_ms` (freedom-cored's `clock.rs`: it counts sleep and
//!   never runs back). A token is expired at exactly its end
//!   (`expires_at <= now`). Today's JS counts `Date.now()`, which a wall
//!   clock set back extends (`token-clock`).
//! - **Count:** at most [`MAX_OUTSTANDING`]; minting drops the expired, then
//!   the oldest, to make room.
//! - **Burnt** at its first presentation, whatever the outcome: a mismatch,
//!   an expiry, another kind, another page. [`Tokens::discard`] burns one
//!   without spending it.
//! - **A bearer secret:** 32 bytes from the caller's RNG, never in `Debug`
//!   output, wiped when it is spent, discarded, pruned or evicted, and
//!   compared in constant time against every outstanding token.

use std::fmt;

use fc_evm::TypedDataView;
use rand_core::TryCryptoRng;
use zeroize::Zeroizing;

use crate::bind::{Limits, Request, bind, lower_hex_32};
use crate::error::{Error, Refusal};
use crate::kind::{Kind, PageRule, Scope};

/// Two minutes (the reference's `CONFIRMATION_TTL_MS`).
pub const TOKEN_TTL_MS: u64 = 2 * 60 * 1000;

/// The reference's `MAX_OUTSTANDING`.
pub const MAX_OUTSTANDING: usize = 32;

/// A minted token: 32 random bytes, sent as 64 lowercase hex digits.
pub struct Token(Zeroizing<[u8; 32]>);

impl Token {
    /// The token's text, for the reply that carries it to its caller.
    pub fn to_text(&self) -> Zeroizing<String> {
        const HEX: &[u8; 16] = b"0123456789abcdef";
        let mut text = Zeroizing::new(String::with_capacity(64));
        for byte in self.0.iter() {
            text.push(char::from(HEX[usize::from(byte >> 4)]));
            text.push(char::from(HEX[usize::from(byte & 0xf)]));
        }
        text
    }
}

impl fmt::Debug for Token {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Token(..)")
    }
}

/// What minting returns.
#[derive(Debug)]
pub struct Issued {
    pub token: Token,
    /// When the token expires, on the vault's clock.
    pub expires_at_ms: u64,
    /// For `sign-typed-data`: the EIP-712 hash and the view the token binds,
    /// for the prompt (`approval.issue`'s `hash` and `view`).
    pub typed_data: Option<TypedDataView>,
}

/// What spending returns: the request matched the token.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Spent {
    pub kind: Kind,
    /// For `sign-typed-data`: the confirmed hash, which `sign.typed_data`
    /// signs as `expected_hash`, and the view, built again and equal to the
    /// one confirmed.
    pub typed_data: Option<TypedDataView>,
    /// For `dapp-send`: whether "Always allow" was ticked when it was
    /// minted (the spending request's own flag, if any, is ignored).
    pub remember: bool,
}

/// The caller kind that minted a token, for a store that keeps its callers
/// apart: freedom-cored spends a token only under the caller kind that
/// minted it (design 0012, API: `approval.spend`). [`Tokens::issue`] and
/// [`Tokens::spend`] use [`Minter::Unnamed`], which no named caller
/// spends.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Minter {
    #[default]
    Unnamed,
    Page,
    Chrome,
    Shell,
}

impl Minter {
    /// Whether this caller kind mints `kind` (design 0012, "Tokens": who
    /// mints them): `page` the page kinds (a `safe-send` with its site),
    /// `shell` the wallet kinds (a `safe-send` with none). `chrome` mints
    /// none: it lost the page kinds at PRQ-5, the wallet kinds at APS-3
    /// and `x402-payment` at APS-5. [`Minter::Unnamed`], a store without
    /// callers, mints any.
    pub fn mints(self, kind: Kind) -> bool {
        match self {
            Minter::Unnamed => true,
            Minter::Page => kind.page_rule() != PageRule::Forbidden,
            Minter::Chrome => false,
            Minter::Shell => kind.page_rule() != PageRule::Required,
        }
    }
}

struct Entry {
    token: Zeroizing<[u8; 32]>,
    minter: Minter,
    kind: Kind,
    scope: Scope,
    digest: [u8; 32],
    expires_at_ms: u64,
    /// A `dapp-send`'s "Always allow".
    remember: bool,
    /// An `intent-replace`'s sender.
    sender: Option<String>,
    /// The address of the account the minter showed for it, where it bound
    /// one ([`Tokens::bind_signer`]): the signer every spend expects.
    signer: Option<[u8; 20]>,
    /// The operation it was minted for, where the minter named one
    /// ([`Tokens::bind_key`]): an `executor-send`'s Safe step.
    key: Option<Keyed>,
}

/// The operation a token was minted for (freedom-core design 0025, "A
/// Safe's executor"), which the minter binds to it ([`Tokens::bind_key`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Keyed {
    /// Its intent key: a Safe step's execution or deployment.
    pub key: String,
    /// Who asked for it, as the minter's records say.
    pub source: Source,
    /// The site that asked for it, where [`Source::Site`] and its records
    /// name the site's key as text (freedom-core design 0025, DSK-5b): the
    /// site whose turn and look its payment takes.
    pub site: Option<String>,
}

/// Who asked for an operation a token pays, as the minter's records say.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Source {
    /// The wallet itself: a Safe's deployment, or a SafeTx the wallet
    /// proposed.
    Wallet,
    /// A site: a SafeTx a page proposed.
    Site,
    /// The records don't say: a SafeTx proposed before they did.
    Unrecorded,
}

/// The outstanding tokens, oldest first.
pub struct Tokens {
    entries: Vec<Entry>,
    limits: Limits,
}

impl fmt::Debug for Tokens {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Tokens")
            .field("outstanding", &self.entries.len())
            .finish_non_exhaustive()
    }
}

/// Equal, in time that doesn't depend on where two tokens differ.
fn constant_time_eq(a: &[u8; 32], b: &[u8; 32]) -> bool {
    let diff = a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y));
    std::hint::black_box(diff) == 0
}

impl Tokens {
    pub fn new(limits: Limits) -> Self {
        Tokens {
            entries: Vec::new(),
            limits,
        }
    }

    /// How many tokens are outstanding (the reference's
    /// `_outstandingCount`): expired ones count until the next mint prunes
    /// them.
    pub fn outstanding(&self) -> usize {
        self.entries.len()
    }

    /// Mints a token for exactly `request`. A request its kind can't confirm
    /// gets none, and changes nothing.
    pub fn issue<R: TryCryptoRng + ?Sized>(
        &mut self,
        request: &Request<'_>,
        now_ms: u64,
        rng: &mut R,
    ) -> Result<Issued, Error> {
        self.issue_as(Minter::Unnamed, request, now_ms, rng)
    }

    /// [`Tokens::issue`], for `minter`: the token is spent only by the same
    /// minter ([`Tokens::spend_as`]).
    pub fn issue_as<R: TryCryptoRng + ?Sized>(
        &mut self,
        minter: Minter,
        request: &Request<'_>,
        now_ms: u64,
        rng: &mut R,
    ) -> Result<Issued, Error> {
        let binding = bind(request, &self.limits)?;
        let mut token = Zeroizing::new([0u8; 32]);
        rng.try_fill_bytes(&mut token[..])
            .map_err(|_| Error::Randomness)?;
        self.entries.retain(|entry| entry.expires_at_ms > now_ms);
        // A token is one entry: drawn again, it replaces the old one.
        if let Some(index) = self.position(&token) {
            self.entries.remove(index);
        }
        while self.entries.len() >= MAX_OUTSTANDING {
            self.entries.remove(0);
        }
        let expires_at_ms = now_ms.saturating_add(TOKEN_TTL_MS);
        self.entries.push(Entry {
            token: token.clone(),
            minter,
            kind: binding.kind(),
            scope: binding.scope(),
            digest: *binding.digest(),
            expires_at_ms,
            remember: binding.remember(),
            sender: binding.sender().map(str::to_owned),
            signer: None,
            key: None,
        });
        Ok(Issued {
            token: Token(token),
            expires_at_ms,
            typed_data: binding.into_typed_data(),
        })
    }

    /// Spends `token` on `request`, burning it first. Refused unless it was
    /// minted for this kind, this request and this page (or none), and is
    /// not expired.
    pub fn spend(
        &mut self,
        token: &str,
        request: &Request<'_>,
        now_ms: u64,
    ) -> Result<Spent, Refusal> {
        self.spend_as(Minter::Unnamed, token, request, now_ms)
    }

    /// [`Tokens::spend`], by `minter`: a token another minter minted is
    /// refused as another request ([`Refusal::Mismatch`]), and burnt.
    pub fn spend_as(
        &mut self,
        minter: Minter,
        token: &str,
        request: &Request<'_>,
        now_ms: u64,
    ) -> Result<Spent, Refusal> {
        self.spend_with(minter, token, now_ms, |kind| {
            (kind == request.kind).then_some(*request)
        })
    }

    /// Spends `token` on the request `request_for` makes for the kind it
    /// was minted for, burning it first: for a caller that presents a token
    /// without naming its kind, where more than one kind binds the same
    /// request (`sign.transaction`'s `wallet-send` and `executor-send`).
    /// `None` from `request_for` is a kind this request can't be, refused
    /// as [`Refusal::Mismatch`].
    pub fn spend_with<'a>(
        &mut self,
        minter: Minter,
        token: &str,
        now_ms: u64,
        request_for: impl FnOnce(Kind) -> Option<Request<'a>>,
    ) -> Result<Spent, Refusal> {
        if token.is_empty() {
            return Err(Refusal::NoToken);
        }
        let entry = self
            .presented(token)
            .map(|index| self.entries.remove(index))
            .ok_or(Refusal::UnknownToken)?;
        if entry.expires_at_ms <= now_ms {
            return Err(Refusal::Expired);
        }
        if entry.minter != minter {
            return Err(Refusal::Mismatch);
        }
        let request = request_for(entry.kind).ok_or(Refusal::Mismatch)?;
        let request = &request;
        // A site's token is never spent as a wallet's, nor a wallet's as a
        // site's (a `safe-send` is either).
        let scope = if request.page.is_some() {
            Scope::Page
        } else {
            Scope::Wallet
        };
        if entry.scope != scope {
            return Err(Refusal::Mismatch);
        }
        let binding = bind(request, &self.limits).map_err(Refusal::Invalid)?;
        if entry.kind != binding.kind() || !constant_time_eq(&entry.digest, binding.digest()) {
            return Err(Refusal::Mismatch);
        }
        Ok(Spent {
            kind: entry.kind,
            typed_data: binding.into_typed_data(),
            remember: entry.remember,
        })
    }

    /// Burns `token` without spending it: for a call refused before it named
    /// a request to check the token against (the reference's
    /// `discardConfirmation`).
    pub fn discard(&mut self, token: &str) {
        if let Some(index) = self.presented(token) {
            self.entries.remove(index);
        }
    }

    /// The outstanding entry for a presented token's text. The text is
    /// decoded into a buffer that is wiped when this returns, matched or not.
    /// The sender an outstanding `intent-replace` token binds, without
    /// spending it: `sign.transaction` names the intent, not its sender,
    /// which is main's word at minting (design 0012, Tokens). The spend
    /// that follows binds the request with it, so every other fact is
    /// compared.
    pub fn intent_sender(&self, token: &str) -> Option<&str> {
        let entry = &self.entries[self.presented(token)?];
        match entry.kind {
            Kind::IntentReplace => entry.sender.as_deref(),
            _ => None,
        }
    }

    /// Binds `signer`, the address of the account the minter showed for
    /// it, to the outstanding token `token` (design 0013, "The expected
    /// signer"): whatever spends it signs or pays as that address, or not
    /// at all, which the spender checks ([`Tokens::signer`]). The binding
    /// isn't part of the request's digest, so it changes no spend's
    /// comparison. Whether `token` was outstanding.
    pub fn bind_signer(&mut self, token: &Token, signer: [u8; 20]) -> bool {
        match self.position(&token.0) {
            Some(index) => {
                self.entries[index].signer = Some(signer);
                true
            }
            None => false,
        }
    }

    /// When an outstanding token dies, on the vault's clock, without
    /// spending it: a caller that holds one while it waits ends the wait
    /// then (design 0025, "Clocks"). None for a token that isn't
    /// outstanding.
    pub fn expires_at(&self, token: &str) -> Option<u64> {
        Some(self.entries[self.presented(token)?].expires_at_ms)
    }

    /// The signer an outstanding token binds ([`Tokens::bind_signer`]),
    /// without spending it: the spender compares it with the account it
    /// would sign or pay as before the spend.
    pub fn signer(&self, token: &str) -> Option<[u8; 20]> {
        self.entries[self.presented(token)?].signer
    }

    /// Binds `key`, the operation the minter made the outstanding token
    /// `token` for (freedom-core design 0025, "A Safe's executor": a Safe
    /// step's execution or deployment), so that whatever spends it journals
    /// its payment under that intent key, which no caller names, and knows
    /// whether it is a site's. Like the signer, it isn't part of the
    /// request's digest. Whether `token` was outstanding.
    pub fn bind_key(&mut self, token: &Token, key: Keyed) -> bool {
        match self.position(&token.0) {
            Some(index) => {
                self.entries[index].key = Some(key);
                true
            }
            None => false,
        }
    }

    /// The kind of an outstanding token, and the operation it binds
    /// ([`Tokens::bind_key`]), without spending it: the spender reads the
    /// key it journals under before the spend, which compares everything
    /// else. None for a token that isn't outstanding.
    pub fn keyed(&self, token: &str) -> Option<(Kind, Option<&Keyed>)> {
        let entry = &self.entries[self.presented(token)?];
        Some((entry.kind, entry.key.as_ref()))
    }

    fn presented(&self, token: &str) -> Option<usize> {
        let mut bytes = Zeroizing::new([0u8; 32]);
        if !lower_hex_32(token, &mut bytes) {
            return None;
        }
        self.position(&bytes)
    }

    /// The outstanding entry for `token`, compared against every one.
    fn position(&self, token: &[u8; 32]) -> Option<usize> {
        let mut found = None;
        for (index, entry) in self.entries.iter().enumerate() {
            if constant_time_eq(&entry.token, token) && found.is_none() {
                found = Some(index);
            }
        }
        found
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

    use serde_json::{Value, json};

    use super::*;
    use crate::bind::{Handle, MAX_CLOSE_HASHES, Page};

    const LIMITS: Limits = Limits {
        max_view_len: 1 << 20,
    };

    /// Each fill is the next counter value spread over the bytes, or a
    /// failure once `fail` is set.
    struct TestRng {
        next: u64,
        fail: bool,
    }

    #[derive(Debug)]
    struct TestRngError;

    impl std::fmt::Display for TestRngError {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str("test rng")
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
            let counter = self.next.to_le_bytes();
            for (index, byte) in dst.iter_mut().enumerate() {
                *byte = counter[index % 8] ^ (index as u8);
            }
            self.next += 1;
            Ok(())
        }
    }

    impl rand_core::TryCryptoRng for TestRng {}

    fn rng() -> TestRng {
        TestRng {
            next: 0,
            fail: false,
        }
    }

    fn tx() -> Value {
        json!({
            "type": 2,
            "chain_id": "100",
            "gas_limit": "21000",
            "to": "0x833589fcd6edb6e08f4c7c32d4f71b54bda02913",
            "value": "1000",
            "data": "0x",
            "max_fee_per_gas": "2000000000",
            "max_priority_fee_per_gas": "1000000000",
        })
    }

    fn page() -> Page {
        Page {
            origin: "https://app.example".into(),
            frame: 1,
            navigation: 1,
            handle: Handle::from_bytes([0xa1; 32]),
        }
    }

    const ACCOUNT: Value = Value::Null;

    fn request<'a>(
        kind: Kind,
        account: &'a Value,
        payload: &'a Value,
        page: Option<&'a Page>,
    ) -> Request<'a> {
        Request {
            kind,
            account: Some(account),
            payload,
            page,
        }
    }

    #[test]
    fn a_fixed_rng_gives_a_fixed_token() {
        let payload = json!({ "tx": tx() });
        let account = json!(0);
        let send = request(Kind::WalletSend, &account, &payload, None);
        let text = |store: &mut Tokens| store.issue(&send, 0, &mut rng()).unwrap().token.to_text();
        let first = text(&mut Tokens::new(LIMITS));
        assert_eq!(*first, *text(&mut Tokens::new(LIMITS)));
        // The RNG's first 32 bytes, in lowercase hex.
        let expected: String = (0..32u8).map(|i| format!("{i:02x}")).collect();
        assert_eq!(*first, expected);
    }

    /// A bound signer is read without spending the token, only while it is
    /// outstanding, and changes nothing a spend compares.
    #[test]
    fn a_bound_signer_is_read_and_spent_with_the_token() {
        let payload = json!({ "tx": tx() });
        let account = json!(0);
        let send = request(Kind::ExecutorSend, &account, &payload, None);
        let mut store = Tokens::new(LIMITS);
        let mut source = rng();
        let bound = store.issue(&send, 0, &mut source).unwrap();
        let plain = store.issue(&send, 0, &mut source).unwrap();
        assert!(store.bind_signer(&bound.token, [0x11; 20]));
        let (bound, plain) = (bound.token.to_text(), plain.token.to_text());
        assert_eq!(store.signer(&bound), Some([0x11; 20]));
        assert_eq!(store.signer(&bound), Some([0x11; 20]));
        assert_eq!(store.signer(&plain), None);
        assert_eq!(store.signer("00"), None);
        assert!(store.spend(&bound, &send, 0).is_ok());
        assert_eq!(store.signer(&bound), None);
        assert!(store.spend(&plain, &send, 0).is_ok());
        // A token no longer outstanding binds nothing.
        let gone = store.issue(&send, 0, &mut source).unwrap();
        store.discard(&gone.token.to_text());
        assert!(!store.bind_signer(&gone.token, [0x22; 20]));
    }

    /// A bound intent key is read with the token's kind, without spending
    /// it, only while it is outstanding, and changes nothing a spend
    /// compares.
    #[test]
    fn a_bound_key_is_read_and_spent_with_the_token() {
        let payload = json!({ "tx": tx() });
        let account = json!(0);
        let send = request(Kind::ExecutorSend, &account, &payload, None);
        let mut store = Tokens::new(LIMITS);
        let mut source = rng();
        let keyed = store.issue(&send, 0, &mut source).unwrap();
        let plain = store.issue(&send, 0, &mut source).unwrap();
        let bound = Keyed {
            key: "safe-exec:100:0x5a".to_owned(),
            source: Source::Site,
            site: Some("https://app.example".to_owned()),
        };
        assert!(store.bind_key(&keyed.token, bound.clone()));
        let (keyed, plain) = (keyed.token.to_text(), plain.token.to_text());
        let kind = Kind::ExecutorSend;
        assert_eq!(store.keyed(&keyed), Some((kind, Some(&bound))));
        assert_eq!(store.keyed(&keyed), Some((kind, Some(&bound))));
        assert_eq!(store.keyed(&plain), Some((kind, None)));
        assert_eq!(store.keyed("00"), None);
        assert!(store.spend(&keyed, &send, 0).is_ok());
        assert_eq!(store.keyed(&keyed), None);
        assert!(store.spend(&plain, &send, 0).is_ok());
        let gone = store.issue(&send, 0, &mut source).unwrap();
        store.discard(&gone.token.to_text());
        assert!(!store.bind_key(&gone.token, bound));
    }

    /// An `intent-discard` binds what an `intent-close` binds, and its own
    /// kind (design 0025, Q32): the same facts but the kind, the same
    /// refusals, no account, no page. Neither token is spent as the other,
    /// and each is burnt by the other's presentation.
    #[test]
    fn an_intent_discard_binds_as_an_intent_close() {
        let payload = json!({
            "intent_id": "7b0c6c1e-0c62-4a6e-9a49-0d6a3f6d1a07",
            "chain_id": "100",
            "sender": "0x".to_owned() + &"AB".repeat(20),
            "nonce": "7",
            "hashes": ["0x".to_owned() + &"a1".repeat(32), "0x".to_owned() + &"b2".repeat(32)],
        });
        let discard = request(Kind::IntentDiscard, &ACCOUNT, &payload, None);
        let close = request(Kind::IntentClose, &ACCOUNT, &payload, None);
        let (discarding, closing) = (
            bind(&discard, &LIMITS).unwrap(),
            bind(&close, &LIMITS).unwrap(),
        );
        assert_eq!(
            discarding.facts(),
            closing
                .facts()
                .replace(r#""kind":"intent-close""#, r#""kind":"intent-discard""#)
        );
        assert_ne!(discarding.digest(), closing.digest());
        assert_eq!(discarding.scope(), Scope::Wallet);
        let mut store = Tokens::new(LIMITS);
        let mut source = rng();
        for (minted, presented) in [(&discard, &close), (&close, &discard)] {
            let token = store.issue(minted, 0, &mut source).unwrap().token.to_text();
            assert_eq!(
                store.spend(&token, presented, 0).unwrap_err(),
                Refusal::Mismatch
            );
            assert_eq!(
                store.spend(&token, minted, 0).unwrap_err(),
                Refusal::UnknownToken
            );
        }
        let token = store
            .issue(&discard, 0, &mut source)
            .unwrap()
            .token
            .to_text();
        assert_eq!(
            store.spend(&token, &discard, 0).unwrap().kind,
            Kind::IntentDiscard
        );
        // What a closing's binding refuses, a discard's refuses: an account,
        // a page, no hashes, too many.
        let account = json!(0);
        let page = page();
        let refused = [
            request(Kind::IntentDiscard, &account, &payload, None),
            request(Kind::IntentDiscard, &ACCOUNT, &payload, Some(&page)),
        ];
        for asked in refused {
            assert!(store.issue(&asked, 0, &mut source).is_err());
        }
        for hashes in [
            json!([]),
            json!(vec![payload["hashes"][0].clone(); MAX_CLOSE_HASHES + 1]),
        ] {
            let mut payload = payload.clone();
            payload["hashes"] = hashes;
            for kind in [Kind::IntentClose, Kind::IntentDiscard] {
                let asked = request(kind, &ACCOUNT, &payload, None);
                assert!(store.issue(&asked, 0, &mut source).is_err(), "{kind:?}");
            }
        }
        assert_eq!(store.outstanding(), 0);
    }

    /// A token is spent only by the caller kind that minted it, and burnt
    /// when another presents it.
    #[test]
    fn a_token_is_spent_only_by_its_minter() {
        let payload = json!({ "tx": tx() });
        let account = json!(0);
        let send = request(Kind::WalletSend, &account, &payload, None);
        let mut store = Tokens::new(LIMITS);
        let mut source = rng();
        let chrome = store
            .issue_as(Minter::Chrome, &send, 0, &mut source)
            .unwrap();
        let text = chrome.token.to_text();
        assert_eq!(
            store.spend_as(Minter::Shell, &text, &send, 0).unwrap_err(),
            Refusal::Mismatch
        );
        assert_eq!(
            store.spend_as(Minter::Chrome, &text, &send, 0).unwrap_err(),
            Refusal::UnknownToken
        );
        let chrome = store
            .issue_as(Minter::Chrome, &send, 0, &mut source)
            .unwrap();
        assert!(
            store
                .spend_as(Minter::Chrome, &chrome.token.to_text(), &send, 0)
                .is_ok()
        );
        // An unnamed minter's token is no named caller's.
        let unnamed = store.issue(&send, 0, &mut source).unwrap();
        assert_eq!(
            store
                .spend_as(Minter::Shell, &unnamed.token.to_text(), &send, 0)
                .unwrap_err(),
            Refusal::Mismatch
        );
    }

    /// `spend_with` spends a token as the kind it was minted for, when the
    /// caller can make that kind's request, and burns it otherwise.
    #[test]
    fn spend_with_takes_the_minted_kind() {
        let payload = json!({ "tx": tx() });
        let account = json!(0);
        let executor = request(Kind::ExecutorSend, &account, &payload, None);
        let mut store = Tokens::new(LIMITS);
        let mut source = rng();
        let either = |kind: Kind| {
            matches!(kind, Kind::WalletSend | Kind::ExecutorSend)
                .then(|| request(kind, &account, &payload, None))
        };
        let issued = store
            .issue_as(Minter::Shell, &executor, 0, &mut source)
            .unwrap();
        let spent = store
            .spend_with(Minter::Shell, &issued.token.to_text(), 0, either)
            .unwrap();
        assert_eq!(spent.kind, Kind::ExecutorSend);
        let issued = store
            .issue_as(Minter::Shell, &executor, 0, &mut source)
            .unwrap();
        let text = issued.token.to_text();
        assert_eq!(
            store
                .spend_with(Minter::Shell, &text, 0, |_| None)
                .unwrap_err(),
            Refusal::Mismatch
        );
        assert_eq!(
            store
                .spend_with(Minter::Shell, &text, 0, either)
                .unwrap_err(),
            Refusal::UnknownToken
        );
    }

    #[test]
    fn a_failed_rng_mints_nothing_and_drops_nothing() {
        let payload = json!({ "tx": tx() });
        let account = json!(0);
        let send = request(Kind::WalletSend, &account, &payload, None);
        let mut store = Tokens::new(LIMITS);
        let mut source = rng();
        let oldest = store.issue(&send, 0, &mut source).unwrap();
        for _ in 1..MAX_OUTSTANDING {
            store.issue(&send, 0, &mut source).unwrap();
        }
        source.fail = true;
        assert_eq!(
            store.issue(&send, 0, &mut source).unwrap_err(),
            Error::Randomness
        );
        assert_eq!(store.outstanding(), MAX_OUTSTANDING);
        assert!(store.spend(&oldest.token.to_text(), &send, 0).is_ok());
    }

    #[test]
    fn tokens_are_never_in_debug_output() {
        let payload = json!({ "tx": tx() });
        let account = json!(0);
        let send = request(Kind::WalletSend, &account, &payload, None);
        let mut store = Tokens::new(LIMITS);
        let issued = store.issue(&send, 0, &mut rng()).unwrap();
        let text = issued.token.to_text();
        for debug in [
            format!("{issued:?}"),
            format!("{store:?}"),
            format!("{:?}", issued.token),
        ] {
            assert!(!debug.contains(text.as_str()), "{debug}");
            assert!(!debug.contains("0001020304"), "{debug}");
        }
    }

    #[test]
    fn two_minutes_of_the_injected_clock() {
        let payload = json!({ "tx": tx() });
        let account = json!(0);
        let send = request(Kind::WalletSend, &account, &payload, None);
        let mut store = Tokens::new(LIMITS);
        let mut source = rng();
        let start = 5_000;
        let valid = store.issue(&send, start, &mut source).unwrap();
        let expired = store.issue(&send, start, &mut source).unwrap();
        assert_eq!(valid.expires_at_ms, start + 120_000);
        // Read without spending: outstanding tokens only.
        assert_eq!(
            store.expires_at(&valid.token.to_text()),
            Some(start + 120_000)
        );
        assert_eq!(store.expires_at("not a token"), None);
        assert!(
            store
                .spend(&valid.token.to_text(), &send, start + 119_999)
                .is_ok()
        );
        assert_eq!(store.expires_at(&valid.token.to_text()), None);
        assert_eq!(
            store
                .spend(&expired.token.to_text(), &send, start + 120_000)
                .unwrap_err(),
            Refusal::Expired
        );
        // Burnt: refused even at a time it would have been valid.
        assert_eq!(
            store
                .spend(&expired.token.to_text(), &send, start)
                .unwrap_err(),
            Refusal::UnknownToken
        );
    }

    #[test]
    fn a_token_is_its_lowercase_text() {
        let payload = json!({ "tx": tx() });
        let account = json!(0);
        let send = request(Kind::WalletSend, &account, &payload, None);
        let mut store = Tokens::new(LIMITS);
        let issued = store.issue(&send, 0, &mut rng()).unwrap();
        let text = issued.token.to_text();
        // As the reference's map: another spelling is another (unknown)
        // token, and burns nothing.
        for other in [
            text.to_uppercase(),
            format!("0x{}", text.as_str()),
            text[..63].to_owned(),
        ] {
            assert_eq!(
                store.spend(&other, &send, 0).unwrap_err(),
                Refusal::UnknownToken
            );
        }
        store.discard(&text.to_uppercase());
        assert_eq!(store.outstanding(), 1);
        assert_eq!(store.spend("", &send, 0).unwrap_err(), Refusal::NoToken);
        assert!(store.spend(&text, &send, 0).is_ok());
    }

    #[test]
    fn a_page_kind_needs_its_page_and_a_wallet_kind_names_none() {
        let page = page();
        let account = json!(0);
        let payload = json!({ "tx": tx() });
        let mut store = Tokens::new(LIMITS);
        let mut source = rng();
        assert_eq!(
            store
                .issue(
                    &request(Kind::DappSend, &account, &payload, None),
                    0,
                    &mut source
                )
                .unwrap_err(),
            Error::PageRequired("dapp-send")
        );
        assert_eq!(
            store
                .issue(
                    &request(Kind::WalletSend, &account, &payload, Some(&page)),
                    0,
                    &mut source
                )
                .unwrap_err(),
            Error::PageForbidden("wallet-send")
        );
        let message = json!({ "message": "0x68656c6c6f" });
        assert_eq!(
            store
                .issue(
                    &request(Kind::SignMessage, &account, &message, None),
                    0,
                    &mut source
                )
                .unwrap_err(),
            Error::PageRequired("sign-message")
        );
        let empty_origin = Page {
            origin: String::new(),
            ..page.clone()
        };
        assert!(
            store
                .issue(
                    &request(Kind::SignMessage, &account, &message, Some(&empty_origin)),
                    0,
                    &mut source
                )
                .is_err()
        );
        assert_eq!(store.outstanding(), 0);
        // The intent kinds bind the sender, not an account.
        let resend = json!({
            "intent_id": "7b0c6c1e-0c62-4a6e-9a49-0d6a3f6d1a07",
            "chain_id": "100",
            "sender": "0x".to_owned() + &"ab".repeat(20),
            "nonce": "7",
            "hash": "0x".to_owned() + &"a1".repeat(32),
        });
        assert!(
            store
                .issue(
                    &request(Kind::IntentResend, &ACCOUNT, &resend, None),
                    0,
                    &mut source
                )
                .is_ok()
        );
        assert!(
            store
                .issue(
                    &request(Kind::IntentResend, &account, &resend, None),
                    0,
                    &mut source
                )
                .is_err()
        );
    }

    /// A page kind is refused for another origin, frame, navigation and
    /// handle; a site's `safe-send` refused as a wallet one, and a wallet's
    /// as a site's.
    #[test]
    fn a_page_token_is_for_its_page() {
        let account = json!(7);
        let safe_send = json!({
            "safe": "0x".to_owned() + &"5a".repeat(20),
            "chain_id": "100",
            "tx": { "to": "0x".to_owned() + &"33".repeat(20), "value": "5", "data": "0x" },
        });
        let page = page();
        let others = [
            Page {
                origin: "https://other.example".into(),
                ..page.clone()
            },
            Page {
                frame: 2,
                ..page.clone()
            },
            Page {
                navigation: 2,
                ..page.clone()
            },
            Page {
                handle: Handle::from_bytes([0xb2; 32]),
                ..page.clone()
            },
        ];
        let mut source = rng();
        for other in &others {
            let mut store = Tokens::new(LIMITS);
            let minted = store
                .issue(
                    &request(Kind::SafeSend, &account, &safe_send, Some(&page)),
                    0,
                    &mut source,
                )
                .unwrap();
            let refused = store.spend(
                &minted.token.to_text(),
                &request(Kind::SafeSend, &account, &safe_send, Some(other)),
                0,
            );
            assert_eq!(refused.unwrap_err(), Refusal::Mismatch, "{other:?}");
            assert_eq!(store.outstanding(), 0);
        }
        let mut store = Tokens::new(LIMITS);
        let site = store
            .issue(
                &request(Kind::SafeSend, &account, &safe_send, Some(&page)),
                0,
                &mut source,
            )
            .unwrap();
        let wallet = store
            .issue(
                &request(Kind::SafeSend, &account, &safe_send, None),
                0,
                &mut source,
            )
            .unwrap();
        assert_eq!(
            store
                .spend(
                    &site.token.to_text(),
                    &request(Kind::SafeSend, &account, &safe_send, None),
                    0
                )
                .unwrap_err(),
            Refusal::Mismatch
        );
        assert_eq!(
            store
                .spend(
                    &wallet.token.to_text(),
                    &request(Kind::SafeSend, &account, &safe_send, Some(&page)),
                    0
                )
                .unwrap_err(),
            Refusal::Mismatch
        );
        // The Safe's address is bound beside its index.
        let mut other_safe = safe_send.clone();
        other_safe["safe"] = json!("0x".to_owned() + &"5b".repeat(20));
        let minted = store
            .issue(
                &request(Kind::SafeSend, &account, &safe_send, None),
                0,
                &mut source,
            )
            .unwrap();
        assert_eq!(
            store
                .spend(
                    &minted.token.to_text(),
                    &request(Kind::SafeSend, &account, &other_safe, None),
                    0
                )
                .unwrap_err(),
            Refusal::Mismatch
        );
    }

    /// Design 0016's `safe-send` (D6), `{ safe, chain_id, safe_tx,
    /// safe_tx_hash }`: the SafeTx the core built, as `safe.prepare`
    /// answers it, is bound whole. A token minted for it is refused for the
    /// SafeTx with any one of its ten fields changed, for another Safe and
    /// another chain (each with its own hash, or the minted one), and for
    /// another hash. A field Freedom never builds gets no binding at all.
    #[test]
    fn a_built_safe_send_binds_all_ten_fields_and_the_address() {
        use fc_evm::U256;
        let account = json!(1_000_001);
        let safe = [0x5a; 20];
        let tx = fc_safe::SafeTx::new([0x33; 20], U256::from_u64(5), vec![0xab, 0xcd], 7).unwrap();
        // The payload for `fields` on `safe` and `chain`, with the hash of
        // those fields where they read (`own`), or `hash`.
        let payload = |safe: &[u8; 20], chain: u64, fields: &Value, hash: Option<[u8; 32]>| {
            let hash = hash.unwrap_or_else(|| {
                let tx = fc_safe::SafeTx::from_fields(fields).unwrap();
                fc_safe::safe_tx_hash(
                    chain,
                    safe,
                    tx.to(),
                    tx.value(),
                    tx.data(),
                    &U256::from_u64(tx.nonce()),
                )
                .unwrap()
            });
            json!({
                "safe": fc_evm::checksum_address(safe),
                "chain_id": chain.to_string(),
                "safe_tx": fields,
                "safe_tx_hash": fc_evm::to_hex(&hash),
            })
        };
        let minted_hash = tx.hash(&safe).unwrap();
        let confirmed = payload(&safe, 100, &tx.fields(), None);
        assert_eq!(confirmed["safe_tx_hash"], fc_evm::to_hex(&minted_hash));
        let mut source = rng();
        let mint = |store: &mut Tokens, source: &mut TestRng| {
            store
                .issue(
                    &request(Kind::SafeSend, &account, &confirmed, None),
                    0,
                    source,
                )
                .unwrap()
                .token
                .to_text()
        };
        // The confirmed SafeTx spends it, its texts in any form.
        let mut store = Tokens::new(LIMITS);
        let token = mint(&mut store, &mut source);
        let mut same = confirmed.clone();
        same["chain_id"] = json!("0x64");
        same["safe"] = json!(fc_evm::to_hex(&safe));
        same["safe_tx"]["nonce"] = json!("7");
        same["safe_tx"]["value"] = json!("0x5");
        same["safe_tx_hash"] = json!(
            fc_evm::to_hex(&minted_hash)
                .to_uppercase()
                .replace("0X", "0x")
        );
        let spent = store
            .spend(&token, &request(Kind::SafeSend, &account, &same, None), 0)
            .unwrap();
        assert_eq!(spent.kind, Kind::SafeSend);
        // The four fields Freedom varies, each changed with its own hash, or
        // with the minted one.
        let other = "0x3434343434343434343434343434343434343434";
        for (name, value) in [
            ("to", json!(other)),
            ("value", json!("6")),
            ("data", json!("0xabce")),
            ("nonce", json!(8)),
        ] {
            let mut fields = tx.fields();
            fields[name] = value.clone();
            for hash in [None, Some(minted_hash)] {
                let token = mint(&mut store, &mut source);
                let changed = payload(&safe, 100, &fields, hash);
                let refused = store
                    .spend(
                        &token,
                        &request(Kind::SafeSend, &account, &changed, None),
                        0,
                    )
                    .unwrap_err();
                match hash {
                    None => assert_eq!(refused, Refusal::Mismatch, "{name} {value}"),
                    Some(_) => assert!(matches!(refused, Refusal::Invalid(_)), "{name}"),
                }
                assert_eq!(store.outstanding(), 0, "burnt: {name}");
            }
        }
        // The six Freedom fixes: a SafeTx with any other is never bound.
        for (name, value) in [
            ("operation", json!(1)),
            ("safeTxGas", json!("1")),
            ("baseGas", json!("1")),
            ("gasPrice", json!("1")),
            ("gasToken", json!(other)),
            ("refundReceiver", json!(other)),
        ] {
            let mut fields = tx.fields();
            fields[name] = value.clone();
            let changed = payload(&safe, 100, &fields, Some(minted_hash));
            let token = mint(&mut store, &mut source);
            let refused = store
                .spend(
                    &token,
                    &request(Kind::SafeSend, &account, &changed, None),
                    0,
                )
                .unwrap_err();
            assert!(matches!(refused, Refusal::Invalid(_)), "{name}");
            assert!(
                store
                    .issue(
                        &request(Kind::SafeSend, &account, &changed, None),
                        0,
                        &mut source
                    )
                    .is_err(),
                "{name}"
            );
        }
        // Another Safe, another chain: each with its own hash, or the minted.
        for (at, chain) in [([0x5b; 20], 100), (safe, 1)] {
            for hash in [None, Some(minted_hash)] {
                let token = mint(&mut store, &mut source);
                let changed = payload(&at, chain, &tx.fields(), hash);
                let refused = store
                    .spend(
                        &token,
                        &request(Kind::SafeSend, &account, &changed, None),
                        0,
                    )
                    .unwrap_err();
                match hash {
                    None => assert_eq!(refused, Refusal::Mismatch, "{chain}"),
                    Some(_) => assert!(matches!(refused, Refusal::Invalid(_)), "{chain}"),
                }
            }
        }
        // Another hash, and none: no binding.
        let mut wrong = confirmed.clone();
        wrong["safe_tx_hash"] = json!(fc_evm::to_hex(&[0x11; 32]));
        assert!(
            store
                .issue(
                    &request(Kind::SafeSend, &account, &wrong, None),
                    0,
                    &mut source
                )
                .is_err()
        );
        let mut missing = confirmed.clone();
        missing
            .as_object_mut()
            .unwrap()
            .shift_remove("safe_tx_hash");
        assert!(
            store
                .issue(
                    &request(Kind::SafeSend, &account, &missing, None),
                    0,
                    &mut source
                )
                .is_err()
        );
        // Neither form is spent as the other: APR-4's for the same call.
        let legacy = json!({
            "safe": fc_evm::to_hex(&safe),
            "chain_id": "100",
            "tx": { "to": fc_evm::to_hex(tx.to()), "value": "5", "data": "0xabcd" },
        });
        let token = mint(&mut store, &mut source);
        assert_eq!(
            store
                .spend(&token, &request(Kind::SafeSend, &account, &legacy, None), 0)
                .unwrap_err(),
            Refusal::Mismatch
        );
        let token = store
            .issue(
                &request(Kind::SafeSend, &account, &legacy, None),
                0,
                &mut source,
            )
            .unwrap()
            .token
            .to_text();
        assert_eq!(
            store
                .spend(
                    &token,
                    &request(Kind::SafeSend, &account, &confirmed, None),
                    0
                )
                .unwrap_err(),
            Refusal::Mismatch
        );
        // Both members at once are neither form.
        let mut both = confirmed.clone();
        both["tx"] = legacy["tx"].clone();
        assert!(
            store
                .issue(
                    &request(Kind::SafeSend, &account, &both, None),
                    0,
                    &mut source
                )
                .is_err()
        );
        assert!(crate::is_built_safe_send(&confirmed));
        assert!(!crate::is_built_safe_send(&legacy));
    }

    #[test]
    fn the_nonce_is_bound_only_by_a_replacement() {
        let account = json!(0);
        let confirmed = json!({ "tx": tx() });
        let mut with_nonce = tx();
        with_nonce["nonce"] = json!("41");
        let signed = json!({ "tx": with_nonce });
        let mut store = Tokens::new(LIMITS);
        let mut source = rng();
        // Main chooses the nonce after the confirmation.
        let minted = store
            .issue(
                &request(Kind::WalletSend, &account, &confirmed, None),
                0,
                &mut source,
            )
            .unwrap();
        assert!(
            store
                .spend(
                    &minted.token.to_text(),
                    &request(Kind::WalletSend, &account, &signed, None),
                    0
                )
                .is_ok()
        );
        // A malformed nonce is refused, bound or not.
        let mut bad = tx();
        bad["nonce"] = json!("0x");
        assert!(
            store
                .issue(
                    &request(Kind::WalletSend, &account, &json!({ "tx": bad }), None),
                    0,
                    &mut source
                )
                .is_err()
        );
        let replace = |nonce: &str| {
            let mut tx = tx();
            tx["nonce"] = json!(nonce);
            json!({
                "intent_id": "7b0c6c1e-0c62-4a6e-9a49-0d6a3f6d1a07",
                "sender": "0x".to_owned() + &"ab".repeat(20),
                "tx": tx,
            })
        };
        let (seven, eight) = (replace("7"), replace("8"));
        let minted = store
            .issue(
                &request(Kind::IntentReplace, &ACCOUNT, &seven, None),
                0,
                &mut source,
            )
            .unwrap();
        assert_eq!(
            store
                .spend(
                    &minted.token.to_text(),
                    &request(Kind::IntentReplace, &ACCOUNT, &eight, None),
                    0
                )
                .unwrap_err(),
            Refusal::Mismatch
        );
        assert!(
            store
                .issue(
                    &request(
                        Kind::IntentReplace,
                        &ACCOUNT,
                        &json!({
                            "intent_id": "7b0c6c1e-0c62-4a6e-9a49-0d6a3f6d1a07",
                            "sender": "0x".to_owned() + &"ab".repeat(20),
                            "tx": tx(),
                        }),
                        None
                    ),
                    0,
                    &mut source
                )
                .is_err()
        );
    }

    fn mail() -> Value {
        json!({
            "domain": { "name": "Ether Mail", "version": "1", "chainId": 1 },
            "types": { "Mail": [{ "name": "contents", "type": "string" }] },
            "message": { "contents": "Hello" },
        })
    }

    #[test]
    fn typed_data_binds_its_chain_by_value_and_refuses_a_view_too_long() {
        let account = json!(0);
        let page = page();
        let one = |chain: &str| json!({ "typed_data": mail(), "primary_type": "Mail", "chain_id": chain });
        let (decimal, hex, other) = (one("1"), one("0x1"), one("2"));
        let mut store = Tokens::new(LIMITS);
        let mut source = rng();
        let minted = store
            .issue(
                &request(Kind::SignTypedData, &account, &decimal, Some(&page)),
                0,
                &mut source,
            )
            .unwrap();
        let typed = minted.typed_data.clone().unwrap();
        assert!(typed.view.contains(r#""chain":"match""#), "{}", typed.view);
        let spent = store
            .spend(
                &minted.token.to_text(),
                &request(Kind::SignTypedData, &account, &hex, Some(&page)),
                0,
            )
            .unwrap();
        assert_eq!(spent.typed_data, Some(typed.clone()));
        // Another chain: the same hash, another view.
        let minted = store
            .issue(
                &request(Kind::SignTypedData, &account, &decimal, Some(&page)),
                0,
                &mut source,
            )
            .unwrap();
        assert_eq!(
            store
                .spend(
                    &minted.token.to_text(),
                    &request(Kind::SignTypedData, &account, &other, Some(&page)),
                    0
                )
                .unwrap_err(),
            Refusal::Mismatch
        );
        // A view the core couldn't reply with gets no token.
        let mut short = Tokens::new(Limits {
            max_view_len: typed.view.len() - 1,
        });
        assert!(
            short
                .issue(
                    &request(Kind::SignTypedData, &account, &decimal, Some(&page)),
                    0,
                    &mut source
                )
                .is_err()
        );
        let mut exact = Tokens::new(Limits {
            max_view_len: typed.view.len(),
        });
        assert!(
            exact
                .issue(
                    &request(Kind::SignTypedData, &account, &decimal, Some(&page)),
                    0,
                    &mut source
                )
                .is_ok()
        );
    }

    /// A presented token is decoded into the caller's buffer, which
    /// `presented` holds in a `Zeroizing` and so wipes on return: the decoder
    /// returns no copy, and writes nothing for text that isn't a token.
    #[test]
    fn a_presented_token_is_decoded_in_place() {
        let mut buffer = Zeroizing::new([0x55u8; 32]);
        for bad in [
            "",
            "AB",
            &"0a".repeat(31),
            &"0A".repeat(32),
            &format!("0x{}", "0a".repeat(31)),
        ] {
            assert!(!lower_hex_32(bad, &mut buffer), "{bad}");
            assert_eq!(*buffer, [0x55; 32]);
        }
        let text: String = (0..32u8).map(|i| format!("{i:02x}")).collect();
        assert!(lower_hex_32(&text, &mut buffer));
        assert_eq!(*buffer, core::array::from_fn::<u8, 32, _>(|i| i as u8));
    }

    /// A `dapp-send` keeps its "Always allow" beside its digest, and a spend
    /// that names no flag (`sign.transaction`'s) reads it from the token.
    #[test]
    fn a_dapp_send_keeps_its_flag() {
        let account = json!(0);
        let page = page();
        let mut store = Tokens::new(LIMITS);
        let mut source = rng();
        let spent_payload = json!({ "tx": tx() });
        for remember in [true, false] {
            let minted_payload = json!({ "tx": tx(), "remember": remember });
            let minted = store
                .issue(
                    &request(Kind::DappSend, &account, &minted_payload, Some(&page)),
                    0,
                    &mut source,
                )
                .unwrap();
            let spent = store
                .spend(
                    &minted.token.to_text(),
                    &request(Kind::DappSend, &account, &spent_payload, Some(&page)),
                    0,
                )
                .unwrap();
            assert_eq!(spent.remember, remember);
        }
        let bad = json!({ "tx": tx(), "remember": "yes" });
        assert!(
            store
                .issue(
                    &request(Kind::DappSend, &account, &bad, Some(&page)),
                    0,
                    &mut source
                )
                .is_err()
        );
    }

    /// An `intent-replace` may bind the account that signs it again, which
    /// a spend for another account then mismatches; its sender is read back
    /// without spending it.
    #[test]
    fn an_intent_replace_binds_its_account() {
        let mut replacement = tx();
        replacement["nonce"] = json!("7");
        let payload = json!({
            "intent_id": "7b0c6c1e-0c62-4a6e-9a49-0d6a3f6d1a07",
            "sender": "0x".to_owned() + &"AB".repeat(20),
            "tx": replacement,
        });
        let (zero, one) = (json!(0), json!(1));
        let mut store = Tokens::new(LIMITS);
        let mut source = rng();
        let minted = store
            .issue(
                &request(Kind::IntentReplace, &zero, &payload, None),
                0,
                &mut source,
            )
            .unwrap();
        let token = minted.token.to_text();
        let lower = "0x".to_owned() + &"ab".repeat(20);
        assert_eq!(store.intent_sender(&token), Some(lower.as_str()));
        assert_eq!(
            store
                .spend(
                    &token,
                    &request(Kind::IntentReplace, &one, &payload, None),
                    0
                )
                .unwrap_err(),
            Refusal::Mismatch
        );
        assert_eq!(store.intent_sender(&token), None);
        let minted = store
            .issue(
                &request(Kind::IntentReplace, &zero, &payload, None),
                0,
                &mut source,
            )
            .unwrap();
        assert!(
            store
                .spend(
                    &minted.token.to_text(),
                    &request(Kind::IntentReplace, &zero, &payload, None),
                    0
                )
                .is_ok()
        );
        // Another kind's token has no intent sender.
        let send = json!({ "tx": tx() });
        let minted = store
            .issue(
                &request(Kind::WalletSend, &zero, &send, None),
                0,
                &mut source,
            )
            .unwrap();
        assert_eq!(store.intent_sender(&minted.token.to_text()), None);
    }

    #[test]
    fn handles_are_64_lowercase_hex_digits() {
        let text = "a1".repeat(32);
        assert_eq!(Handle::parse(&text).unwrap().to_text(), text);
        for bad in [
            "A1".repeat(32),
            "a1".repeat(31),
            format!("0x{}", "a1".repeat(31)),
            "g1".repeat(32),
        ] {
            assert!(Handle::parse(&bad).is_err(), "{bad}");
        }
    }

    /// `page` mints the page kinds and a site's `safe-send`, `shell` the
    /// wallet kinds and a wallet's `safe-send`, and `chrome` none.
    #[test]
    fn each_caller_mints_only_its_kinds() {
        for kind in Kind::ALL {
            let page = matches!(
                kind,
                Kind::DappSend
                    | Kind::SignMessage
                    | Kind::SignTypedData
                    | Kind::SafeMessage
                    | Kind::SafeSend
            );
            let wallet = matches!(
                kind,
                Kind::WalletSend
                    | Kind::SafeSend
                    | Kind::IntentResend
                    | Kind::IntentReplace
                    | Kind::IntentClose
                    | Kind::IntentDiscard
                    | Kind::ExecutorSend
                    | Kind::X402Payment
                    | Kind::SignIn
            );
            assert_eq!(Minter::Page.mints(kind), page, "{}", kind.name());
            assert_eq!(Minter::Shell.mints(kind), wallet, "{}", kind.name());
            assert!(!Minter::Chrome.mints(kind), "{}", kind.name());
            assert!(Minter::Unnamed.mints(kind));
        }
    }
}
