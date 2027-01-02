//! Approvals in the core (design 0012): approval tokens and what each binds
//! (APR-1); the four grant files and their codecs (APR-2, [`stores`]); the
//! standing rules that answer from them ([`standing`]); the Safe
//! approvals a Safe's token gives (APR-3, [`safe`]); and the finalize
//! receipts a device send's "Always allow" gives (#373, [`receipt`]);
//! phone jobs and their payments' records (PHN-1, [`phone`]); and
//! x402's payments and caps (X402-1, [`x402`]).
//!
//! A token is the core's record that the user confirmed one request: minted
//! for exactly that request ([`Tokens::issue`]), and spent once, for that
//! request only ([`Tokens::spend`]). The reference is freedom-browser's
//! `src/main/wallet/signing-confirmation.js` (security audit O-7, with
//! SEC-1's eleventh kind and 0011's page tokens); `vectors/approvals.json`,
//! produced from it, is the contract (AGENTS rule 5). What differs from it
//! is design 0012's `token-*` deviations:
//!
//! - `token-strict`: a request is read by the parse `sign.*` uses, never by
//!   `BigInt` or `Number`; what that parse refuses gets no token.
//! - `token-clock`: a token lives two minutes of the vault's clock.
//! - `token-page`: a page kind binds the page (`PageContext`'s origin, frame
//!   and navigation) and 0011's handle, a site's `safe-send` included.
//! - `token-typed-parse`: typed data is bound parsed, with its view, so the
//!   texts of one request share a token.
//! - `token-message-bytes`: a message is bound as the bytes `sign.message`
//!   signs, so its text and its hex in either case share a token.
//!
//! The crate does no I/O: the vault's clock comes in as `now_ms`, and token
//! bytes from the caller's RNG.

mod bind;
mod canonical;
mod error;
mod js;
mod kind;
pub mod stores;
mod tokens;

// The checks a standing rule makes besides its grant (APR-2): R-6's and
// Q9's rate, and 0005's fee check.
pub mod fee;
pub mod rate;

// The standing rules' decisions (APR-2): the grants, the rate and the fee
// check, per request kind.
mod sign_in;
pub mod standing;

// Safe approvals (APR-3): what a spent `safe-send` or `safe-message` token
// gives its owners' and executor's signatures.
pub mod safe;

// Finalize receipts (#373): what a flagged `dapp-send` spent for a device
// account gives, so its rule is written only after the device signed.
pub mod receipt;

// Phone jobs (PHN-1): the job's binding, the answer's checks, and
// `phone-payments.json`'s records.
pub mod phone;
// x402 (X402-1): the cap key, an entry's cap tuple, and the payment payload
// built from one entry; the caps themselves are `stores::CapStore`'s.
pub mod x402;

pub use bind::{
    Binding, Handle, Limits, MAX_ACCOUNT, MAX_CHAIN_ID, MAX_CLOSE_HASHES, MAX_NONCE, Page, Request,
    bind, is_built_safe_send,
};
pub use error::{Error, Refusal};
pub use kind::{Kind, PageRule, Presented, Scope};
pub use tokens::{
    Issued, Keyed, MAX_OUTSTANDING, Minter, Source, Spent, TOKEN_TTL_MS, Token, Tokens,
};
