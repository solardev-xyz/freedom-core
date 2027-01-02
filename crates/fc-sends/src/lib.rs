//! The rules a payment is sent by, where the core sends it itself (design
//! 0022, "Sending payments in the core"; 0005, "Retrying an intent").
//!
//! No I/O and no clock: the daemon reads the chain, signs, keeps the journal
//! and asks here what follows from it.
//!
//! - [`nonce`]: which nonce a new payment gets.
//! - [`fees`]: what a replacement at the same nonce has to pay.
//! - [`failure`]: why a send failed, for the app, the journal and a page.
//! - [`paid`]: what a transaction pays, and to whom, for the history; and
//!   what a Safe's execution pays, by the call it carries.
//! - [`waiting`]: where a held payment stands and what may be done with it.
//! - [`labels`]: whether the finalized chain has settled it.
//! - [`tracker`]: when that is read, and what is kept between reads.
//! - [`receipt`]: what a node says of a transaction before that.
//!
//! `vectors/sends.json` holds the reference's answers.

#![forbid(unsafe_code)]

pub mod failure;
pub mod fees;
pub mod labels;
pub mod nonce;
pub mod paid;
pub mod receipt;
pub mod tracker;
pub mod waiting;
