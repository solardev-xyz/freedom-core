//! Freedom's identity vault: the `identity-vault.json` format that
//! freedom-browser's `vault.js` reads and writes, and the vault's lock state
//! and unlock throttling. Also the text of a phone's backup copy ([`copy`]).
//!
//! [state::payments] protects a separate private payment journal while unlocked.
//!
//! A logic crate: it does no I/O and reads no clock. Callers pass file
//! contents, passwords, randomness and the current time, and get back the
//! bytes to write.

pub mod copy;
mod error;
pub mod format;
pub mod old;
pub mod state;
pub mod throttle;

pub use error::Error;
