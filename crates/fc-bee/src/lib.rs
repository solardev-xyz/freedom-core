//! Bee's keystore password as freedom-browser keeps it today (#946, K-3),
//! which the core reads as migration input (design 0013, 5.4c; PRF-7h's
//! `nodes.adopt_bee_password`):
//!
//! - [`read_config_password`]: config.yaml's `password:` line, decoded as
//!   `readConfigPassword` (`src/main/swarm/ant-config-password.js`) decodes
//!   it: the single-line scalar forms Ant's serde_yaml reads, and anything
//!   else left as the line it is, for Ant to read;
//! - [`SealRecord`]: `keys/keystore-password.sealed`'s record, parsed as
//!   `readSeal` (`src/main/swarm/ant-keystore-password.js`) parses it, with
//!   the keystore it binds to. Opening its ciphertext is main's
//!   (`safeStorage`), never the core's.
//!
//! The reference is freedom-browser's `integration/rust-core` at
//! `STORES_REFERENCE_COMMIT` (`vectors/generator/generate.js`), whose two
//! modules are byte for byte integration's head when this crate was written;
//! `vectors/bee-seal.json`, produced from them, is the contract (AGENTS rule
//! 5), and `tests/vectors.rs` replays it.
//!
//! The crate does no I/O (AGENTS rule 2): the config text, the record and
//! the keystore's bytes come in from the caller.

mod config;
mod seal;

pub use config::{ConfigPassword, Password, read_config_password};
pub use seal::{NotASeal, SealRecord, keystore_sha256};
