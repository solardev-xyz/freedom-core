//! What the iOS app before this core kept in the Keychain (design 0021).

use zeroize::Zeroizing;

use crate::{KeyStoreError, Place};

/// One of its items. A place can have each once.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum OldItem {
    /// How the wallet's key is kept, in a word.
    WalletLevel,
    /// The wallet's phrase, sealed.
    WalletBlob,
    /// The key it is sealed under.
    WalletKey,
    /// The Ed25519 secret seed the Radicle node started with, 32 bytes. Only
    /// ever on this device.
    RadicleKey,
}

/// The old app's items, which nothing here writes.
pub trait OldAppStore {
    /// The item in `place`, byte for byte.
    fn get(&self, item: OldItem, place: Place) -> Result<Zeroizing<Vec<u8>>, KeyStoreError>;

    /// Removes it. A missing one is success. From [`Place::ICloud`] it goes
    /// on every device.
    fn remove(&self, item: OldItem, place: Place) -> Result<(), KeyStoreError>;
}
