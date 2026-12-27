//! Where a phone keeps a wallet's backup copies (design 0019, "The backup
//! copy").

use zeroize::Zeroizing;

use crate::{ItemId, KeyStoreError, Policy};

/// Where a copy is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Place {
    /// This device only.
    Device,
    /// iCloud Keychain: every device of the user's that it is on for.
    ICloud,
}

impl Place {
    pub const ALL: [Place; 2] = [Place::Device, Place::ICloud];

    /// Where the copy of a wallet belongs whose key is under `policy`: a
    /// phone without a passcode has no iCloud Keychain.
    pub fn of(policy: Policy) -> Place {
        match policy {
            Policy::UserPresence => Place::ICloud,
            Policy::Unattended => Place::Device,
        }
    }

    /// The place's name on the wire.
    pub fn name(self) -> &'static str {
        match self {
            Place::Device => "device",
            Place::ICloud => "icloud",
        }
    }

    /// The place a name spells, exactly.
    pub fn parse(name: &str) -> Option<Place> {
        Place::ALL.into_iter().find(|place| place.name() == name)
    }
}

/// Where the copies are kept. Not a key store: a copy is the phrase itself,
/// the one secret that is let out of the vault's file, at the user's wish.
///
/// Each call names the place and the id, and never less.
pub trait CopyStore {
    /// Keeps `copy` under `id`. An id that is taken is refused, and what is
    /// there stays as it is.
    fn add(&self, id: ItemId, place: Place, copy: &[u8]) -> Result<(), KeyStoreError>;

    /// The copy `id`, byte for byte.
    fn get(&self, id: ItemId, place: Place) -> Result<Zeroizing<Vec<u8>>, KeyStoreError>;

    /// The ids of every copy in `place`, in any order. None is success.
    fn ids(&self, place: Place) -> Result<Vec<ItemId>, KeyStoreError>;

    /// Removes the copy `id`. A missing one is success. From
    /// [`Place::ICloud`] it goes on every device.
    fn remove(&self, id: ItemId, place: Place) -> Result<(), KeyStoreError>;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_place_has_one_name() {
        for place in Place::ALL {
            assert_eq!(Place::parse(place.name()), Some(place));
        }
        for bad in ["", "iCloud", "ICLOUD", "device ", "cloud"] {
            assert_eq!(Place::parse(bad), None, "{bad}");
        }
        assert_eq!(Place::of(Policy::UserPresence), Place::ICloud);
        assert_eq!(Place::of(Policy::Unattended), Place::Device);
    }
}
