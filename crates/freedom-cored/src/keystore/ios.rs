//! The iOS Keychain, called in the app's own process (design 0019, "The
//! backend"): a generic-password item of this device only, which keeps the
//! 32-byte wrapping key and finds it by its id.
//!
//! - **`UserPresence`** has an access control: iOS asks for Face ID, Touch
//!   ID or the passcode before it gives the key out. The call waits for the
//!   user, on the thread that makes it.
//! - **`Unattended`** asks nothing. Both can be read only while the phone is
//!   unlocked.
//! - **No access group is named,** so iOS adds to the app's own and searches
//!   every one it may read.
//! - **Added under a free id only:** `security-framework`'s call would
//!   write over an item that is there already, so `create` looks first.
//! - **Core Foundation keeps its own copies** of the key, which it frees
//!   unwiped. No call here can change that.

use fc_keystore::{
    Backend, Capabilities, ItemId, KeyStore, KeyStoreError, Label, Policy, Reason, Sealed, WrapKey,
};
use security_framework::access_control::{ProtectionMode, SecAccessControl};
use security_framework::item::{CloudSync, ItemClass, ItemSearchOptions};
use security_framework::passwords::{
    AccessControlOptions, PasswordOptions, delete_generic_password_options, generic_password,
    set_generic_password_options,
};
use zeroize::Zeroizing;

use super::ios_status::error;
use super::{DUPLICATE, backend};
use crate::rng::OsRng;

/// The items' service, as on macOS, and the item's id as its account.
const SERVICE: &str = "baby.freedom.keystore";
/// What a tool that lists the items shows as the item's name.
const LABEL: &str = "Freedom key store";

/// The app's Keychain.
pub struct Keychain;

impl KeyStore for Keychain {
    /// What the Keychain can do. Whether the phone has a passcode, without
    /// which no `UserPresence` item opens, is the app's to ask.
    fn capabilities(&self) -> Capabilities {
        Capabilities {
            backend: Some(Backend::IosKeychain),
            unattended: true,
            user_presence: true,
        }
    }

    fn create(&self, policy: Policy, label: &Label) -> Result<(WrapKey, Sealed), KeyStoreError> {
        if exists(label.item())? {
            return Err(backend(DUPLICATE));
        }
        let key = WrapKey::random(&mut OsRng).map_err(|_| backend("rng"))?;
        let sealed = Sealed::new(Backend::IosKeychain, policy, label.item(), None)
            .map_err(|_| backend("blob_form"))?;
        let flags = match policy {
            Policy::Unattended => AccessControlOptions::empty(),
            Policy::UserPresence => AccessControlOptions::USER_PRESENCE,
        };
        let access = SecAccessControl::create_with_protection(
            Some(ProtectionMode::AccessibleWhenUnlockedThisDeviceOnly),
            flags.bits(),
        )
        .map_err(|e| error(e.code()))?;
        let mut options = item(label.item());
        options.set_label(LABEL);
        options.set_access_control(access);
        set_generic_password_options(key.expose(), options).map_err(|e| error(e.code()))?;
        Ok((key, sealed))
    }

    fn open(&self, sealed: &Sealed, reason: Option<Reason>) -> Result<WrapKey, KeyStoreError> {
        // Only iOS says that a key is gone, and it wasn't asked.
        if sealed.backend() != Backend::IosKeychain {
            return Err(backend("other_backend"));
        }
        if sealed.policy() == Policy::UserPresence && reason.is_none() {
            return Err(backend("no_reason"));
        }
        let data =
            Zeroizing::new(generic_password(item(sealed.item())).map_err(|e| error(e.code()))?);
        // Anything but 32 bytes isn't a key this backend made. It is there,
        // though, so nothing may take it for one that is gone.
        let mut key = Zeroizing::new([0u8; 32]);
        if data.len() != key.len() {
            return Err(backend("key_form"));
        }
        key.copy_from_slice(&data);
        Ok(WrapKey::take(&mut key))
    }

    fn forget(&self, sealed: &Sealed) -> Result<(), KeyStoreError> {
        if sealed.backend() != Backend::IosKeychain {
            return Ok(());
        }
        match delete_generic_password_options(item(sealed.item())).map_err(|e| error(e.code())) {
            Err(KeyStoreError::NotFound) => Ok(()),
            other => other,
        }
    }
}

/// Whether there is an item `id`. Only its attributes are asked for, which
/// iOS gives out without asking the user.
fn exists(id: ItemId) -> Result<bool, KeyStoreError> {
    let found = ItemSearchOptions::new()
        .class(ItemClass::generic_password())
        .service(SERVICE)
        .account(&id.hex())
        .cloud_sync(CloudSync::MatchSyncNo)
        .load_attributes(true)
        .search();
    match found.map_err(|e| error(e.code())) {
        Ok(_) => Ok(true),
        Err(KeyStoreError::NotFound) => Ok(false),
        Err(other) => Err(other),
    }
}

/// The query that finds item `id`, and only that one.
fn item(id: ItemId) -> PasswordOptions {
    let mut options = PasswordOptions::new_generic_password(SERVICE, &id.hex());
    // Never one of iCloud's.
    options.set_access_synchronized(Some(false));
    options
}
