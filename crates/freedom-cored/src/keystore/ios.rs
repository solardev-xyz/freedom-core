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
//!   write over an item that is there already, so an add looks first. Its
//!   call that only adds can't set an access control or iCloud. What is left
//!   is an item that comes in between, under the same 128 random bits.
//! - **Core Foundation keeps its own copies** of the key, which it frees
//!   unwiped. No call here can change that.
//!
//! [`WalletCopies`] keeps the backup copies of a wallet's phrase, as items of
//! a service of their own. [`OldItems`] reads and removes those of the app
//! before this core.

use fc_keystore::{
    Backend, Capabilities, CopyStore, ItemId, KeyStore, KeyStoreError, Label, OldAppStore, OldItem,
    Place, Policy, Reason, Sealed, WrapKey,
};
use security_framework::access_control::{ProtectionMode, SecAccessControl};
use security_framework::item::{CloudSync, ItemClass, ItemSearchOptions, Limit};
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

/// The same for the backup copies (design 0019, "The backup copy").
const COPY_SERVICE: &str = "baby.freedom.wallet-copy";
const COPY_LABEL: &str = "Freedom wallet backup";

/// The old app's wallet, and its Radicle node (design 0021).
const OLD_WALLET_SERVICE: &str = "com.freedom.wallet";
const OLD_RADICLE_SERVICE: &str = "freedom.radicle";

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
        if exists(SERVICE, label.item(), false)? {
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
        let mut options = item(SERVICE, label.item(), false);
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
        let data = Zeroizing::new(
            generic_password(item(SERVICE, sealed.item(), false)).map_err(|e| error(e.code()))?,
        );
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
        remove(SERVICE, sealed.item(), false)
    }
}

/// The app's backup copies (design 0019, "The backup copy"), readable while
/// the phone is unlocked and without asking the user, since a phone that
/// knows nothing yet has to read them: on this device only, or synchronized
/// by iCloud Keychain.
pub struct WalletCopies;

fn is_synced(place: Place) -> bool {
    match place {
        Place::Device => false,
        Place::ICloud => true,
    }
}

impl CopyStore for WalletCopies {
    fn add(&self, id: ItemId, place: Place, copy: &[u8]) -> Result<(), KeyStoreError> {
        let synced = is_synced(place);
        if exists(COPY_SERVICE, id, synced)? {
            return Err(backend(DUPLICATE));
        }
        let mut options = item(COPY_SERVICE, id, synced);
        options.set_label(COPY_LABEL);
        // A synchronized item can't have an access control, and is readable
        // while unlocked without one.
        if !synced {
            let access = SecAccessControl::create_with_protection(
                Some(ProtectionMode::AccessibleWhenUnlockedThisDeviceOnly),
                AccessControlOptions::empty().bits(),
            )
            .map_err(|e| error(e.code()))?;
            options.set_access_control(access);
        }
        set_generic_password_options(copy, options).map_err(|e| error(e.code()))
    }

    fn get(&self, id: ItemId, place: Place) -> Result<Zeroizing<Vec<u8>>, KeyStoreError> {
        generic_password(item(COPY_SERVICE, id, is_synced(place)))
            .map(Zeroizing::new)
            .map_err(|e| error(e.code()))
    }

    fn ids(&self, place: Place) -> Result<Vec<ItemId>, KeyStoreError> {
        let found = ItemSearchOptions::new()
            .class(ItemClass::generic_password())
            .service(COPY_SERVICE)
            .cloud_sync(CloudSync::from(Some(is_synced(place))))
            .load_attributes(true)
            .limit(Limit::All)
            .search();
        let found = match found.map_err(|e| error(e.code())) {
            Err(KeyStoreError::NotFound) => return Ok(Vec::new()),
            other => other?,
        };
        // An account that is no id is no copy the core made.
        Ok(found
            .iter()
            .filter_map(|item| ItemId::parse(item.simplify_dict()?.get("acct")?))
            .collect())
    }

    fn remove(&self, id: ItemId, place: Place) -> Result<(), KeyStoreError> {
        remove(COPY_SERVICE, id, is_synced(place))
    }
}

/// The items of the app before this core (design 0021). It gave none an
/// access control: iOS asks the user for none of them.
pub struct OldItems;

/// An old item's service and account.
fn old_name(item: OldItem) -> (&'static str, &'static str) {
    match item {
        OldItem::WalletLevel => (OLD_WALLET_SERVICE, "level"),
        OldItem::WalletBlob => (OLD_WALLET_SERVICE, "blob"),
        OldItem::WalletKey => (OLD_WALLET_SERVICE, "dek"),
        OldItem::RadicleKey => (OLD_RADICLE_SERVICE, "radicle.node-key"),
    }
}

impl OldAppStore for OldItems {
    fn get(&self, item: OldItem, place: Place) -> Result<Zeroizing<Vec<u8>>, KeyStoreError> {
        generic_password(options(old_name(item), is_synced(place)))
            .map(Zeroizing::new)
            .map_err(|e| error(e.code()))
    }

    fn remove(&self, item: OldItem, place: Place) -> Result<(), KeyStoreError> {
        remove_options(options(old_name(item), is_synced(place)))
    }
}

/// Removes item `id`. A missing one is success.
fn remove(service: &str, id: ItemId, synced: bool) -> Result<(), KeyStoreError> {
    remove_options(item(service, id, synced))
}

fn remove_options(options: PasswordOptions) -> Result<(), KeyStoreError> {
    match delete_generic_password_options(options).map_err(|e| error(e.code())) {
        Err(KeyStoreError::NotFound) => Ok(()),
        other => other,
    }
}

/// Whether there is an item `id`. Only its attributes are asked for, which
/// iOS gives out without asking the user.
fn exists(service: &str, id: ItemId, synced: bool) -> Result<bool, KeyStoreError> {
    let found = ItemSearchOptions::new()
        .class(ItemClass::generic_password())
        .service(service)
        .account(&id.hex())
        .cloud_sync(CloudSync::from(Some(synced)))
        .load_attributes(true)
        .search();
    match found.map_err(|e| error(e.code())) {
        Ok(_) => Ok(true),
        Err(KeyStoreError::NotFound) => Ok(false),
        Err(other) => Err(other),
    }
}

/// The query that finds item `id`, and only that one: iCloud's or this
/// device's, never whichever there is.
fn item(service: &str, id: ItemId, synced: bool) -> PasswordOptions {
    options((service, &id.hex()), synced)
}

/// The same for an account by its name.
fn options((service, account): (&str, &str), synced: bool) -> PasswordOptions {
    let mut options = PasswordOptions::new_generic_password(service, account);
    options.set_access_synchronized(Some(synced));
    options
}
