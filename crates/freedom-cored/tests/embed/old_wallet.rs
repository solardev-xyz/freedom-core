//! The wallet of the app before this core (design 0021, "The old wallet"),
//! over a Keychain in memory, with items CryptoKit sealed.

use fc_keystore::{OldAppStore, OldItem, Place};
use zeroize::Zeroizing;

use super::copies::Copies;
use super::*;

/// The first address of abandon-24 in vectors/keys.json.
const OTHER_WALLET: &str = "0xF278cF59F82eDcf871d630F28EcC8056f25C1cdb";
const ITEMS: [OldItem; 3] = [
    OldItem::WalletLevel,
    OldItem::WalletBlob,
    OldItem::WalletKey,
];

/// The old app's part of a Keychain.
#[derive(Default)]
pub struct OldApp {
    items: Mutex<BTreeMap<(Place, OldItem), Vec<u8>>>,
    /// Reading or removing this item fails.
    fails: Mutex<Option<(OldItem, KeyStoreError)>>,
    /// After so many removals the next one fails.
    cut_off: Mutex<Option<usize>>,
    removed: Mutex<Vec<OldItem>>,
}

impl OldApp {
    fn may(&self, item: OldItem) -> Result<(), KeyStoreError> {
        match &*self.fails.lock().unwrap() {
            Some((fails, error)) if *fails == item => Err(*error),
            _ => Ok(()),
        }
    }

    /// The Radicle key it keeps for its node.
    pub fn put_radicle_key(&self, key: &[u8]) {
        let at = (Place::Device, OldItem::RadicleKey);
        self.items.lock().unwrap().insert(at, key.into());
    }

    pub fn radicle_key(&self) -> Option<Vec<u8>> {
        let items = self.items.lock().unwrap();
        items.get(&(Place::Device, OldItem::RadicleKey)).cloned()
    }

    /// Reading or removing `item` fails from here on.
    pub fn fail(&self, item: OldItem, error: Option<KeyStoreError>) {
        *self.fails.lock().unwrap() = error.map(|error| (item, error));
    }

    /// The items of the fixture named `name`, in `place`.
    pub fn put(&self, place: Place, name: &str) {
        let cases = include_str!("../../../fc-vault/tests/fixtures/old-wallet.json");
        let cases: Value = serde_json::from_str(cases).unwrap();
        let mut cases = cases.as_array().unwrap().iter();
        let case = cases.find(|case| case["name"] == name).unwrap();
        let bytes = |member: &str| -> Vec<u8> {
            let hex = case[member].as_str().unwrap().as_bytes();
            let byte = |pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16);
            hex.chunks(2).map(|pair| byte(pair).unwrap()).collect()
        };
        let level = case["level"].as_str().unwrap().into();
        let mut items = self.items.lock().unwrap();
        for (item, bytes) in ITEMS.into_iter().zip([level, bytes("blob"), bytes("dek")]) {
            items.insert((place, item), bytes);
        }
    }

    pub fn lose(&self, place: Place, item: OldItem) {
        self.items.lock().unwrap().remove(&(place, item));
    }

    fn there(&self, place: Place) -> Vec<OldItem> {
        let items = self.items.lock().unwrap();
        let there = items.keys().filter(|(at, _)| *at == place);
        there.map(|(_, item)| *item).collect()
    }
}

impl OldAppStore for OldApp {
    fn get(&self, item: OldItem, place: Place) -> Result<Zeroizing<Vec<u8>>, KeyStoreError> {
        self.may(item)?;
        let items = self.items.lock().unwrap();
        let bytes = items.get(&(place, item)).ok_or(KeyStoreError::NotFound)?;
        Ok(Zeroizing::new(bytes.clone()))
    }
    fn remove(&self, item: OldItem, place: Place) -> Result<(), KeyStoreError> {
        self.may(item)?;
        let mut removed = self.removed.lock().unwrap();
        if *self.cut_off.lock().unwrap() == Some(removed.len()) {
            return Err(KeyStoreError::Denied);
        }
        removed.push(item);
        self.lose(place, item);
        Ok(())
    }
}

pub const TWELVE: &str = "synchronized, 12 words";
pub const MORE: &str = "on this device, 24 words";

fn phone(keys: &Arc<Memory>) -> (tempfile::TempDir, Shell) {
    let (root, ..) = dirs();
    let mut shell = Shell::over(root.path(), keys.stores());
    shell.hello();
    (root, shell)
}

fn list(shell: &mut Shell) -> Value {
    shell.chrome("old_wallet.list", json!({}))["result"].clone()
}

fn at(place: Place, address: &str) -> Value {
    json!({ "place": place.name(), "address": address })
}

/// The parameters of an import out of it.
fn from(place: Place, address: &str, policy: &str, copy: bool) -> Value {
    json!({ "from_old": at(place, address), "policy": policy, "copy": copy })
}

/// Each place's wallet is made anew, with a copy or without, and what the
/// old app has stays until it is asked for by name.
#[test]
fn the_old_wallet_is_made_anew() {
    let _alone = alone();
    for (place, name, address, policy) in [
        (Place::ICloud, TWELVE, WALLET, "user_presence"),
        (Place::Device, MORE, OTHER_WALLET, "user_presence"),
        (Place::Device, MORE, OTHER_WALLET, "unattended"),
    ] {
        for copy in [true, false] {
            let keys = Arc::new(Memory::default());
            let (_root, mut shell) = phone(&keys);
            assert_eq!(list(&mut shell), json!({ "wallets": [], "failed": [] }));
            keys.old_app.put(place, name);
            let found = json!({ "wallets": [at(place, address)], "failed": [] });
            assert_eq!(list(&mut shell), found);

            let made = shell.chrome("vault.import", from(place, address, policy, copy));
            let addresses = &made["result"]["addresses"];
            assert_eq!(addresses["user_wallet"], address, "{made}");
            assert_eq!(made["result"]["copy"]["address"] == address, copy, "{made}");
            assert_eq!(shell.opens()["result"]["addresses"], *addresses);
            assert_eq!(list(&mut shell), found);
            assert_eq!(keys.old_app.there(place), ITEMS);

            let gone = shell.chrome("old_wallet.delete", at(place, address));
            assert_eq!(gone["result"], json!({}), "{gone}");
            assert_eq!(keys.old_app.there(place), []);
            assert_eq!(list(&mut shell), json!({ "wallets": [], "failed": [] }));
            // It has been: nothing to do.
            let again = shell.chrome("old_wallet.delete", at(place, address));
            assert_eq!(again["result"], json!({}), "{again}");
            assert_eq!(shell.opens()["result"]["addresses"], *addresses);
            for line in shell.app.lines.lock().unwrap().iter() {
                assert!(!line.contains("abandon") && !has_an_address(line), "{line}");
            }
            assert_eq!(shell.close(), End::Closed);
        }
    }
}

/// Two wallets in the two places: the one that was asked for is taken, or
/// deleted, and the other isn't touched.
#[test]
fn each_place_is_looked_at_by_itself() {
    let _alone = alone();
    let keys = Arc::new(Memory::default());
    let (_root, mut shell) = phone(&keys);
    keys.old_app.put(Place::ICloud, TWELVE);
    keys.old_app.put(Place::Device, MORE);
    let found = [at(Place::Device, OTHER_WALLET), at(Place::ICloud, WALLET)];
    assert_eq!(list(&mut shell), json!({ "wallets": found, "failed": [] }));
    // The one of the other place, by its address: `copy_changed`.
    for (place, address) in [(Place::Device, WALLET), (Place::ICloud, OTHER_WALLET)] {
        let params = from(place, address, "user_presence", false);
        let refused = shell.chrome("vault.import", params);
        assert_eq!(code(&refused), "copy_changed", "{refused}");
        let refused = shell.chrome("old_wallet.delete", at(place, address));
        assert_eq!(code(&refused), "copy_changed", "{refused}");
    }
    assert_eq!(shell.status()["exists"], false);
    shell.keeps_no_key(&keys);
    let params = from(Place::Device, OTHER_WALLET, "user_presence", false);
    let made = shell.chrome("vault.import", params);
    assert_eq!(made["result"]["addresses"]["user_wallet"], OTHER_WALLET);
    let gone = shell.chrome("old_wallet.delete", at(Place::Device, OTHER_WALLET));
    assert_eq!(gone["result"], json!({}), "{gone}");
    assert_eq!(keys.old_app.there(Place::Device), []);
    assert_eq!(keys.old_app.there(Place::ICloud), ITEMS);
    assert_eq!(shell.close(), End::Closed);
}

/// A vault whose key is gone comes back out of the old app's wallet, too, if
/// it is the same.
#[test]
fn a_lost_wallet_comes_back_from_the_old_one() {
    let _alone = alone();
    let (root, ..) = dirs();
    let (mut shell, fingerprint, keys) = restored(root.path(), "user_presence");
    keys.old_app.put(Place::ICloud, MORE);
    let recover = |address: &str| {
        let mut params = from(Place::ICloud, address, "user_presence", false);
        params["fingerprint"] = fingerprint.clone();
        params
    };
    let refused = shell.chrome("vault.recover", recover(OTHER_WALLET));
    assert_eq!(code(&refused), "other_wallet", "{refused}");
    keys.old_app.put(Place::ICloud, TWELVE);
    let refused = shell.chrome("vault.recover", recover(OTHER_WALLET));
    assert_eq!(code(&refused), "copy_changed", "{refused}");
    let back = shell.chrome("vault.recover", recover(WALLET));
    assert_eq!(back["result"]["addresses"]["user_wallet"], WALLET, "{back}");
    assert_eq!(shell.close(), End::Closed);
}

/// What can't be read is named with the reason, in its place, and neither
/// makes a wallet nor is deleted.
#[test]
fn an_old_wallet_that_can_not_be_read_is_said_to_be_there() {
    let _alone = alone();
    let keys = Arc::new(Memory::default());
    let (_root, mut shell) = phone(&keys);
    let old = &keys.old_app;
    let mut refused = |place: Place, reason: &str, about: &str| {
        let failed = json!([{ "place": place.name(), "reason": reason }]);
        let found = list(&mut shell);
        assert_eq!(found, json!({ "wallets": [], "failed": failed }), "{about}");
        let params = from(place, WALLET, "user_presence", false);
        let refused = shell.chrome("vault.import", params);
        assert_eq!(code(&refused), "copy_unreadable", "{about}: {refused}");
        assert_eq!(refused["error"]["data"]["reason"], reason, "{about}");
        assert_eq!(shell.status()["exists"], false);
    };
    for place in Place::ALL {
        for (name, reason) in [
            ("another key", "form"),
            ("a changed tag", "form"),
            ("no phrase", "form"),
            ("a newer version", "form"),
            ("the Secure Enclave's level", "level"),
        ] {
            old.put(place, name);
            refused(place, reason, name);
        }
        for (gone, about) in ITEMS.into_iter().zip(["no level", "no blob", "no key"]) {
            old.put(place, TWELVE);
            old.lose(place, gone);
            refused(place, "incomplete", about);
        }
        // One left over, of three.
        for (alone, about) in ITEMS.into_iter().zip(["a level", "a blob", "a key"]) {
            old.put(place, TWELVE);
            for item in ITEMS.into_iter().filter(|item| *item != alone) {
                old.lose(place, item);
            }
            if (place, alone) != (Place::Device, OldItem::WalletKey) {
                refused(place, "incomplete", about);
            }
        }
        old.items.lock().unwrap().clear();
    }
    // In two places, they aren't put together.
    old.put(Place::ICloud, TWELVE);
    old.put(Place::Device, TWELVE);
    old.lose(Place::ICloud, OldItem::WalletKey);
    old.lose(Place::Device, OldItem::WalletBlob);
    let failed = json!([
        { "place": "device", "reason": "incomplete" },
        { "place": "icloud", "reason": "incomplete" },
    ]);
    assert_eq!(list(&mut shell)["failed"], failed);
    // A Keychain that doesn't answer isn't an empty one.
    old.items.lock().unwrap().clear();
    let locked = KeyStoreError::Unavailable(UnavailableReason::new("locked"));
    *old.fails.lock().unwrap() = Some((OldItem::WalletLevel, locked));
    assert_eq!(list(&mut shell)["failed"][1]["reason"], "locked");
    *old.fails.lock().unwrap() = None;
    let none = from(Place::ICloud, WALLET, "user_presence", false);
    let missing = shell.chrome("vault.import", none);
    assert_eq!(code(&missing), "copy_missing", "{missing}");
    assert_eq!(shell.close(), End::Closed);
}

/// A deletion that is cut off after any of the three goes on where it was,
/// and until then says whose it is, or that it is nobody's.
#[test]
fn a_deletion_that_was_cut_off_goes_on() {
    let _alone = alone();
    let keys = Arc::new(Memory::default());
    let (_root, mut shell) = phone(&keys);
    let old = &keys.old_app;
    let here = at(Place::Device, WALLET);
    let denied = KeyStoreError::Denied;
    for (left, item) in ITEMS.into_iter().enumerate() {
        old.put(Place::Device, TWELVE);
        // It is read before anything goes.
        if item != OldItem::WalletLevel {
            old.lose(Place::Device, OldItem::WalletLevel);
        }
        if item == OldItem::WalletKey {
            old.lose(Place::Device, OldItem::WalletBlob);
        }
        assert_eq!(old.there(Place::Device), ITEMS[left..]);
        let wallets = list(&mut shell);
        let expected = match item {
            OldItem::WalletLevel => json!({ "wallets": [here], "failed": [] }),
            OldItem::WalletBlob => {
                let failed = json!([{ "place": "device", "reason": "incomplete" }]);
                json!({ "wallets": [], "failed": failed })
            }
            _ => json!({ "wallets": [], "failed": [] }),
        };
        assert_eq!(wallets, expected);
        // Not another wallet's, as long as anything says whose it is.
        if item != OldItem::WalletKey {
            let refused = shell.chrome("old_wallet.delete", at(Place::Device, OTHER_WALLET));
            assert_eq!(code(&refused), "copy_changed", "{refused}");
            assert_eq!(old.there(Place::Device), ITEMS[left..]);
        }
        let gone = shell.chrome("old_wallet.delete", here.clone());
        assert_eq!(gone["result"], json!({}), "{gone}");
        assert_eq!(old.there(Place::Device), []);
    }
    // From iCloud the rest may still be on its way: a new wallet's.
    old.put(Place::ICloud, TWELVE);
    old.lose(Place::ICloud, OldItem::WalletLevel);
    old.lose(Place::ICloud, OldItem::WalletBlob);
    let refused = shell.chrome("old_wallet.delete", at(Place::ICloud, WALLET));
    assert_eq!(code(&refused), "copy_unreadable", "{refused}");
    assert_eq!(old.there(Place::ICloud), [OldItem::WalletKey]);
    // The Keychain says no.
    old.put(Place::ICloud, TWELVE);
    *old.fails.lock().unwrap() = Some((OldItem::WalletKey, denied));
    let refused = shell.chrome("old_wallet.delete", at(Place::ICloud, WALLET));
    assert_eq!(refused["error"]["data"]["reason"], "denied", "{refused}");
    assert_eq!(old.there(Place::ICloud), ITEMS);
    assert_eq!(shell.close(), End::Closed);
}

/// The app ends after each removal that a deletion makes: what is left says
/// whose it is for as long as anything can be read.
#[test]
fn a_deletion_takes_the_key_last() {
    let _alone = alone();
    let incomplete = |place: Place| {
        let failed = json!([{ "place": place.name(), "reason": "incomplete" }]);
        json!({ "wallets": [], "failed": failed })
    };
    for place in Place::ALL {
        for removals in 0..=ITEMS.len() {
            let keys = Arc::new(Memory::default());
            let (root, mut shell) = phone(&keys);
            let old = &keys.old_app;
            old.put(place, TWELVE);
            *old.cut_off.lock().unwrap() = Some(removals);
            let answer = shell.chrome("old_wallet.delete", at(place, WALLET));
            let is_whole = removals == ITEMS.len();
            let expected = if is_whole {
                "none"
            } else {
                "key_store_unavailable"
            };
            assert_eq!(code(&answer), expected, "{answer}");
            assert_eq!(*old.removed.lock().unwrap(), ITEMS[..removals]);
            assert_eq!(old.there(place), ITEMS[removals..]);
            assert_eq!(shell.close(), End::Closed);

            *old.cut_off.lock().unwrap() = None;
            let mut shell = Shell::over(root.path(), keys.stores());
            shell.hello();
            let none = json!({ "wallets": [], "failed": [] });
            let expected = match removals {
                0 => json!({ "wallets": [at(place, WALLET)], "failed": [] }),
                1 => incomplete(place),
                2 if place == Place::ICloud => incomplete(place),
                _ => none.clone(),
            };
            assert_eq!(list(&mut shell), expected, "{place:?} {removals}");
            let again = shell.chrome("old_wallet.delete", at(place, WALLET));
            // From iCloud the others may still come.
            let waits = removals == 2 && place == Place::ICloud;
            let expected = if waits { "copy_unreadable" } else { "none" };
            assert_eq!(code(&again), expected, "{again}");
            let once = if waits { &ITEMS[..2] } else { &ITEMS };
            assert_eq!(*old.removed.lock().unwrap(), once);
            assert_eq!(shell.close(), End::Closed);
        }
    }
}

/// Only what was there when it was looked at goes: another phone may write
/// its own wallet to iCloud meanwhile.
#[test]
fn a_deletion_that_is_repeated_removes_nothing() {
    let _alone = alone();
    let keys = Arc::new(Memory::default());
    let (_root, mut shell) = phone(&keys);
    let old = &keys.old_app;
    for place in Place::ALL {
        let gone = shell.chrome("old_wallet.delete", at(place, WALLET));
        assert_eq!(gone["result"], json!({}), "{gone}");
    }
    assert_eq!(*old.removed.lock().unwrap(), []);
    // The rest of one, on this phone.
    old.put(Place::Device, TWELVE);
    old.lose(Place::Device, OldItem::WalletLevel);
    old.lose(Place::Device, OldItem::WalletBlob);
    let gone = shell.chrome("old_wallet.delete", at(Place::Device, WALLET));
    assert_eq!(gone["result"], json!({}), "{gone}");
    assert_eq!(*old.removed.lock().unwrap(), [OldItem::WalletKey]);
    assert_eq!(shell.close(), End::Closed);
}

/// What the list says is unreadable isn't deleted, either.
#[test]
fn a_level_nobody_knows_is_no_reason_to_delete() {
    let _alone = alone();
    let keys = Arc::new(Memory::default());
    let (_root, mut shell) = phone(&keys);
    for place in Place::ALL {
        for name in ["the Secure Enclave's level", "a level nobody wrote"] {
            keys.old_app.put(place, name);
            let refused = shell.chrome("old_wallet.delete", at(place, WALLET));
            assert_eq!(code(&refused), "copy_unreadable", "{refused}");
            assert_eq!(refused["error"]["data"]["reason"], "level", "{refused}");
            assert_eq!(keys.old_app.there(place), ITEMS);
        }
    }
    assert_eq!(shell.close(), End::Closed);
}

/// One source for a phrase, and what came from iCloud opens no wallet that
/// nothing guards.
#[test]
fn an_import_names_one_source() {
    let _alone = alone();
    let keys = Arc::new(Memory::default());
    let (_root, mut shell) = phone(&keys);
    keys.old_app.put(Place::ICloud, TWELVE);
    let good = from(Place::ICloud, WALLET, "user_presence", false);
    let with = |name: &str, value: Value| {
        let mut params = good.clone();
        params[name] = value;
        params
    };
    let mut without = good.clone();
    without.as_object_mut().unwrap().remove("copy");
    let copy = json!({ "id": "0".repeat(32), "place": "icloud" });
    for params in [
        without,
        with("policy", json!("unattended")),
        with("mnemonic_b64", json!(b64(ABANDON_MNEMONIC))),
        with("from_copy", copy),
        with("from_old", at(Place::ICloud, "")["place"].clone()),
        with("from_old", json!({ "place": "cloud", "address": WALLET })),
        with("from_old", json!({ "place": "icloud" })),
    ] {
        let refused = shell.chrome("vault.import", params.clone());
        assert_eq!(code(&refused), "invalid_argument", "{params}");
    }
    let made = shell.chrome("vault.import", good);
    assert_eq!(made["result"]["addresses"]["user_wallet"], WALLET, "{made}");
    assert_eq!(shell.close(), End::Closed);
}

/// On another phone of the account, the wallet in iCloud is taken a second
/// time, and has one copy.
#[test]
fn two_phones_that_take_the_same_wallet_share_a_copy() {
    let _alone = alone();
    let first = Arc::new(Memory::default());
    let second = Arc::new(Memory {
        copies: Arc::new(Copies::of_the_account(&first.copies)),
        old_app: Arc::clone(&first.old_app),
        ..Memory::default()
    });
    first.old_app.put(Place::ICloud, TWELVE);
    let mut copies = Vec::new();
    for keys in [&first, &second] {
        let (_root, mut shell) = phone(keys);
        let params = from(Place::ICloud, WALLET, "user_presence", true);
        let made = shell.chrome("vault.import", params);
        copies.push(made["result"]["copy"].clone());
        assert_eq!(shell.close(), End::Closed);
    }
    assert_eq!(copies[0]["address"], WALLET);
    assert_eq!(copies[0], copies[1]);
}
