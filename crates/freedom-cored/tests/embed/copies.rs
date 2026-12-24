//! A phone's backup copies (design 0019, "The backup copy"), over a store in
//! memory. Phones of one Apple account share its iCloud Keychain.

use fc_keystore::{BackendError, CopyStore, Place};
use zeroize::Zeroizing;

use super::*;

type Items = Mutex<BTreeMap<ItemId, Vec<u8>>>;

/// Where a phone keeps copies.
#[derive(Default)]
pub struct Copies {
    device: Items,
    icloud: Arc<Items>,
    /// The next call with this name fails.
    fails: Mutex<Option<(&'static str, KeyStoreError)>>,
}

impl Copies {
    /// Another phone's, of the same account.
    pub fn of_the_account(phone: &Copies) -> Copies {
        Copies {
            icloud: Arc::clone(&phone.icloud),
            ..Copies::default()
        }
    }

    fn items(&self, place: Place) -> &Items {
        match place {
            Place::Device => &self.device,
            Place::ICloud => &self.icloud,
        }
    }

    fn fail(&self, call: &'static str, error: KeyStoreError) {
        *self.fails.lock().unwrap() = Some((call, error));
    }

    fn may(&self, call: &str) -> Result<(), KeyStoreError> {
        match self
            .fails
            .lock()
            .unwrap()
            .take_if(|(name, _)| *name == call)
        {
            Some((_, error)) => Err(error),
            None => Ok(()),
        }
    }

    /// The items of a place, as text.
    fn texts(&self, place: Place) -> Vec<Value> {
        let items = self.items(place).lock().unwrap();
        items
            .values()
            .map(|text| serde_json::from_slice(text).unwrap())
            .collect()
    }

    fn count(&self) -> usize {
        self.device.lock().unwrap().len() + self.icloud.lock().unwrap().len()
    }

    fn put(&self, place: Place, id: &str, text: &str) {
        let id = ItemId::parse(id).unwrap();
        self.items(place).lock().unwrap().insert(id, text.into());
    }
}

impl CopyStore for Copies {
    fn add(&self, id: ItemId, place: Place, copy: &[u8]) -> Result<(), KeyStoreError> {
        self.may("add")?;
        let old = self.items(place).lock().unwrap().insert(id, copy.to_vec());
        assert_eq!(old, None);
        self.may("added")
    }
    fn get(&self, id: ItemId, place: Place) -> Result<Zeroizing<Vec<u8>>, KeyStoreError> {
        self.may("get")?;
        let items = self.items(place).lock().unwrap();
        let text = items.get(&id).ok_or(KeyStoreError::NotFound)?;
        // "then get": the call after this one fails.
        if let Some((call, _)) = &mut *self.fails.lock().unwrap()
            && *call == "then get"
        {
            *call = "get";
        }
        Ok(Zeroizing::new(text.clone()))
    }
    fn ids(&self, place: Place) -> Result<Vec<ItemId>, KeyStoreError> {
        self.may(place.name())?;
        // In an order of its own, and each twice, as from two access groups.
        let items = self.items(place).lock().unwrap();
        Ok(items.keys().rev().flat_map(|id| [*id, *id]).collect())
    }
    fn remove(&self, id: ItemId, place: Place) -> Result<(), KeyStoreError> {
        self.may("remove")?;
        self.items(place).lock().unwrap().remove(&id);
        Ok(())
    }
}

/// A new phone of the same account.
fn another(phone: &Memory) -> Arc<Memory> {
    let copies = Copies::of_the_account(&phone.copies);
    Arc::new(Memory {
        copies: Arc::new(copies),
        ..Memory::default()
    })
}

/// An engine on a phone, in a profile of its own.
fn phone(keys: &Arc<Memory>) -> (tempfile::TempDir, Shell) {
    let (root, ..) = dirs();
    let mut shell = Shell::over(root.path(), keys.stores());
    shell.hello();
    (root, shell)
}

fn with(mut params: Value, name: &str, value: Value) -> Value {
    params[name] = value;
    params
}

/// `vault.import` out of a copy, as an answer names it.
fn from(copy: &Value, policy: &str) -> Value {
    json!({ "from_copy": { "id": copy["id"], "place": copy["place"] }, "policy": policy })
}

fn delete(copy: &Value) -> Value {
    json!({ "id": copy["id"], "place": copy["place"], "address": copy["address"] })
}

fn list(shell: &mut Shell) -> Value {
    let list = shell.chrome("wallet_copy.list", json!({}));
    assert!(list["result"].is_object(), "{list}");
    list["result"].clone()
}

fn ids(list: &Value, member: &str) -> Vec<String> {
    let items = list[member].as_array().unwrap();
    let id = |item: &Value| item["id"].as_str().unwrap().to_owned();
    items.iter().map(id).collect()
}

/// No address and none of the words is in the log.
fn logged_nothing(shell: &Shell) {
    for line in shell.app.lines.lock().unwrap().iter() {
        assert!(!line.contains("abandon"), "{line}");
        assert!(!has_an_address(line), "{line}");
    }
}

/// Design 0019, "Making one", "The list" and "Restoring": the copy has the
/// phrase and says whose it is, outlives its wallet, and gives it back.
#[test]
fn a_wallet_is_made_with_a_copy_and_comes_back_from_it() {
    let _alone = alone();
    for (policy, place) in [
        ("user_presence", Place::ICloud),
        ("unattended", Place::Device),
    ] {
        let keys = Arc::new(Memory::default());
        let (_root, mut shell) = phone(&keys);
        assert_eq!(list(&mut shell), json!({ "copies": [], "failed": [] }));
        let params = with(with(create(), "policy", json!(policy)), "copy", json!(true));
        let made = shell.chrome("vault.create", params);
        let wallet = made["result"]["addresses"]["user_wallet"].clone();
        let copy = made["result"]["copy"].clone();
        assert_eq!(copy["address"], wallet, "{made}");
        assert_eq!(copy["place"], place.name(), "{made}");

        let texts = keys.copies.texts(place);
        assert_eq!((texts.len(), keys.copies.count()), (1, 1));
        let words = shell.chrome("quick_unlock.export_mnemonic", json!({}));
        assert_eq!(
            json!(b64(texts[0]["mnemonic"].as_str().unwrap())),
            words["result"]["mnemonic_b64"]
        );
        assert_eq!(
            texts[0],
            json!({
                "version": 1, "id": copy["id"], "address": wallet,
                "made_at_ms": copy["made_at_ms"], "mnemonic": texts[0]["mnemonic"],
                "passphrase": "",
            })
        );
        let shown = with(copy.clone(), "is_this_wallets", json!(true));
        assert_eq!(list(&mut shell)["copies"], json!([shown]));
        // Also while it is locked.
        shell.chrome("vault.lock", json!({}));
        assert_eq!(list(&mut shell)["copies"], json!([shown]));

        let asked = json!({ "fingerprint": shell.status()["fingerprint"] });
        let deleted = shell.chrome("quick_unlock.delete", asked);
        assert_eq!(deleted["result"], json!({}), "{deleted}");
        let shown = with(copy.clone(), "is_this_wallets", json!(false));
        assert_eq!(list(&mut shell)["copies"], json!([shown]));

        let back = shell.chrome("vault.import", from(&copy, policy));
        assert_eq!(back["result"]["addresses"]["user_wallet"], wallet, "{back}");
        assert_eq!(back["result"]["copy"], copy, "{back}");
        assert_eq!(keys.copies.count(), 1);
        logged_nothing(&shell);
        assert_eq!(shell.close(), End::Closed);
    }
}

/// Two phones with one account have one copy, which both find by its
/// address. Deleted on one, it is gone from both, and the wallet isn't.
#[test]
fn two_phones_share_the_copy_and_not_the_wallet() {
    let _alone = alone();
    let first = Arc::new(Memory::default());
    let (_root, mut shell) = phone(&first);
    let params = with(
        import(),
        "passphrase_b64",
        json!(b64("TREZOR \"1\"\n\u{e4}")),
    );
    let made = shell.chrome("vault.import", with(params.clone(), "copy", json!(true)));
    let wallet = made["result"]["addresses"]["user_wallet"].clone();
    let copy = made["result"]["copy"].clone();
    assert_ne!(wallet, WALLET);
    assert_eq!(shell.close(), End::Closed);

    let second = another(&first);
    let (_root, mut shell) = phone(&second);
    assert_eq!(
        ids(&list(&mut shell), "copies"),
        [copy["id"].as_str().unwrap()]
    );
    let refused = shell.chrome("vault.import", from(&copy, "unattended"));
    assert_eq!(code(&refused), "invalid_argument", "{refused}");
    let back = shell.chrome("vault.import", from(&copy, "user_presence"));
    assert_eq!(back["result"]["addresses"]["user_wallet"], wallet, "{back}");
    // It has one already.
    let again = shell.chrome("wallet_copy.make", json!({}));
    assert_eq!(again["result"]["copy"], copy, "{again}");
    assert_eq!(second.copies.count(), 1);
    assert_eq!(shell.close(), End::Closed);

    // A third takes the phrase, and wants a copy: that one.
    let third = another(&first);
    let (_root, mut shell) = phone(&third);
    let made = shell.chrome("vault.import", with(params, "copy", json!(true)));
    assert_eq!(made["result"]["copy"], copy, "{made}");
    assert_eq!(third.copies.count(), 1);

    let deleted = shell.chrome("wallet_copy.delete", delete(&copy));
    assert_eq!(deleted["result"], json!({}), "{deleted}");
    assert_eq!(first.copies.count(), 0);
    assert_eq!(list(&mut shell), json!({ "copies": [], "failed": [] }));
    assert_eq!(shell.opens()["result"]["addresses"]["user_wallet"], wallet);
    logged_nothing(&shell);
    assert_eq!(shell.close(), End::Closed);
}

/// The user asked for a wallet with a backup, so there is none without. A
/// copy that is there all the same is named.
#[test]
fn a_copy_that_can_not_be_kept_makes_no_wallet() {
    let _alone = alone();
    let keys = Arc::new(Memory::default());
    let (_root, mut shell) = phone(&keys);
    let locked = KeyStoreError::Unavailable(UnavailableReason::new("locked"));
    for (call, error, reason, left) in [
        ("icloud", locked, "locked", 0),
        ("add", KeyStoreError::Denied, "denied", 0),
        ("get", locked, "locked", 1),
    ] {
        keys.copies.fail(call, error);
        let refused = shell.chrome("vault.create", with(create(), "copy", json!(true)));
        assert_eq!(code(&refused), "copy_failed", "{call}: {refused}");
        let data = &refused["error"]["data"];
        assert_eq!(data["reason"], reason, "{refused}");
        assert_eq!(shell.status()["exists"], false);
        shell.keeps_no_key(&keys);
        let there = ids(&list(&mut shell), "copies");
        assert_eq!(there.len(), left, "{call}");
        // Named once the store was asked to keep it, there or not.
        let named = data["copy"]["id"].as_str();
        assert_eq!(named.is_none(), call == "icloud", "{refused}");
        if let Some(id) = there.first() {
            assert_eq!(named, Some(id.as_str()));
        }
    }
    // Cancelled at the key: it doesn't come to the copy.
    keys.ends(Ends::With(KeyStoreError::Cancelled));
    let refused = shell.chrome("vault.create", with(create(), "copy", json!(true)));
    assert_eq!(code(&refused), "key_store_cancelled", "{refused}");
    assert_eq!(keys.copies.count(), 1);
    // An id that is taken is drawn again.
    let taken = KeyStoreError::Backend(BackendError::new("duplicate"));
    keys.copies.fail("add", taken);
    let make = with(create(), "copy", json!(true));
    let made = shell.chrome("vault.create", make.clone());
    assert!(made["result"]["copy"].is_object(), "{made}");
    assert_eq!(keys.copies.count(), 2);
    // An add that says it failed, and didn't.
    let asked = json!({ "fingerprint": shell.status()["fingerprint"] });
    shell.chrome("quick_unlock.delete", asked);
    keys.copies.fail("added", KeyStoreError::Denied);
    let made = shell.chrome("vault.create", make);
    assert!(made["result"]["copy"].is_object(), "{made}");
    assert_eq!(keys.copies.count(), 3);
    assert_eq!(shell.close(), End::Closed);
}

/// Another phone deletes the copy while this one asks its user: the wallet
/// is made, since the phrase may be nowhere else, and no copy is named.
#[test]
fn a_copy_that_went_meanwhile_is_not_said_to_be_there() {
    let _alone = alone();
    let first = Arc::new(Memory::default());
    let (_root, mut shell) = phone(&first);
    let made = shell.chrome("vault.import", with(import(), "copy", json!(true)));
    let copy = made["result"]["copy"].clone();
    assert_eq!(shell.close(), End::Closed);

    let second = another(&first);
    let (_root, mut shell) = phone(&second);
    let (is_up, answer) = second.holds();
    let id = shell.begin("chrome", "vault.import", from(&copy, "user_presence"));
    is_up.recv_timeout(READ_TIMEOUT).unwrap();
    first.copies.icloud.lock().unwrap().clear();
    answer.send(()).unwrap();
    let made = shell.answer(id).unwrap();
    assert_eq!(made["result"]["addresses"]["user_wallet"], WALLET, "{made}");
    assert_eq!(made["result"]["copy"], Value::Null, "{made}");
    assert_eq!(list(&mut shell), json!({ "copies": [], "failed": [] }));
    let made = shell.chrome("wallet_copy.make", json!({}));
    assert_eq!(made["result"]["copy"]["address"], WALLET, "{made}");
    assert_eq!(shell.close(), End::Closed);
}

/// The last look at the copy fails, in an import and in a recovery: it stays
/// named, and the answer says that nobody has seen it since.
#[test]
fn a_copy_that_could_not_be_looked_at_again_is_not_said_to_be_checked() {
    let _alone = alone();
    let keys = Arc::new(Memory::default());
    let (_root, mut shell) = phone(&keys);
    let locked = || KeyStoreError::Unavailable(UnavailableReason::new("locked"));
    keys.copies.fail("then get", locked());
    let made = shell.chrome("vault.import", with(import(), "copy", json!(true)));
    assert_eq!(*keys.copies.fails.lock().unwrap(), None);
    let there = list(&mut shell)["copies"].clone();
    assert_eq!(there.as_array().unwrap().len(), 1);
    assert_eq!(there[0].get("checked"), None, "{there}");
    let copy = &made["result"]["copy"];
    assert_eq!(copy["id"], there[0]["id"], "{made}");
    assert_eq!(copy["checked"], false, "{made}");
    assert_eq!(shell.close(), End::Closed);

    let (root, ..) = dirs();
    let (mut shell, fingerprint, keys) = restored(root.path(), "user_presence");
    keys.copies.fail("then get", locked());
    let whole = with(recover(&fingerprint), "copy", json!(true));
    let back = shell.chrome("vault.recover", whole);
    let copy = &back["result"]["copy"];
    assert_eq!(copy["checked"], false, "{back}");
    assert_eq!(ids(&list(&mut shell), "copies"), [copy["id"].clone()]);
    assert_eq!(shell.close(), End::Closed);
}

/// A copy whose wallet couldn't be written after it stays, and the error
/// names it beside its own data.
#[test]
fn a_wallet_that_could_not_be_written_leaves_its_copy() {
    let _alone = alone();
    let keys = Arc::new(Memory::default());
    let (root, mut shell) = phone(&keys);
    let staged = root.path().join("identity/identity-vault.json.freedom-new");
    std::fs::create_dir(&staged).unwrap();
    let whole = with(import(), "copy", json!(true));
    let refused = shell.chrome("vault.import", whole.clone());
    assert_eq!(code(&refused), "storage", "{refused}");
    let data = &refused["error"]["data"];
    assert!(data["kind"].is_string(), "{refused}");
    let there = list(&mut shell)["copies"][0].clone();
    assert_eq!(data["copy"]["id"], there["id"], "{refused}");
    assert_eq!(there["address"], WALLET);
    assert_eq!(shell.status()["exists"], false);
    // Tried again, the wallet has that one, which isn't this request's to
    // name.
    let refused = shell.chrome("vault.import", whole.clone());
    assert_eq!(code(&refused), "storage", "{refused}");
    assert_eq!(refused["error"]["data"].get("copy"), None, "{refused}");
    std::fs::remove_dir(&staged).unwrap();
    let made = shell.chrome("vault.import", whole);
    assert_eq!(made["result"]["copy"]["id"], there["id"], "{made}");
    assert_eq!(keys.copies.count(), 1);
    assert_eq!(shell.close(), End::Closed);
}

/// Design 0019, "The list": one bad item hides no good one, and a place that
/// can't be searched isn't an empty one.
#[test]
fn the_list_says_what_it_could_not_read() {
    let _alone = alone();
    let keys = Arc::new(Memory::default());
    let (_root, mut shell) = phone(&keys);
    let made = shell.chrome("vault.import", with(import(), "copy", json!(true)));
    let copy = &made["result"]["copy"];
    let text = keys.copies.texts(Place::ICloud)[0].to_string();
    let id = |n: usize| format!("{n:032x}");
    keys.copies.put(Place::ICloud, &id(1), &text);
    keys.copies.put(Place::ICloud, &id(2), "{\"version\":2}");
    keys.copies.put(Place::ICloud, &id(3), "{");
    let own = copy["id"].as_str().unwrap();
    keys.copies
        .put(Place::Device, &id(4), &text.replace(own, &id(4)));
    let there = list(&mut shell);
    assert_eq!(ids(&there, "copies"), [id(4), own.to_owned()], "{there}");
    assert_eq!(
        there["failed"],
        json!([
            { "id": id(1), "place": "icloud", "reason": "mismatch" },
            { "id": id(2), "place": "icloud", "reason": "version" },
            { "id": id(3), "place": "icloud", "reason": "form" },
        ])
    );
    keys.copies.fail("get", KeyStoreError::Denied);
    let there = list(&mut shell);
    assert_eq!(there["failed"][0]["reason"], "denied", "{there}");
    assert_eq!(ids(&there, "copies"), [own], "{there}");
    keys.copies.fail("device", KeyStoreError::Denied);
    let refused = shell.chrome("wallet_copy.list", json!({}));
    assert_eq!(code(&refused), "key_store_unavailable", "{refused}");

    // In pages.
    for n in 5..70 {
        keys.copies.put(Place::Device, &id(n), "{");
    }
    let first = list(&mut shell);
    assert_eq!(
        ids(&first, "copies").len() + ids(&first, "failed").len(),
        64
    );
    assert_eq!(first["next"], json!({ "id": id(67), "place": "device" }));
    let after = json!({ "after": first["next"] });
    let rest = shell.chrome("wallet_copy.list", after)["result"].clone();
    assert_eq!(rest.get("next"), None, "{rest}");
    assert_eq!(ids(&rest, "copies"), [own]);
    assert_eq!(ids(&rest, "failed"), [id(68), id(69), id(1), id(2), id(3)]);
    assert_eq!(shell.close(), End::Closed);
}

/// Whose a copy is can't be said where nothing says whose the vault is.
#[test]
fn a_vault_nobody_can_name_has_no_copy_of_its_own() {
    let _alone = alone();
    let keys = Arc::new(Memory::default());
    let (root, mut shell) = phone(&keys);
    shell.chrome("vault.import", with(import(), "copy", json!(true)));
    std::fs::remove_file(root.path().join("identity/vault-meta.json")).unwrap();
    let there = list(&mut shell);
    assert_eq!(
        there["copies"][0]["is_this_wallets"],
        Value::Null,
        "{there}"
    );
    shell.opens();
    let there = list(&mut shell);
    assert_eq!(there["copies"][0]["is_this_wallets"], true, "{there}");
    assert_eq!(shell.close(), End::Closed);
}

/// Design 0019, "Deleting one": the copy the user saw, and no other.
#[test]
fn only_the_copy_the_user_saw_is_deleted() {
    let _alone = alone();
    let keys = Arc::new(Memory::default());
    let (_root, mut shell) = phone(&keys);
    let made = shell.chrome("vault.import", with(import(), "copy", json!(true)));
    let copy = made["result"]["copy"].clone();
    let bad = "00".repeat(16);
    keys.copies.put(Place::ICloud, &bad, "{\"version\":2}");
    let asked = |name: &str, value: Value| with(delete(&copy), name, value);
    for (params, expected) in [
        (asked("place", json!("device")), "copy_missing"),
        (asked("id", json!("ab".repeat(16))), "copy_missing"),
        (asked("id", json!(bad)), "copy_unreadable"),
        (
            asked("address", json!(WALLET.to_lowercase())),
            "copy_changed",
        ),
        (asked("place", json!("iCloud")), "invalid_argument"),
        (asked("id", json!("ab")), "invalid_argument"),
        (asked("all", json!(true)), "invalid_argument"),
    ] {
        let refused = shell.chrome("wallet_copy.delete", params);
        assert_eq!(code(&refused), expected, "{refused}");
    }
    let locked = KeyStoreError::Unavailable(UnavailableReason::new("locked"));
    for (call, expected) in [
        ("get", "copy_unreadable"),
        ("remove", "key_store_unavailable"),
    ] {
        keys.copies.fail(call, locked);
        let refused = shell.chrome("wallet_copy.delete", delete(&copy));
        assert_eq!(code(&refused), expected, "{refused}");
        assert_eq!(refused["error"]["data"]["reason"], "locked", "{refused}");
    }
    assert_eq!(keys.copies.count(), 2);
    let deleted = shell.chrome("wallet_copy.delete", delete(&copy));
    assert_eq!(deleted["result"], json!({}), "{deleted}");
    let again = shell.chrome("wallet_copy.delete", delete(&copy));
    assert_eq!(code(&again), "copy_missing", "{again}");
    assert_eq!(keys.copies.count(), 1);
    assert_eq!(shell.close(), End::Closed);
}

/// `wallet_copy.make`: the phrase comes out of the vault as an export's
/// does, so the user is asked, and the vault stays as it was.
#[test]
fn a_copy_is_made_later_once_the_user_agrees() {
    let _alone = alone();
    let keys = Arc::new(Memory::default());
    let (_root, mut shell) = phone(&keys);
    let make = |shell: &mut Shell| shell.chrome("wallet_copy.make", json!({}));
    assert_eq!(code(&make(&mut shell)), "no_vault");
    shell.chrome("vault.import", import());
    assert_eq!(keys.copies.count(), 0);
    shell.chrome("vault.lock", json!({}));

    keys.ends(Ends::With(KeyStoreError::Cancelled));
    assert_eq!(code(&make(&mut shell)), "key_store_cancelled");
    // A lock while the system asks, too.
    let (is_up, answer) = keys.holds();
    let id = shell.begin("chrome", "wallet_copy.make", json!({}));
    is_up.recv_timeout(READ_TIMEOUT).unwrap();
    shell.begin("chrome", "vault.lock", json!({}));
    let refused = shell.answer(id).unwrap();
    assert_eq!(code(&refused), "vault_locked", "{refused}");
    answer.send(()).unwrap();
    shell.chrome("vault.refresh", json!({}));
    assert_eq!(keys.copies.count(), 0);

    let asked = keys.times_asked();
    let made = make(&mut shell);
    assert_eq!(made["result"]["copy"]["address"], WALLET, "{made}");
    assert_eq!(made["result"]["copy"]["place"], "icloud", "{made}");
    assert_eq!(keys.asked.lock().unwrap()[asked..], [Reason::Export]);
    assert_eq!(shell.status()["unlocked"], false);
    assert_eq!(make(&mut shell)["result"], made["result"]);
    assert_eq!(keys.copies.count(), 1);
    logged_nothing(&shell);
    assert_eq!(shell.close(), End::Closed);
}

/// A wallet whose key is gone comes back from its copy, and gets one when it
/// comes back from its phrase.
#[test]
fn a_lost_wallet_comes_back_from_its_copy() {
    let _alone = alone();
    let other = Arc::new(Memory::default());
    let (_root, mut shell) = phone(&other);
    let theirs = shell.chrome("vault.create", with(create(), "copy", json!(true)));
    let theirs = theirs["result"]["copy"].clone();
    assert_eq!(shell.close(), End::Closed);
    for from_copy in [true, false] {
        let (root, ..) = dirs();
        let (mut shell, first, keys) = restored(root.path(), "user_presence");
        for (id, text) in other.copies.icloud.lock().unwrap().iter() {
            let text = std::str::from_utf8(text).unwrap();
            keys.copies.put(Place::ICloud, &id.hex(), text);
        }
        let named = |params: Value| with(params, "fingerprint", first.clone());
        let refused = shell.chrome("vault.recover", named(from(&theirs, "user_presence")));
        assert_eq!(code(&refused), "other_wallet", "{refused}");
        assert_eq!(shell.status()["fingerprint"], first);

        let params = if from_copy {
            // One this wallet had on the old phone.
            let old = "0f".repeat(16);
            let text = json!({
                "version": 1, "id": old, "address": WALLET, "made_at_ms": 7,
                "mnemonic": ABANDON_MNEMONIC, "passphrase": "",
            });
            keys.copies.put(Place::ICloud, &old, &text.to_string());
            from(&json!({ "id": old, "place": "icloud" }), "user_presence")
        } else {
            with(import(), "copy", json!(true))
        };
        let back = shell.chrome("vault.recover", named(params));
        assert_eq!(back["result"]["addresses"]["user_wallet"], WALLET, "{back}");
        assert_eq!(back["result"]["copy"]["address"], WALLET, "{back}");
        assert_eq!(back["result"]["copy"]["made_at_ms"] == 7, from_copy);
        assert_eq!(keys.copies.count(), 2);
        let names = shell.chrome("accounts.list", json!({}));
        assert_eq!(names["result"]["wallets"][0]["name"], "Mine", "{names}");
        assert_eq!(shell.close(), End::Closed);
    }
}

/// A copy that is gone or can't be read makes no wallet, one too long for a
/// copy is refused before anything is written, and a request says what it
/// wants.
#[test]
fn what_a_copy_can_not_give_or_hold_is_refused_first() {
    let _alone = alone();
    let keys = Arc::new(Memory::default());
    let (_root, mut shell) = phone(&keys);
    keys.copies.put(Place::ICloud, &"01".repeat(16), "{");
    let missing = json!({ "id": "02".repeat(16), "place": "icloud" });
    let broken = json!({ "id": "01".repeat(16), "place": "icloud" });
    let long = with(import(), "passphrase_b64", json!(b64(&"x".repeat(4000))));
    let mut unsaid = import();
    unsaid.as_object_mut().unwrap().remove("copy");
    let mut silent = create();
    silent.as_object_mut().unwrap().remove("copy");
    let whole = from(&missing, "user_presence");
    for (method, params, expected) in [
        ("vault.import", whole.clone(), "copy_missing"),
        (
            "vault.import",
            from(&broken, "user_presence"),
            "copy_unreadable",
        ),
        (
            "vault.import",
            with(long.clone(), "copy", json!(true)),
            "copy_too_large",
        ),
        ("vault.import", unsaid, "invalid_argument"),
        ("vault.create", silent, "invalid_argument"),
        (
            "vault.import",
            with(whole.clone(), "copy", json!(true)),
            "invalid_argument",
        ),
        (
            "vault.import",
            with(import(), "from_copy", broken),
            "invalid_argument",
        ),
        (
            "vault.import",
            with(whole, "passphrase_b64", json!("")),
            "invalid_argument",
        ),
        (
            "vault.import",
            with(import(), "fingerprint", json!("ab".repeat(32))),
            "invalid_argument",
        ),
        (
            "vault.create",
            with(create(), "from_copy", missing),
            "invalid_argument",
        ),
    ] {
        let refused = shell.chrome(method, params);
        assert_eq!(code(&refused), expected, "{method}: {refused}");
    }
    assert_eq!(keys.policies(), []);
    assert_eq!(keys.copies.count(), 1);
    let made = shell.chrome("vault.import", long);
    assert_eq!(made["result"]["copy"], Value::Null, "{made}");
    assert_eq!(
        code(&shell.chrome("wallet_copy.make", json!({}))),
        "copy_too_large"
    );
    assert_eq!(shell.close(), End::Closed);

    // The bound is the whole text's, its time included: one that passes the
    // check before the user is asked is one that can be written.
    let keys = Arc::new(Memory::default());
    let (_root, mut shell) = phone(&keys);
    let whole = |length: usize| {
        let passphrase = json!(b64(&"x".repeat(length)));
        with(
            with(import(), "passphrase_b64", passphrase),
            "copy",
            json!(true),
        )
    };
    shell.chrome("vault.import", whole(0));
    let room = 4096
        - keys
            .copies
            .icloud
            .lock()
            .unwrap()
            .values()
            .next()
            .unwrap()
            .len();
    let asked = json!({ "fingerprint": shell.status()["fingerprint"] });
    shell.chrome("quick_unlock.delete", asked);
    let times = keys.times_asked();
    let refused = shell.chrome("vault.import", whole(room + 1));
    assert_eq!(code(&refused), "copy_too_large", "{refused}");
    assert_eq!(keys.times_asked(), times);
    let made = shell.chrome("vault.import", whole(room));
    assert!(made["result"]["copy"].is_object(), "{made}");
    assert_eq!(shell.close(), End::Closed);
}
