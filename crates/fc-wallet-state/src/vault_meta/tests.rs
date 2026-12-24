use super::*;

fn meta(text: &str) -> VaultMeta {
    VaultMeta::load(text.as_bytes()).expect("readable")
}

fn s(text: &str) -> JsValue {
    JsValue::string(text)
}

const A: &str = "0x8ba1f109551bD432803012645Ac136ddd64DBA72";
const B: &str = "0xB1B1B1B1b1B1b1b1b1B1B1B1B1b1b1B1b1b1B1B1";

#[test]
fn hardware_index_is_the_larger_of_counter_and_high_water() {
    let none = r#"{"derivedWallets": [{"index": 0}]}"#;
    assert_eq!(meta(none).next_hardware_index(), Some(HARDWARE_INDEX_BASE));
    let stale = r#"{"derivedWallets": [{"index": 0}, {"index": 1000004}], "nextHardwareWalletIndex": 1000001}"#;
    assert_eq!(meta(stale).next_hardware_index(), Some(1_000_005.0));
    let ahead = r#"{"derivedWallets": [{"index": 1000004}], "nextHardwareWalletIndex": 1000009}"#;
    assert_eq!(meta(ahead).next_hardware_index(), Some(1_000_009.0));
    let below = r#"{"derivedWallets": [{"index": 3}], "nextHardwareWalletIndex": 5}"#;
    assert_eq!(meta(below).next_hardware_index(), Some(HARDWARE_INDEX_BASE));
    let fraction = r#"{"derivedWallets": [], "nextHardwareWalletIndex": 1000007.5}"#;
    assert_eq!(
        meta(fraction).next_hardware_index(),
        Some(HARDWARE_INDEX_BASE)
    );
    assert_eq!(VaultMeta::none().next_hardware_index(), None);
}

#[test]
fn mnemonic_index_skips_hardware_and_taken_indices() {
    let wallets = |text: &str| wallet_list(&fc_json::parse(text).unwrap());
    assert_eq!(
        next_mnemonic_index(&wallets(r#"{"derivedWallets": []}"#)),
        0.0
    );
    assert_eq!(
        next_mnemonic_index(&wallets(
            r#"{"derivedWallets": [{"index": 0}, {"index": 4}]}"#
        )),
        5.0
    );
    assert_eq!(
        next_mnemonic_index(&wallets(
            r#"{"derivedWallets": [{"index": 0}, {"index": 1000000}]}"#
        )),
        1.0
    );
    assert_eq!(
        next_mnemonic_index(&wallets(
            r#"{"derivedWallets": [{"index": 999999}, {"index": 1000000}, {"index": 1000001}]}"#
        )),
        0.0
    );
    assert_eq!(
        next_mnemonic_index(&wallets(
            r#"{"derivedWallets": [{"index": 0}, {"index": 999999}, {"index": 1}]}"#
        )),
        2.0
    );
    assert_eq!(
        next_mnemonic_index(&wallets(r#"{"derivedWallets": [{"index": -4}]}"#)),
        0.0
    );
}

#[test]
fn add_mnemonic_derives_the_next_index() {
    let mut m = meta(
        r#"{"derivedWallets": [{"index": 0, "name": "Main Wallet"}, {"index": 1000000, "type": "ledger"}]}"#,
    );
    let mut asked = None;
    let done = m
        .add_mnemonic(true, &s(""), |index| {
            asked = Some(index);
            Ok::<_, ()>(Some(A.to_owned()))
        })
        .unwrap();
    assert_eq!(asked, Some(1.0));
    assert!(done.wrote);
    assert_eq!(
        done.value.stringify(),
        format!(r#"{{"index":1,"name":"Wallet 2","address":"{A}"}}"#)
    );
    let locked = m.add_mnemonic(true, &s("x"), |_| Ok::<_, ()>(None));
    assert_eq!(locked, Err(Failed::Refused(Refusal::new(MUST_UNLOCK))));
    assert_eq!(
        m.add_mnemonic(false, &s("x"), |_| Err(())),
        Err(Failed::Refused(Refusal::new(MUST_UNLOCK)))
    );
    assert_eq!(
        m.add_mnemonic(true, &s("x"), |_| Err::<Option<String>, _>(7)),
        Err(Failed::Derive(7))
    );
}

/// A list with a mnemonic account at a path (freedom-browser #1095).
const WITH_PATH: &str = r#"{"addresses": {"userWallet": "0xAA"}, "derivedWallets": [
    {"index": 0, "name": "Main Wallet"},
    {"index": 1000000, "name": "Ledger", "address": "0xBB", "type": "ledger", "path": "44'/60'/0'/0/0"},
    {"index": 1000001, "name": "Old", "address": "0xCC", "type": "mnemonic", "path": "m/44'/60'/0'/0/2"}
], "nextHardwareWalletIndex": 1000002}"#;

#[test]
fn a_list_asks_for_an_account_at_its_path() {
    let m = meta(WITH_PATH);
    let mut asked = Vec::new();
    let listed = m
        .listed(|accounts| {
            asked = accounts.to_vec();
            Ok::<_, ()>(Some(vec![Some("0xA1".to_owned()), Some("0xC1".to_owned())]))
        })
        .unwrap();
    assert_eq!(
        asked,
        [
            MnemonicAccount {
                index: 0.0,
                path: None
            },
            MnemonicAccount {
                index: 1_000_001.0,
                path: Some(s("m/44'/60'/0'/0/2"))
            },
        ]
    );
    let addresses = |listed: &[JsValue]| -> Vec<JsValue> {
        listed
            .iter()
            .map(|wallet| wallet.get("address").cloned().unwrap())
            .collect()
    };
    assert_eq!(addresses(&listed), [s("0xA1"), s("0xBB"), s("0xC1")]);
    assert_eq!(listed[2].get("path"), Some(&s("m/44'/60'/0'/0/2")));
    assert_eq!(listed[2].get("type"), Some(&s("mnemonic")));
    // A path the vault refuses: the address stored, and the others' theirs.
    let refused = m
        .listed(|_| Ok::<_, ()>(Some(vec![Some("0xA1".to_owned()), None])))
        .unwrap();
    assert_eq!(addresses(&refused), [s("0xA1"), s("0xBB"), s("0xCC")]);
    // Locked: every stored one.
    let locked = m.listed(|_| Ok::<_, ()>(None)).unwrap();
    assert_eq!(addresses(&locked), [s("0xAA"), s("0xBB"), s("0xCC")]);
}

#[test]
fn an_account_is_added_at_its_path() {
    const PATH: &str = "m/44'/60'/0'/0/3";
    let mut m = meta(WITH_PATH);
    let listed = m.listed(|_| Ok::<_, ()>(None)).unwrap();
    let done = m.add_at_path(&s(" "), PATH, "0xDD", &listed).unwrap();
    assert!(done.wrote);
    assert_eq!(
        done.value.stringify(),
        r#"{"index":1000002,"name":"Wallet 4","address":"0xDD","type":"mnemonic","path":"m/44'/60'/0'/0/3"}"#
    );
    assert_eq!(m.next_hardware_index(), Some(1_000_003.0));
    let record = m.record(1_000_002.0).unwrap();
    assert_eq!(record.get("path"), Some(&s(PATH)));
    // Another at a Ledger's next index: no index is ever handed out twice.
    m.remove(1_000_002.0, &[]).unwrap();
    let again = m
        .add_at_path(&s(" Mine "), PATH, "0xDD", &listed)
        .unwrap()
        .value;
    assert_eq!(again.get("index"), Some(&JsValue::Number(1_000_003.0)));
    assert_eq!(again.get("name"), Some(&s("Mine")));

    // An address already in the list, whatever its case or its account's
    // type: the refusal names it, and nothing is written.
    let before = m.clone();
    for (address, name) in [("0xaa", "Main Wallet"), ("0xbB", "Ledger"), ("0xCC", "Old")] {
        assert_eq!(
            m.add_at_path(&s("x"), PATH, address, &listed),
            Err(Refusal::new(format!(
                "This account is already in your wallet list as \"{name}\""
            )))
        );
    }
    assert_eq!(
        m.add_at_path(&JsValue::Number(1.0), PATH, "0xEE", &listed),
        Err(Refusal::new("(name || \"\").trim is not a function"))
    );
    assert_eq!(m, before);
    assert_eq!(
        VaultMeta::none().add_at_path(&s("x"), PATH, "0xEE", &[]),
        Err(Refusal::new(NO_VAULT))
    );
}

#[test]
fn the_next_account_skips_one_added_by_its_path() {
    // Accounts 1 and 2 are there already, by their paths.
    let mut m = meta(
        r#"{"derivedWallets": [
            {"index": 0, "address": "0x10"},
            {"index": 1000000, "address": "0xB1", "type": "mnemonic", "path": "m/44'/60'/1'/0/0"},
            {"index": 1000001, "address": "0xB2", "type": "mnemonic", "path": "m/44'/60'/2'/0/0"}
        ]}"#,
    );
    let done = m
        .add_mnemonic(true, &s(""), |index| {
            Ok::<_, ()>(Some(format!("0xb{index}")))
        })
        .unwrap();
    assert_eq!(
        done.value.stringify(),
        r#"{"index":3,"name":"Wallet 4","address":"0xb3"}"#
    );
    // A vault that gives every index one address, as no vault does, ends.
    assert_eq!(
        m.add_mnemonic(true, &s(""), |_| Ok::<_, ()>(Some("0x10".to_owned()))),
        Err(Failed::Refused(Refusal::new(NO_INDEX_LEFT)))
    );
}

#[test]
fn address_checks_stay_matched() {
    let mut m = meta(
        r#"{"derivedWallets": [{"index": 1000000, "type": "ledger", "addressCheck": "bogus"}]}"#,
    );
    let check =
        |m: &mut VaultMeta, matched| m.record_address_check(Device::Ledger, 1_000_000.0, matched);
    assert_eq!(
        check(&mut m, false),
        Changed {
            value: Some(MISMATCHED),
            wrote: true
        }
    );
    assert_eq!(
        check(&mut m, false),
        Changed {
            value: Some(MISMATCHED),
            wrote: false
        }
    );
    assert_eq!(
        check(&mut m, true),
        Changed {
            value: Some(MATCHED),
            wrote: true
        }
    );
    assert_eq!(
        check(&mut m, false),
        Changed {
            value: Some(MATCHED),
            wrote: false
        }
    );
    assert_eq!(
        check(&mut m, true),
        Changed {
            value: Some(MATCHED),
            wrote: false
        }
    );
    let other = m.record_address_check(Device::Remote, 1_000_000.0, true);
    assert_eq!(
        other,
        Changed {
            value: None,
            wrote: false
        }
    );
}

#[test]
fn removing_the_active_wallet_resets_it() {
    let text =
        r#"{"derivedWallets": [{"index": 0}, {"index": 1}, {"index": 2}], "activeWalletIndex": 2}"#;
    let mut m = meta(text);
    m.remove(1.0, &[]).unwrap();
    assert_eq!(m.active_index(), 2.0);
    let done = m.remove(2.0, &[]).unwrap();
    assert_eq!(
        done.value,
        Removal {
            index: 2.0,
            safe: false
        }
    );
    assert_eq!(m.active_index(), 0.0);
    let mut unset = meta(r#"{"derivedWallets": [{"index": 0}, {"index": 1}]}"#);
    unset.remove(1.0, &[]).unwrap();
    assert_eq!(
        unset.value().unwrap().get("activeWalletIndex"),
        Some(&JsValue::Number(0.0))
    );
    assert_eq!(
        m.remove(0.0, &[]).unwrap_err().message,
        "Cannot delete the main wallet (index 0)"
    );
}

#[test]
fn removal_refusals() {
    let text = r#"{"derivedWallets": [{"index": 0}, {"index": 1000000, "type": "ledger"},
        {"index": 1000001, "type": "safe", "name": "S", "owners": [0, 1000000]}]}"#;
    let m = meta(text);
    let owner = m.check_remove(1_000_000.0, &[]).unwrap_err();
    assert_eq!(
        owner.message,
        "This account is an owner of \"S\" \u{2014} delete that Safe account first"
    );
    assert_eq!(
        m.check_remove(1_000_001.0, &[]).unwrap(),
        Removal {
            index: 1_000_001.0,
            safe: true
        }
    );
    let origins: Vec<String> = ["a", "b", "c", "d", "e"]
        .iter()
        .map(|o| format!("https://{o}"))
        .collect();
    let used = m.check_remove(1_000_001.0, &origins).unwrap_err();
    assert_eq!(
        used.code,
        Some(codes::SWARM_PUBLISHER_IDENTITY_WALLET_IN_USE)
    );
    assert!(
        used.message
            .contains("https://a, https://b, https://c and 2 more."),
        "{}",
        used.message
    );
    let three = m.check_remove(1_000_001.0, &origins[..3]).unwrap_err();
    assert!(
        three.message.contains("https://c. Switch"),
        "{}",
        three.message
    );
    assert_eq!(
        m.check_remove(5.0, &origins).unwrap_err().message,
        "Wallet with index 5 does not exist"
    );
}

fn safe(
    m: &mut VaultMeta,
    owners: &str,
    threshold: f64,
    salt: JsValue,
) -> Result<Changed<JsValue>, Refusal> {
    let owners = fc_json::parse(owners).unwrap();
    m.add_safe(
        &s(""),
        SafeParams {
            address: &s(B),
            owners: &owners,
            threshold: &JsValue::Number(threshold),
            salt_nonce: &salt,
        },
    )
}

#[test]
fn safe_presets_and_owners() {
    let text = r#"{"derivedWallets": [{"index": 0}, {"index": 1}, {"index": 2},
        {"index": 1000000, "type": "ledger", "name": "L", "addressCheck": "matched"},
        {"index": 1000001, "type": "remote", "name": "P"},
        {"index": 1000002, "type": "toString", "name": "T"}]}"#;
    let mut m = meta(text);
    let preset = "A Safe needs 1 of 2 or 2 of 3 owners";
    assert_eq!(
        safe(&mut m, "[0, 1]", 2.0, s("1")).unwrap_err().message,
        preset
    );
    assert_eq!(
        safe(&mut m, "[0, 1, 2]", 1.0, s("1")).unwrap_err().message,
        preset
    );
    assert_eq!(
        safe(&mut m, "[0]", 1.0, s("1")).unwrap_err().message,
        preset
    );
    assert_eq!(
        safe(&mut m, "[0, 1, 2, 1000000]", 2.0, s("1"))
            .unwrap_err()
            .message,
        preset
    );
    assert_eq!(
        safe(&mut m, "[1, 1]", 1.0, s("1")).unwrap_err().message,
        "Duplicate owner accounts"
    );
    assert_eq!(
        safe(&mut m, "[0, 1, 0]", 2.0, s("1")).unwrap_err().message,
        "Duplicate owner accounts"
    );
    assert_eq!(
        safe(&mut m, r#"[0, "1"]"#, 1.0, s("1"))
            .unwrap_err()
            .message,
        "Owner wallet index 1 does not exist"
    );
    let unchecked = safe(&mut m, "[0, 1000001]", 1.0, s("1")).unwrap_err();
    assert_eq!(unchecked.code, Some(codes::REMOTE_ACCOUNT_UNCHECKED));
    let prototype = safe(&mut m, "[0, 1000002]", 1.0, s("1")).unwrap_err();
    assert_eq!(prototype.message, "check.unchecked is not a function");
    assert_eq!(
        safe(&mut m, "[0, 1]", 1.0, s("01a")).unwrap_err().message,
        "Invalid Safe salt nonce"
    );
    assert_eq!(
        safe(&mut m, "[0, 1]", 1.0, JsValue::Number(1.0))
            .unwrap_err()
            .message,
        "Invalid Safe salt nonce"
    );
    let done = safe(&mut m, "[1000000, 0, 2]", 2.0, s("0012")).unwrap();
    assert_eq!(done.value.get("name"), Some(&s("Safe 1")));
    assert_eq!(done.value.get("index"), Some(&JsValue::Number(1_000_003.0)));
    let again = safe(&mut m, "[0, 2]", 1.0, s("3")).unwrap_err();
    assert_eq!(
        again.message,
        "This account is already in your wallet list as \"Safe 1\""
    );
    let not_owner = safe(&mut m, "[0, 1000003]", 1.0, s("3")).unwrap_err();
    assert_eq!(not_owner.message, "A Safe cannot own another Safe");
}

#[test]
fn duplicates_are_case_insensitive() {
    let m = meta(&format!(
        r#"{{"derivedWallets": [{{"index": 0, "name": "M", "address": "{}"}}]}}"#,
        A.to_lowercase()
    ));
    let err = m.check_device_addable(Kind::Remote, &s(A)).unwrap_err();
    assert_eq!(
        err.message,
        "This account is already in your wallet list as \"M\""
    );
    assert!(m.check_device_addable(Kind::Remote, &s(B)).is_ok());
    assert!(m.check_device_addable(Kind::Remote, &s(&A[2..])).is_ok());
    assert_eq!(
        m.check_device_addable(Kind::Ledger, &s("nope"))
            .unwrap_err()
            .message,
        "Invalid Ledger account address"
    );
    let mut numeric = meta(r#"{"derivedWallets": [{"index": 0, "address": 5}]}"#);
    let thrown = numeric.add_remote(&s(""), &s(A)).unwrap_err();
    assert_eq!(
        thrown.message,
        "wallet.address.toLowerCase is not a function"
    );
    assert!(
        m.find_by_address(&s(&A.to_uppercase().replacen("0X", "0x", 1)))
            .is_some()
    );
    assert!(m.find_by_address(&s(B)).is_none());
}

#[test]
fn deployed_mark_replaces_a_legacy_one() {
    let mut m = meta(
        r#"{"derivedWallets": [{"index": 1000000, "type": "safe", "deployed": {"5": true, "1": {"verified": true}}}]}"#,
    );
    assert_eq!(
        m.record(1_000_000.0)
            .unwrap()
            .get("deployed")
            .unwrap()
            .stringify(),
        r#"{"1":true}"#
    );
    m.mark_safe_deployed(1_000_000.0, 5.0).unwrap();
    let deployed = m
        .record(1_000_000.0)
        .unwrap()
        .get("deployed")
        .unwrap()
        .stringify();
    assert_eq!(deployed, r#"{"1":true,"5":true}"#);
    let stored = m
        .value()
        .unwrap()
        .get("derivedWallets")
        .unwrap()
        .as_array()
        .unwrap()[0]
        .get("deployed")
        .unwrap()
        .stringify();
    assert_eq!(stored, r#"{"1":{"verified":true},"5":{"verified":true}}"#);
    assert_eq!(
        m.mark_safe_deployed(1.0, 5.0).unwrap_err().message,
        "Wallet 1 is not a Safe account"
    );
}

#[test]
fn list_writes_only_its_lazy_init() {
    let mut m = meta(r#"{"activeWalletIndex": 4}"#);
    // Read only, the default list is answered and the file left as it is.
    let read = m
        .listed(|_| -> Result<_, ()> { panic!("no derivation for the default list") })
        .unwrap();
    assert_eq!(m.active_index(), 4.0);
    let first = m
        .list(|_| -> Result<_, ()> { panic!("no derivation for the default list") })
        .unwrap();
    assert!(first.wrote);
    assert_eq!(first.value, read);
    assert_eq!(m.active_index(), 0.0);
    let second = m
        .list(|accounts| {
            assert_eq!(
                accounts,
                [MnemonicAccount {
                    index: 0.0,
                    path: None
                }]
            );
            Ok::<_, ()>(Some(vec![Some(A.to_owned())]))
        })
        .unwrap();
    assert!(!second.wrote);
    assert_eq!(second.value[0].get("address"), Some(&s(A)));
    assert_eq!(
        VaultMeta::none().list(|_| Err(())).unwrap(),
        Changed {
            value: Vec::new(),
            wrote: false
        }
    );
}

#[test]
fn device_names() {
    let mut m = meta(r#"{"derivedWallets": [{"index": 0}]}"#);
    let added = m.add_remote(&s(" \u{feff}Mine\u{a0}"), &s(A)).unwrap();
    assert_eq!(added.value.get("name"), Some(&s("Mine")));
    let auto = m.add_remote(&JsValue::Null, &s(B)).unwrap();
    assert_eq!(auto.value.get("name"), Some(&s("Phone 2")));
    assert_eq!(auto.value.get("index"), Some(&JsValue::Number(1_000_001.0)));
    let typed = m
        .add_device(
            Kind::Ledger,
            &JsValue::Number(5.0),
            &s(&A[2..]),
            &JsValue::Null,
        )
        .unwrap_err();
    assert_eq!(typed.message, "(name || \"\").trim is not a function");
}

/// `phone-add-unchecked`: a new phone record has no `addressCheck`, as one
/// added before #1078, so it reads `unchecked` and can't own a Safe until
/// the phone answers for it; a Ledger's still starts `matched`.
#[test]
fn a_phone_record_starts_unchecked() {
    let mut m = meta(r#"{"derivedWallets": [{"index": 0, "name": "Main Wallet"}]}"#);
    let added = m.add_remote(&s("Mine"), &s(A)).unwrap();
    assert!(added.wrote);
    assert_eq!(
        added.value.stringify(),
        format!(r#"{{"index":1000000,"name":"Mine","address":"{A}","type":"remote"}}"#)
    );
    let text = m.text().unwrap();
    assert!(!text.contains("addressCheck"), "{text}");
    assert_eq!(
        m.record(1_000_000.0).unwrap().get("addressCheck"),
        Some(&s(UNCHECKED))
    );
    let ledger = m
        .add_ledger(
            &s(""),
            &s(&format!("0x{}", "c3".repeat(20))),
            &s("44'/60'/0'/0/0"),
        )
        .unwrap()
        .value;
    assert_eq!(ledger.get("addressCheck"), Some(&s(MATCHED)));

    // The phone owner of a new Safe: refused until the phone answers as it.
    let unchecked = safe(&mut m, "[0, 1000000]", 1.0, s("1")).unwrap_err();
    assert_eq!(unchecked.code, Some(codes::REMOTE_ACCOUNT_UNCHECKED));
    assert_eq!(
        unchecked.message,
        "\"Mine\" can't own a Safe until it has been checked on your phone. Select it, open Wallet Settings and choose Check on Phone, then try again."
    );
    let check = |m: &mut VaultMeta, matched| {
        m.record_address_check(Device::Remote, 1_000_000.0, matched)
            .value
    };
    assert_eq!(check(&mut m, false), Some(MISMATCHED));
    let mismatched = safe(&mut m, "[0, 1000000]", 1.0, s("1")).unwrap_err();
    assert_eq!(mismatched.code, Some(codes::REMOTE_ACCOUNT_UNCHECKED));
    assert_eq!(check(&mut m, true), Some(MATCHED));
    assert_eq!(check(&mut m, false), Some(MATCHED));
    let done = safe(&mut m, "[0, 1000000]", 1.0, s("1")).unwrap();
    assert_eq!(done.value.get("owners").unwrap().stringify(), "[0,1000000]");
}

#[test]
fn shape() {
    let unreadable = |text: &str| VaultMeta::load(text.as_bytes()).unwrap_err();
    assert_eq!(unreadable("[]"), Unreadable::NotObject);
    assert_eq!(unreadable("\u{feff}{}"), Unreadable::NotJson);
    assert_eq!(
        unreadable(r#"{"derivedWallets": 1}"#),
        Unreadable::WalletsNotArray
    );
    assert_eq!(
        unreadable(r#"{"derivedWallets": [1]}"#),
        Unreadable::RecordNotObject
    );
    assert_eq!(
        unreadable(r#"{"derivedWallets": [{"index": "1"}]}"#),
        Unreadable::IndexNotInteger
    );
    assert_eq!(
        unreadable(r#"{"activeWalletIndex": true}"#),
        Unreadable::ActiveNotInteger
    );
    assert_eq!(
        unreadable(r#"{"derivedWallets": [{"index": 1, "type": "safe", "owners": {}}]}"#),
        Unreadable::OwnersNotArray
    );
    assert!(
        VaultMeta::load(
            r#"{"derivedWallets": [{"index": 1, "type": "remote", "owners": {}}]}"#.as_bytes()
        )
        .is_ok()
    );
    assert!(
        VaultMeta::load(r#"{"derivedWallets": 0, "activeWalletIndex": null}"#.as_bytes()).is_ok()
    );
    let at = format!(r#"{{"p": "{}"}}"#, "x".repeat(MAX_FILE_BYTES - 9));
    assert_eq!(at.len(), MAX_FILE_BYTES);
    assert!(VaultMeta::load(at.as_bytes()).is_ok());
    assert_eq!(
        unreadable(&format!(r#"{{"p": "{}"}}"#, "x".repeat(MAX_FILE_BYTES - 8))),
        Unreadable::TooLarge
    );
}

#[test]
fn new_vault_and_migration() {
    let mut m = VaultMeta::none();
    assert!(
        m.migrate_addresses(A, B)
            == Changed {
                value: (),
                wrote: false
            }
    );
    m.new_vault(false, 1_762_000_000_000, A, B).unwrap();
    assert_eq!(
        m.text().unwrap(),
        format!(
            "{{\n  \"userKnowsPassword\": false,\n  \"createdAt\": \"2025-11-01T12:26:40.000Z\",\n  \"addresses\": {{\n    \"userWallet\": \"{A}\",\n    \"beeWallet\": \"{B}\"\n  }}\n}}"
        )
    );
    assert!(!m.migrate_addresses(B, A).wrote);
    let mut old = meta(r#"{"addresses": 0, "x": 1}"#);
    assert!(old.migrate_addresses(A, B).wrote);
    assert!(old.text().unwrap().starts_with("{\n  \"addresses\": {"));
    assert_eq!(
        m.new_vault(true, i64::MAX, A, B).unwrap_err().message,
        "Invalid time value"
    );
}

/// `getLedgerRecordsToCheck`: the Ledger records whose check state isn't
/// `matched`, as `getWalletRecord` normalizes them, in the list's order; a
/// record another of its index shadows is that one's, as the reference
/// finds by index.
#[test]
fn ledger_records_to_check() {
    let text = format!(
        r#"{{"derivedWallets": [
            {{"index": 0, "name": "Main"}},
            {{"index": 1000000, "name": "Old", "address": "{A}", "type": "ledger", "path": "44'/60'/0'/0/0"}},
            {{"index": 1000001, "name": "Seen", "address": "{B}", "type": "ledger", "path": "44'/60'/1'/0/0", "addressCheck": "matched"}},
            {{"index": 1000002, "name": "Phone", "address": "{B}", "type": "remote", "addressCheck": "unchecked"}},
            {{"index": 1000003, "name": "Off", "address": "{B}", "type": "ledger", "path": "44'/60'/3'/0/0", "addressCheck": "mismatched"}},
            {{"index": 1000004, "name": "Odd", "type": "ledger", "addressCheck": "other"}},
            {{"index": 1000005, "name": "Shadow", "address": "{A}", "type": "remote"}},
            {{"index": 1000005, "name": "Shadowed", "address": "{B}", "type": "ledger", "path": "44'/60'/5'/0/0"}}
        ]}}"#
    );
    let records = meta(&text).ledger_records_to_check();
    let summary: Vec<(f64, String, Option<String>)> = records
        .iter()
        .map(|r| {
            let index = match r.get("index") {
                Some(JsValue::Number(n)) => *n,
                _ => panic!("an index"),
            };
            let name = r.get("name").and_then(JsValue::as_str).unwrap().to_owned();
            let check = r
                .get("addressCheck")
                .and_then(JsValue::as_str)
                .map(str::to_owned);
            (index, name, check)
        })
        .collect();
    assert_eq!(
        summary,
        [
            (1_000_000.0, "Old".into(), Some("unchecked".into())),
            (1_000_003.0, "Off".into(), Some("mismatched".into())),
            (1_000_004.0, "Odd".into(), Some("unchecked".into())),
            // The ledger record's index finds the phone's record first.
            (1_000_005.0, "Shadow".into(), Some("unchecked".into())),
        ]
    );
    assert_eq!(records[0].get("path"), Some(&s("44'/60'/0'/0/0")));
    assert_eq!(records[2].get("path"), None);
    assert!(VaultMeta::none().ledger_records_to_check().is_empty());
    assert!(
        meta(r#"{"addresses": {}}"#)
            .ledger_records_to_check()
            .is_empty()
    );
}

/// Three accounts, the last of them hidden.
const ONE_HIDDEN: &str = r#"{"derivedWallets":[{"index":0,"name":"Main Wallet"},{"index":2,"name":"b","address":"0xBB"},{"index":1,"name":"a","address":"0xAA","hidden":true}],"activeWalletIndex":2}"#;

#[test]
fn a_hidden_account_stays_in_the_list() {
    let mut m = meta(ONE_HIDDEN);
    let hidden = |m: &VaultMeta| -> Vec<bool> { m.records().iter().map(is_hidden).collect() };
    let listed = m.listed(|_| Ok::<_, ()>(None)).unwrap();
    assert_eq!(listed.iter().map(is_hidden).collect::<Vec<_>>(), hidden(&m));
    assert_eq!(hidden(&m), [false, false, true]);
    assert!(is_hidden(&m.record(1.0).unwrap()));
    assert_eq!(listed[1].get("hidden"), None);

    for (index, hides, why) in [
        (0.0, true, "Cannot hide the main wallet (index 0)"),
        (2.0, true, "Cannot hide the active wallet"),
        (7.0, true, "Wallet with index 7 does not exist"),
        (7.0, false, "Wallet with index 7 does not exist"),
    ] {
        assert_eq!(m.set_hidden(index, hides), Err(Refusal::new(why)));
    }
    assert_eq!(
        m.set_active(1.0),
        Err(Refusal::new("This account is hidden"))
    );
    assert_eq!(m, meta(ONE_HIDDEN));

    assert!(!m.set_hidden(1.0, true).unwrap().wrote);
    assert!(m.set_hidden(1.0, false).unwrap().wrote);
    let shown = ONE_HIDDEN.replace(r#","hidden":true"#, "");
    assert_eq!(m.value().unwrap().stringify(), shown);
    m.set_active(1.0).unwrap();
    m.set_hidden(2.0, true).unwrap();
    assert_eq!(hidden(&m), [false, true, false]);
    // Its index isn't free.
    let next = m.add_mnemonic(true, &s(""), |_| Ok::<_, ()>(Some(A.to_owned())));
    assert_eq!(
        next.unwrap().value.get("index"),
        Some(&JsValue::Number(3.0))
    );

    let shared = r#"{"derivedWallets":[{"index":0},{"index":1},{"index":1}]}"#;
    let refused = meta(shared).set_hidden(1.0, true).unwrap_err();
    assert_eq!(refused.code, Some(codes::ACCOUNT_INDEX_SHARED));
    let no_file = Err(Refusal::new(NO_VAULT));
    assert_eq!(VaultMeta::none().set_hidden(1.0, true), no_file);
}

#[test]
fn an_order_has_each_account_once() {
    let mut m = meta(ONE_HIDDEN);
    let order = |m: &VaultMeta| -> Vec<JsValue> {
        let records = m.records();
        let index = |record: &JsValue| record.get("index").cloned().unwrap();
        records.iter().map(index).collect()
    };
    let numbers = |indices: &[f64]| {
        indices
            .iter()
            .map(|n| JsValue::Number(*n))
            .collect::<Vec<_>>()
    };
    for wrong in [
        &[][..],
        &[0.0, 1.0],
        &[1.0, 0.0, 2.0],
        &[0.0, 1.0, 1.0],
        &[0.0, 1.0, 2.0, 2.0],
        &[0.0, 1.0, 3.0],
        &[0.0, 1.0, 2.0, 3.0],
    ] {
        assert!(m.reorder(wrong).is_err(), "{wrong:?}");
    }
    assert_eq!(m, meta(ONE_HIDDEN));
    assert!(!m.reorder(&[0.0, 2.0, 1.0]).unwrap().wrote);
    assert!(m.reorder(&[0.0, 1.0, 2.0]).unwrap().wrote);
    assert_eq!(order(&m), numbers(&[0.0, 1.0, 2.0]));
    assert!(is_hidden(&m.records()[1]));
    assert_eq!(m.active_index(), 2.0);
    let twice = r#"{"derivedWallets":[{"index":0},{"index":1},{"index":1}]}"#;
    assert!(meta(twice).reorder(&[0.0, 1.0]).is_err());
    assert_eq!(
        VaultMeta::none().reorder(&[0.0]),
        Err(Refusal::new(NO_VAULT))
    );
}

#[test]
fn the_old_app_s_accounts_are_taken_whole() {
    let old = |index, name: &str, hidden, active| OldAccount {
        index,
        name: name.to_owned(),
        hidden,
        active,
        address: format!("0x{index}"),
    };
    let there = r#"{"createdAt":1,"derivedWallets":[{"index":0,"name":"x"},{"index":9,"name":"y"}],"activeWalletIndex":9,"vaultFile":"f"}"#;
    let long = "\u{1f980}".repeat(40);
    let accounts = [
        old(0, "  ", false, false),
        old(3, " My \u{e4}ccount ", false, true),
        old(1, "", true, false),
        old(2, &long, false, false),
    ];
    let mut m = meta(there);
    m.take_old(&accounts).unwrap();
    let cut = "\u{1f980}".repeat(32);
    assert_eq!(
        m.value().unwrap().stringify(),
        format!(
            r#"{{"createdAt":1,"derivedWallets":[{{"index":0,"name":"Main Wallet","address":"0x0"}},{{"index":3,"name":"My äccount","address":"0x3"}},{{"index":1,"name":"Wallet 2","address":"0x1","hidden":true}},{{"index":2,"name":"{cut}","address":"0x2"}}],"activeWalletIndex":3,"vaultFile":"f"}}"#
        )
    );
    // Again, it comes to the same.
    let taken = m.clone();
    m.take_old(&accounts).unwrap();
    assert_eq!(m, taken);

    let main = || old(0, "", false, true);
    for wrong in [
        &[][..],
        &[old(1, "", false, true)],
        &[old(1, "", false, true), old(0, "", false, false)],
        &[old(0, "", false, false)],
        &[old(0, "", true, true)],
        &[old(0, "", true, false), old(1, "", false, true)],
        &[old(0, "", false, false), old(1, "", true, true)],
        &[main(), old(1, "", false, true)],
        &[main(), old(1, "", false, false), old(1, "", false, false)],
        &[main(), old(1_000_000, "", false, false)],
    ] {
        assert!(m.take_old(wrong).is_err(), "{wrong:?}");
    }
    assert_eq!(m, taken);
    let refused = VaultMeta::none().take_old(&accounts);
    assert_eq!(refused, Err(Refusal::new(NO_VAULT)));
}
