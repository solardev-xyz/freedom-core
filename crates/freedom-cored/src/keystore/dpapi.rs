//! DPAPI's `Unattended` backend on Windows (design 0013, "Backends and
//! dependencies" and "DPAPI's blob"; PRF-7e): the wrapping key sealed by
//! `CryptProtectData` into a blob that the secrets file keeps, and opened
//! from it again by `CryptUnprotectData`. DPAPI keeps nothing in the OS.
//!
//! - **The entropy** is built from the item's id by [`entropy`] alone, for
//!   both calls: the ASCII bytes `freedom-keystore/1 dpapi`, then the id's
//!   16 bytes. A blob made for another item, or under other entropy, or
//!   under none, doesn't open: DPAPI refuses it, and the answer is
//!   `invalidated`. So the helper opens only Freedom's own blobs, each
//!   under its own record's id.
//! - **`create`** seals the key (fc-sys's calls: `CRYPTPROTECT_UI_FORBIDDEN`,
//!   the user's scope, no description) and hands back the blob, which the
//!   answer carries as `sealed`. A blob of 0 bytes (DPAPI's success with no
//!   buffer) or past 1 KiB is `backend`/`blob_form`, and the key goes
//!   nowhere.
//! - **`open`** opens the blob stdin carried, under the id's entropy. What
//!   it opens must be exactly 32 bytes: anything else is
//!   `backend`/`blob_form`. A blob that opens to 32 wrong bytes can't be
//!   told apart here; no entry under such a key opens, and the core answers
//!   that as for any key whose entries don't open under it
//!   (`entry_refused`), deleting nothing.
//! - **`forget`** makes no call: DPAPI keeps no item, so dropping the blob
//!   from the file is the whole forget (0013, "Windows"). The core sends
//!   none; a stray one answers `ok`.
//! - **The error map,** over fc-sys's [`DpapiError`]: a blob DPAPI refuses
//!   is `invalidated`; no security authority within reach is `unavailable`
//!   (`no_authority`); any other code is `backend` (`status`), as the
//!   macOS backend answers an OSStatus it doesn't tell apart.
//! - **Only `Unattended`:** Windows Hello isn't built (Q13b). The helper
//!   checks first; this is the backend's own refusal.
//!
//! The two calls go through [`Calls`]: fc-sys's on Windows ([`Windows`]),
//! and a stand-in in the unit tests, so that everything above is tested on
//! every OS. The real calls' own tests run on Windows.

use fc_keystore::{BackendError, Blob, ItemId, KeyStoreError, Policy};
use fc_sys::dpapi::DpapiError;
use zeroize::Zeroizing;

use super::Answer;
use super::helper::OsStore;

/// What DPAPI's entropy starts with (design 0013, "DPAPI's blob").
pub const ENTROPY_LABEL: &[u8] = b"freedom-keystore/1 dpapi";
/// The entropy's length: the label, then an item id's 16 bytes.
pub const ENTROPY_BYTES: usize = ENTROPY_LABEL.len() + 16;

/// DPAPI's entropy for `item`'s blob, for `create` and `open` alike: the
/// label, then the id's 16 bytes. Not a secret: the id is in the file
/// beside the blob, and in argv. It binds a blob to its record, and to
/// Freedom.
pub fn entropy(item: ItemId) -> [u8; ENTROPY_BYTES] {
    let mut entropy = [0u8; ENTROPY_BYTES];
    entropy[..ENTROPY_LABEL.len()].copy_from_slice(ENTROPY_LABEL);
    entropy[ENTROPY_LABEL.len()..].copy_from_slice(item.as_bytes());
    entropy
}

/// DPAPI's two calls, as fc-sys makes them: `protect` seals `data` under
/// `entropy`, and `unprotect` opens a blob under it.
pub(super) trait Calls {
    fn protect(&self, data: &[u8], entropy: &[u8]) -> Result<Vec<u8>, DpapiError>;
    fn unprotect(&self, blob: &[u8], entropy: &[u8]) -> Result<Zeroizing<Vec<u8>>, DpapiError>;
}

/// fc-sys's calls (PRF-7d), each one FFI call behind a safe function.
#[cfg(windows)]
pub(super) struct Windows;

#[cfg(windows)]
impl Calls for Windows {
    fn protect(&self, data: &[u8], entropy: &[u8]) -> Result<Vec<u8>, DpapiError> {
        fc_sys::dpapi::protect(data, entropy)
    }

    fn unprotect(&self, blob: &[u8], entropy: &[u8]) -> Result<Zeroizing<Vec<u8>>, DpapiError> {
        fc_sys::dpapi::unprotect(blob, entropy)
    }
}

/// The backend over `C`'s calls.
pub(super) struct Dpapi<C>(pub(super) C);

/// This OS's backend, as the helper calls it.
#[cfg(windows)]
pub(super) static NATIVE: Dpapi<Windows> = Dpapi(Windows);

impl<C: Calls> OsStore for Dpapi<C> {
    /// The key sealed into a new blob, under the item's entropy.
    fn create(&self, policy: Policy, item: ItemId, key: &[u8; 32]) -> Result<Option<Blob>, Answer> {
        unattended(policy)?;
        let blob = self
            .0
            .protect(key.as_slice(), &entropy(item))
            .map_err(answer)?;
        Blob::new(blob).map(Some).ok_or_else(blob_form)
    }

    /// The key `blob` holds, opened under the item's entropy.
    fn open(
        &self,
        policy: Policy,
        item: ItemId,
        blob: Option<&Blob>,
    ) -> Result<Zeroizing<[u8; 32]>, Answer> {
        unattended(policy)?;
        // The helper hands every DPAPI open the blob stdin carried.
        let blob = blob.ok_or_else(|| Answer::failed(backend("bad_request"), "bad_request"))?;
        let opened = self
            .0
            .unprotect(blob.as_bytes(), &entropy(item))
            .map_err(answer)?;
        let mut key = Zeroizing::new([0u8; 32]);
        if opened.len() != key.len() {
            return Err(blob_form());
        }
        key.copy_from_slice(&opened);
        Ok(key)
    }

    /// No call: DPAPI keeps no item.
    fn forget(&self, policy: Policy, _item: ItemId) -> Result<(), Answer> {
        unattended(policy)
    }
}

/// Only `Unattended` here (Windows Hello only if Q13b says so).
fn unattended(policy: Policy) -> Result<(), Answer> {
    match policy {
        Policy::Unattended => Ok(()),
        Policy::UserPresence => Err(Answer::failed(
            super::unavailable("unsupported"),
            "unsupported",
        )),
    }
}

fn backend(reason: &'static str) -> KeyStoreError {
    KeyStoreError::Backend(BackendError::new(reason))
}

/// A blob, or an opened key, out of form: 0 or more than 1,024 bytes, or a
/// key that isn't 32.
fn blob_form() -> Answer {
    Answer::failed(backend("blob_form"), "blob_form")
}

/// The answer for a failed call (fc-sys's map, design 0013 "DPAPI's
/// blob").
fn answer(error: DpapiError) -> Answer {
    match error {
        DpapiError::Invalidated(_) => Answer::Failed {
            error: KeyStoreError::Invalidated,
            reason: None,
        },
        DpapiError::NoAuthority(_) => {
            Answer::failed(super::unavailable("no_authority"), "no_authority")
        }
        DpapiError::Other(_) => Answer::failed(backend("status"), "status"),
    }
}

#[cfg(test)]
mod tests {
    use std::cell::RefCell;

    use base64::Engine as _;
    use base64::engine::general_purpose::STANDARD;
    use fc_keystore::{Backend, Capabilities};
    use sha2::{Digest, Sha256};

    use super::super::{LABEL, Op, associated_data, helper};
    use super::*;
    use crate::rng::OsRng;

    const ITEM: &str = "00112233445566778899aabbccddeeff";
    const OTHER: &str = "ffeeddccbbaa99887766554433221100";

    fn item(hex: &str) -> ItemId {
        ItemId::parse(hex).unwrap()
    }

    /// `ERROR_INVALID_DATA`, as DPAPI answers a blob whose MAC fails.
    const INVALID_DATA: u32 = 13;

    /// DPAPI as these tests need it: a blob opens only whole, and only under
    /// the entropy it was made under (a MAC over both), as the real calls'
    /// tests show on Windows. Each call is recorded; `script`, when set,
    /// answers the next call instead.
    #[derive(Default)]
    struct Stand {
        calls: RefCell<Vec<(&'static str, Vec<u8>)>>,
        script: RefCell<Option<Result<Vec<u8>, DpapiError>>>,
    }

    impl Stand {
        fn scripted(answer: Result<Vec<u8>, DpapiError>) -> Stand {
            let stand = Stand::default();
            *stand.script.borrow_mut() = Some(answer);
            stand
        }

        fn calls(&self) -> Vec<(&'static str, Vec<u8>)> {
            self.calls.borrow().clone()
        }

        /// The MAC over the entropy and the data.
        fn mac(entropy: &[u8], data: &[u8]) -> [u8; 32] {
            let mut mac = Sha256::new();
            mac.update(b"stand");
            mac.update((entropy.len() as u32).to_be_bytes());
            mac.update(entropy);
            mac.update(data);
            mac.finalize().into()
        }
    }

    impl Calls for Stand {
        fn protect(&self, data: &[u8], entropy: &[u8]) -> Result<Vec<u8>, DpapiError> {
            self.calls.borrow_mut().push(("protect", entropy.to_vec()));
            if let Some(answer) = self.script.borrow_mut().take() {
                return answer;
            }
            // A header as DPAPI's, the data, then the MAC.
            let mut blob = vec![1, 0, 0, 0];
            blob.extend_from_slice(data);
            blob.extend_from_slice(&Stand::mac(entropy, data));
            Ok(blob)
        }

        fn unprotect(&self, blob: &[u8], entropy: &[u8]) -> Result<Zeroizing<Vec<u8>>, DpapiError> {
            self.calls
                .borrow_mut()
                .push(("unprotect", entropy.to_vec()));
            if let Some(answer) = self.script.borrow_mut().take() {
                return answer.map(Zeroizing::new);
            }
            let refused = Err(DpapiError::from_code(INVALID_DATA));
            if blob.len() < 4 + 32 || blob[..4] != [1, 0, 0, 0] {
                return refused;
            }
            let (data, mac) = blob[4..].split_at(blob.len() - 4 - 32);
            if Stand::mac(entropy, data) != mac {
                return refused;
            }
            Ok(Zeroizing::new(data.to_vec()))
        }
    }

    fn key() -> [u8; 32] {
        std::array::from_fn(|i| (i as u8).wrapping_mul(29).wrapping_add(3))
    }

    fn code(answer: &Answer) -> (&'static str, Option<&str>) {
        let Answer::Failed { error, reason } = answer else {
            panic!("not a failure: {answer:?}");
        };
        (error.code(), reason.as_deref())
    }

    /// The entropy, spelled out apart from the code: the label's 24 ASCII
    /// bytes, then the id's 16.
    #[test]
    fn the_entropy_is_the_label_then_the_items_16_bytes() {
        let mut expected = b"freedom-keystore/1 dpapi".to_vec();
        expected.extend_from_slice(&[
            0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd,
            0xee, 0xff,
        ]);
        assert_eq!(entropy(item(ITEM)).as_slice(), expected.as_slice());
        assert_eq!(ENTROPY_BYTES, 40);
        assert_ne!(entropy(item(ITEM)), entropy(item(OTHER)));
    }

    #[test]
    fn create_seals_the_key_under_the_items_entropy_and_open_opens_it() {
        let dpapi = Dpapi(Stand::default());
        let blob = dpapi
            .create(Policy::Unattended, item(ITEM), &key())
            .unwrap()
            .expect("a blob");
        let opened = dpapi
            .open(Policy::Unattended, item(ITEM), Some(&blob))
            .unwrap();
        assert_eq!(*opened, key());
        let entropy = entropy(item(ITEM)).to_vec();
        assert_eq!(
            dpapi.0.calls(),
            [("protect", entropy.clone()), ("unprotect", entropy)]
        );
    }

    /// A blob changed in one byte, cut short, sent with another item's id,
    /// made under no entropy or under the label alone: `invalidated`, the
    /// stand-in refusing each as DPAPI does.
    #[test]
    fn a_blob_dpapi_refuses_is_invalidated() {
        let dpapi = Dpapi(Stand::default());
        let blob = dpapi
            .create(Policy::Unattended, item(ITEM), &key())
            .unwrap()
            .unwrap();
        let bytes = blob.as_bytes().to_vec();
        let mut cases: Vec<(String, Vec<u8>, ItemId)> = Vec::new();
        for at in [0, bytes.len() / 2, bytes.len() - 1] {
            let mut changed = bytes.clone();
            changed[at] ^= 0x01;
            cases.push((format!("byte {at} changed"), changed, item(ITEM)));
        }
        for len in [bytes.len() - 1, bytes.len() / 2, 1] {
            cases.push((format!("cut to {len}"), bytes[..len].to_vec(), item(ITEM)));
        }
        cases.push(("another item's id".into(), bytes.clone(), item(OTHER)));
        let bare = Stand::default().protect(&key(), &[]).unwrap();
        cases.push(("made under no entropy".into(), bare, item(ITEM)));
        let label = Stand::default().protect(&key(), ENTROPY_LABEL).unwrap();
        cases.push(("made under the label alone".into(), label, item(ITEM)));
        for (case, bytes, item) in cases {
            let blob = Blob::new(bytes).unwrap();
            let refused = dpapi
                .open(Policy::Unattended, item, Some(&blob))
                .unwrap_err();
            assert_eq!(code(&refused), ("invalidated", None), "{case}");
        }
    }

    /// fc-sys's map, as the helper answers it, and as the core reads that
    /// answer: `invalidated`; `unavailable` (`no_authority`), which isn't
    /// definitive; `backend` (`status`).
    #[test]
    fn the_error_map() {
        let cases = [
            (
                0x8009_000B,
                r#"{"ok":false,"error":"invalidated"}"#,
                KeyStoreError::Invalidated,
            ),
            (
                13,
                r#"{"ok":false,"error":"invalidated"}"#,
                KeyStoreError::Invalidated,
            ),
            (
                1722,
                r#"{"ok":false,"error":"unavailable","reason":"no_authority"}"#,
                super::super::unavailable("no_authority"),
            ),
            (
                0x8007_051F,
                r#"{"ok":false,"error":"unavailable","reason":"no_authority"}"#,
                super::super::unavailable("no_authority"),
            ),
            (
                5,
                r#"{"ok":false,"error":"backend","reason":"status"}"#,
                backend("status"),
            ),
            (
                0x8009_0016,
                r#"{"ok":false,"error":"backend","reason":"status"}"#,
                backend("status"),
            ),
        ];
        for (dpapi_code, line, error) in cases {
            for call in ["create", "open"] {
                let dpapi = Dpapi(Stand::scripted(Err(DpapiError::from_code(dpapi_code))));
                let blob = Blob::new(vec![7; 200]).unwrap();
                let answer = match call {
                    "create" => dpapi
                        .create(Policy::Unattended, item(ITEM), &key())
                        .unwrap_err(),
                    _ => dpapi
                        .open(Policy::Unattended, item(ITEM), Some(&blob))
                        .unwrap_err(),
                };
                assert_eq!(answer.text(), line, "{call} {dpapi_code:#x}");
                let Ok(Answer::Failed { error: read, .. }) = Answer::parse(line.as_bytes()) else {
                    panic!("refused: {line}");
                };
                assert_eq!(read, error, "{call} {dpapi_code:#x}");
                assert_eq!(super::super::definitive(&read), None, "{line}");
            }
        }
    }

    /// A blob of 0 bytes (a success with no buffer) or past 1 KiB from
    /// `create`, and an opened key of any length but 32 (none included):
    /// `backend`/`blob_form`. A 1 KiB blob is taken.
    #[test]
    fn a_blob_or_key_of_the_wrong_size_is_blob_form() {
        for (size, taken) in [
            (0, false),
            (1, true),
            (1024, true),
            (1025, false),
            (4096, false),
        ] {
            let dpapi = Dpapi(Stand::scripted(Ok(vec![9; size])));
            let made = dpapi.create(Policy::Unattended, item(ITEM), &key());
            match made {
                Ok(Some(blob)) if taken => assert_eq!(blob.as_bytes().len(), size),
                Err(answer) if !taken => {
                    assert_eq!(code(&answer), ("backend", Some("blob_form")), "{size}");
                }
                other => panic!("{size}: {other:?}"),
            }
        }
        let blob = Blob::new(vec![7; 200]).unwrap();
        for size in [0, 1, 16, 31, 33, 64] {
            let dpapi = Dpapi(Stand::scripted(Ok(vec![5; size])));
            let refused = dpapi
                .open(Policy::Unattended, item(ITEM), Some(&blob))
                .unwrap_err();
            assert_eq!(code(&refused), ("backend", Some("blob_form")), "{size}");
        }
        let dpapi = Dpapi(Stand::scripted(Ok(vec![5; 32])));
        let opened = dpapi
            .open(Policy::Unattended, item(ITEM), Some(&blob))
            .unwrap();
        assert_eq!(*opened, [5; 32]);
    }

    /// `forget` makes no call, and answers done; nothing about the item
    /// changes, so its blob still opens.
    #[test]
    fn forget_makes_no_call() {
        let dpapi = Dpapi(Stand::default());
        let blob = dpapi
            .create(Policy::Unattended, item(ITEM), &key())
            .unwrap()
            .unwrap();
        let before = dpapi.0.calls().len();
        assert_eq!(dpapi.forget(Policy::Unattended, item(ITEM)), Ok(()));
        assert_eq!(dpapi.forget(Policy::Unattended, item(OTHER)), Ok(()));
        assert_eq!(dpapi.0.calls().len(), before);
        assert_eq!(
            *dpapi
                .open(Policy::Unattended, item(ITEM), Some(&blob))
                .unwrap(),
            key()
        );
    }

    #[test]
    fn only_unattended() {
        let dpapi = Dpapi(Stand::default());
        let blob = Blob::new(vec![7; 200]).unwrap();
        let unsupported = ("unavailable", Some("unsupported"));
        let refused = dpapi
            .create(Policy::UserPresence, item(ITEM), &key())
            .unwrap_err();
        assert_eq!(code(&refused), unsupported);
        let refused = dpapi
            .open(Policy::UserPresence, item(ITEM), Some(&blob))
            .unwrap_err();
        assert_eq!(code(&refused), unsupported);
        let refused = dpapi.forget(Policy::UserPresence, item(ITEM)).unwrap_err();
        assert_eq!(code(&refused), unsupported);
        // No blob on an open: the helper never sends one so.
        let refused = dpapi
            .open(Policy::Unattended, item(ITEM), None)
            .unwrap_err();
        assert_eq!(code(&refused), ("backend", Some("bad_request")));
        assert!(dpapi.0.calls().is_empty());
    }

    // ----- Through the helper

    fn dpapi_caps() -> Capabilities {
        Capabilities {
            backend: Some(Backend::Dpapi),
            unattended: true,
            user_presence: false,
        }
    }

    fn ask(store: &Dpapi<Stand>, args: &[&str], stdin: &[u8]) -> Answer {
        let args: Vec<std::ffi::OsString> = args.iter().map(Into::into).collect();
        helper::answer(
            args.into_iter(),
            &mut &stdin[..],
            Some((store, dpapi_caps())),
            &mut OsRng,
        )
        .unwrap()
    }

    fn request(op: &str, item: &str, reply: &str) -> Vec<String> {
        let mut args = vec!["--op", op, "--policy", "unattended", "--item", item];
        if op != "forget" {
            args.extend(["--reply-key", reply]);
        }
        args.into_iter().map(str::to_owned).collect()
    }

    fn refs(args: &[String]) -> Vec<&str> {
        args.iter().map(String::as_str).collect()
    }

    /// The helper with this backend: `create` answers the blob beside the
    /// key, bound to it by its SHA-256; `open` takes that blob on stdin
    /// and opens the same key; a stray `forget` answers `ok` with no call;
    /// the blob opens under its own item's id only.
    #[test]
    fn through_the_helper_the_blob_goes_out_on_create_and_in_on_open() {
        let store = Dpapi(Stand::default());
        let pair = fc_seal::RecipientKey::generate(&mut OsRng).unwrap();
        let reply = STANDARD.encode(pair.public_key());
        let created = ask(&store, &refs(&request("create", ITEM, &reply)), b"");
        let Answer::Key {
            sealed_key,
            blob: Some(blob),
        } = &created
        else {
            panic!("no blob: {created:?}");
        };
        let (enc, ciphertext) = sealed_key.split_at(fc_seal::ENC_LEN);
        let aad = associated_data(Op::Create, item(ITEM), Some(blob));
        assert_eq!(aad[aad.len() - 32..], Sha256::digest(blob.as_bytes())[..]);
        let key = *pair.open_with(enc, ciphertext, LABEL, &aad).unwrap();
        // The blob holds the key the answer sealed, under the item's
        // entropy.
        assert_eq!(store.0.calls(), [("protect", entropy(item(ITEM)).to_vec())]);
        assert_eq!(
            *Dpapi(Stand::default())
                .open(Policy::Unattended, item(ITEM), Some(blob))
                .unwrap(),
            key
        );
        // The answer carries the blob, never the key.
        let text = created.text();
        assert!(text.contains(&blob.base64()));
        assert!(!text.contains(&STANDARD.encode(key)));
        // Opened from stdin, as a fresh helper does.
        let pair = fc_seal::RecipientKey::generate(&mut OsRng).unwrap();
        let reply = STANDARD.encode(pair.public_key());
        let opened = ask(
            &store,
            &refs(&request("open", ITEM, &reply)),
            blob.as_bytes(),
        );
        let Answer::Key {
            sealed_key,
            blob: None,
        } = &opened
        else {
            panic!("not a key: {opened:?}");
        };
        let (enc, ciphertext) = sealed_key.split_at(fc_seal::ENC_LEN);
        let aad = associated_data(Op::Open, item(ITEM), None);
        assert_eq!(*pair.open_with(enc, ciphertext, LABEL, &aad).unwrap(), key);
        // Under another item's id it doesn't open.
        let refused = ask(
            &store,
            &refs(&request("open", OTHER, &reply)),
            blob.as_bytes(),
        );
        assert_eq!(code(&refused), ("invalidated", None));
        // A stray forget: `ok`, no call.
        let calls = store.0.calls().len();
        let forgot = ask(&store, &refs(&request("forget", ITEM, &reply)), b"");
        assert_eq!(forgot, Answer::Done);
        assert_eq!(forgot.text(), r#"{"ok":true}"#);
        assert_eq!(store.0.calls().len(), calls);
        // An open with no blob, or the blob on a create or a forget: refused
        // before any call.
        for (op, stdin) in [
            ("open", &b""[..]),
            ("create", blob.as_bytes()),
            ("forget", blob.as_bytes()),
        ] {
            let refused = ask(&store, &refs(&request(op, ITEM, &reply)), stdin);
            assert_eq!(code(&refused), ("backend", Some("bad_request")), "{op}");
        }
        assert_eq!(store.0.calls().len(), calls);
    }
}
