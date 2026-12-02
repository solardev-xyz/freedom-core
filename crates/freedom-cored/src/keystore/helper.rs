//! `freedom-cored keystore`, the one-shot helper (design 0013, "The helper,
//! `freedom-cored keystore`"):
//!
//! ```text
//! freedom-cored keystore --op <create|open|forget> --policy <unattended|user_presence>
//!                        --item <32 hex> [--reply-key <base64>] [--reason <quick_unlock|export>]
//! ```
//!
//! Main runs it for each `shell.keystore` request, one at a time per
//! profile, and relays its answer: one JSON line on stdout, at most
//! [`MAX_ANSWER_BYTES`](super::MAX_ANSWER_BYTES).
//!
//! - **The request** is argv alone, every field in a fixed form: each flag
//!   once, `--reply-key` (standard base64 of an X25519 public key) for
//!   `create` and `open` only, `--reason` for `open` only, and required for
//!   a `user_presence` one. Anything else is `{ ok: false, error: "backend",
//!   reason: "bad_request" }`, with no call to the OS.
//! - **Stdin** is read to its end before any OS call, at most 1 KiB and one
//!   byte more. Only an `open` on a backend that keeps a blob (DPAPI, 0013
//!   "DPAPI's blob") takes bytes there: 1 to 1,024, the blob it opens. Every
//!   other call takes none. Anything else (bytes with a `create` or a
//!   `forget`, or on a backend that keeps no blob; no blob, or one of 1,025
//!   bytes or more, on a blob backend's `open`) is `bad_request`, with no
//!   OS call. The helper doesn't parse the blob: the OS checks it.
//! - **A blob backend's `create`** hands back the new blob, which the
//!   answer carries as `sealed` beside the key; the seal's associated data
//!   binds its SHA-256, so a key relayed beside another blob doesn't open.
//!   A backend that keeps the item answers with no blob. A backend that
//!   answers otherwise is `backend`/`blob_form`.
//! - **The key** is made here, from the OS's RNG, where it is kept, and
//!   leaves only HPKE-sealed to `--reply-key` ([`super::associated_data`]
//!   binds the op and the item). No wrapping key crosses argv, stdin or
//!   what main relays. The helper's copy is wiped before it exits.
//! - **One call to the OS's key store,** then the answer, then exit. It
//!   runs no program and reads or writes no file. First, before it reads
//!   anything, it refuses child processes, so it can't start one either
//!   (design 0013, T6): on macOS a process limit of zero; on Linux a seccomp
//!   program that refuses only new processes (`execve`, `execveat`,
//!   `fork`, `vfork`, a `clone` without `CLONE_THREAD`; `clone3` answers
//!   `ENOSYS`), since the limit counts threads there and zbus starts some;
//!   on Windows a job that allows one active process, the helper itself
//!   (fc-sys's `Job`, as 0010's services). If that fails, the answer is
//!   `backend`/`confine`, with no OS call. How far it confines itself
//!   beyond that is the qualification gate's (0013).
//! - **The backends:** the macOS Keychain's (`macos`), the Linux Secret
//!   Service's (`secret_service`, PRF-7c), and DPAPI's on Windows (`dpapi`,
//!   PRF-7e: the blob in on stdin for `open`, out in `create`'s answer, and
//!   no call for `forget`).
//! - **No backend yet** (any other OS, and `UserPresence` until
//!   PRF-1c's spike): `{ ok: false, error: "unavailable", reason:
//!   "unsupported" }`, after the form checks and with no OS call. No
//!   backend is ever faked.
//!
//! The exit status is 0 once an answer is written. Main reads the answer,
//! not the status: no line is `backend` (0013, "The answer").

use std::ffi::OsString;
use std::io::{Read, Write};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use fc_keystore::{
    Backend, BackendError, Blob, Capabilities, ItemId, KeyStoreError, Policy, Reason,
};
use rand_core::TryCryptoRng;
use zeroize::Zeroizing;

use super::{Answer, LABEL, Op, SEALED_KEY_BYTES, associated_data};
use crate::exit::Exit;
use crate::rng::OsRng;

/// The most stdin bytes read: DPAPI's bound and one byte more, so an
/// oversized blob shows without reading all of it.
const MAX_STDIN_BYTES: usize = fc_keystore::MAX_BLOB_BYTES + 1;

/// One OS key store, as the helper calls it: the item is named by its id.
/// Each failure is the answer to give.
///
/// A backend that keeps no item (one whose [`Backend::keeps_blob`] is true:
/// DPAPI) hands back a blob from `create` for the secrets file to keep, and
/// `open` gets that blob back; every other backend returns no blob and
/// gets none. The helper checks both sides against the backend's kind.
pub(super) trait OsStore {
    /// Keeps `key` as a new item (an item already there is refused), or,
    /// for a blob backend, seals it into the blob it returns.
    fn create(&self, policy: Policy, item: ItemId, key: &[u8; 32]) -> Result<Option<Blob>, Answer>;
    /// The item's key; a blob backend's from `blob`, the bytes stdin
    /// carried.
    fn open(
        &self,
        policy: Policy,
        item: ItemId,
        blob: Option<&Blob>,
    ) -> Result<Zeroizing<[u8; 32]>, Answer>;
    /// Removes the item; a missing one is `not_found`.
    fn forget(&self, policy: Policy, item: ItemId) -> Result<(), Answer>;
}

/// A request in form.
#[derive(Debug, PartialEq, Eq)]
struct Request {
    op: Op,
    policy: Policy,
    item: ItemId,
    reply_key: Option<[u8; fc_seal::PUBLIC_KEY_LEN]>,
    reason: Option<Reason>,
}

/// The subcommand: `args` are those after `keystore`.
pub fn run(args: impl Iterator<Item = OsString>) -> Exit {
    let answer = if !crate::testhooks::keystore_confine_fails() && refuse_children() {
        let store = native_store();
        answer(args, &mut std::io::stdin().lock(), store, &mut OsRng)
    } else {
        Some(Answer::failed(backend("confine"), "confine"))
    };
    // A test hook stands for a helper killed after the OS stored the item
    // and before it answered: no line, as main would see it.
    let Some(answer) = answer else {
        return Exit::Internal;
    };
    let mut line = answer.text();
    line.push('\n');
    let mut stdout = std::io::stdout().lock();
    match stdout
        .write_all(line.as_bytes())
        .and_then(|()| stdout.flush())
    {
        Ok(()) => Exit::Ok,
        Err(_) => Exit::Internal,
    }
}

/// This OS's key store and what it offers; `None` where it has none yet,
/// or where a test build's hook takes it away
/// (`FREEDOM_CORED_TEST_KEYSTORE_BACKEND=none`). No hook ever gives the
/// helper a backend.
fn native_store() -> Option<(&'static dyn OsStore, Capabilities)> {
    if crate::testhooks::keystore_helper_none() {
        return None;
    }
    #[cfg(target_os = "macos")]
    {
        Some((&super::macos::Keychain, super::capabilities()))
    }
    #[cfg(target_os = "linux")]
    {
        Some((
            &super::secret_service::SecretServiceStore,
            super::capabilities(),
        ))
    }
    #[cfg(windows)]
    {
        Some((&super::dpapi::NATIVE, super::capabilities()))
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux", windows)))]
    {
        None
    }
}

/// On macOS, a process limit of zero: no fork or spawn succeeds from here
/// on (the limit binds every process of the user but root's). Linux counts
/// threads against the same limit, and Windows needs a job object: each
/// has its own means, below.
#[cfg(target_os = "macos")]
fn refuse_children() -> bool {
    use rustix::process::{Resource, Rlimit, setrlimit};
    setrlimit(
        Resource::Nproc,
        Rlimit {
            current: Some(0),
            maximum: Some(0),
        },
    )
    .is_ok()
}

/// On Linux, a seccomp program that refuses new processes and nothing else
/// (fc-service's `children_only`): `RLIMIT_NPROC` counts threads there,
/// zbus and async-io start some, and the services' denylist would refuse
/// the session bus's local socket. Installed on every thread, while this
/// is the only one, before the request is read.
#[cfg(target_os = "linux")]
fn refuse_children() -> bool {
    fc_service::confine::seccomp::refuse_children().is_ok()
}

/// On Windows, a job object that allows one active process, the helper
/// itself, and no breakaway (fc-sys's `Job`, as 0010's services confine
/// themselves; design 0013, T6), nested in any job the helper is in
/// already: libuv puts each child of main in a job of its own, which
/// allows breakaway, and an inner job that doesn't keeps its children in.
/// Once assigned it must read back: the helper in it, and its immediate
/// job allowing one process and no breakaway. The helper's one handle to
/// it closes on return, so nothing here can change its limits; the job
/// lives on while the helper is in it.
#[cfg(windows)]
fn refuse_children() -> bool {
    use fc_sys::windows::{Job, Limits, limit, own_job_limits};
    let one_process = Limits {
        flags: limit::ACTIVE_PROCESS,
        active_processes: 1,
        job_memory: 0,
    };
    let Ok(job) = Job::new() else {
        return false;
    };
    if job.set_limits(one_process).is_err() || job.assign_current_process().is_err() {
        return false;
    }
    let breakaway = limit::BREAKAWAY_OK | limit::SILENT_BREAKAWAY_OK;
    matches!(
        (job.holds_current_process(), own_job_limits()),
        (Ok(true), Ok(own))
            if own.flags & limit::ACTIVE_PROCESS != 0
                && own.active_processes == 1
                && own.flags & breakaway == 0
    )
}

#[cfg(not(any(target_os = "macos", target_os = "linux", windows)))]
fn refuse_children() -> bool {
    true
}

fn backend(reason: &'static str) -> KeyStoreError {
    KeyStoreError::Backend(BackendError::new(reason))
}

fn bad_request() -> Answer {
    Answer::failed(backend("bad_request"), "bad_request")
}

/// The answer to the request in `args`, with `stdin` read first; `None`
/// only for the test hook that leaves no answer.
pub(super) fn answer<R: TryCryptoRng + ?Sized>(
    args: impl Iterator<Item = OsString>,
    stdin: &mut dyn Read,
    store: Option<(&dyn OsStore, Capabilities)>,
    rng: &mut R,
) -> Option<Answer> {
    let request = parse(args);
    // Read before any OS call, whatever the request: bounded, so a stdin
    // that never ends is the deadline's.
    let mut bytes = Zeroizing::new(Vec::new());
    let read = stdin.take(MAX_STDIN_BYTES as u64).read_to_end(&mut bytes);
    let (Some(request), Ok(_)) = (request, read) else {
        return Some(bad_request());
    };
    // The backend that serves this request's policy: without one, no call
    // takes a blob.
    let kind =
        store.and_then(|(_, offered)| offered.backend.filter(|_| offered.offers(request.policy)));
    let Ok(blob) = stdin_blob(request.op, kind, &bytes) else {
        return Some(bad_request());
    };
    let (Some((store, _)), Some(kind)) = (store, kind) else {
        return Some(Answer::failed(
            super::unavailable("unsupported"),
            "unsupported",
        ));
    };
    if let Some(probed) = crate::testhooks::keystore_spawn_probe() {
        return Some(Answer::failed(backend("helper"), probed));
    }
    Some(match serve(&request, kind, blob.as_ref(), store, rng) {
        Ok(answer) => answer?,
        Err(answer) => answer,
    })
}

/// The blob stdin carried, for a request of `op` served by a backend of
/// `kind` (`None`: none serves its policy): 1 to
/// [`fc_keystore::MAX_BLOB_BYTES`] bytes for a blob backend's `open`, which
/// needs them, and none for every other call. `Err` for anything else.
fn stdin_blob(op: Op, kind: Option<Backend>, bytes: &[u8]) -> Result<Option<Blob>, ()> {
    let takes_blob = op == Op::Open && kind.is_some_and(Backend::keeps_blob);
    match (takes_blob, bytes.is_empty()) {
        (false, true) => Ok(None),
        (true, false) => Blob::new(bytes.to_vec()).map(Some).ok_or(()),
        _ => Err(()),
    }
}

/// The one OS call, and the seal. `kind` is the backend's, and `blob` what
/// stdin carried ([`stdin_blob`]).
fn serve<R: TryCryptoRng + ?Sized>(
    request: &Request,
    kind: Backend,
    blob: Option<&Blob>,
    store: &dyn OsStore,
    rng: &mut R,
) -> Result<Option<Answer>, Answer> {
    let (key, blob) = match request.op {
        Op::Create => {
            let mut key = Zeroizing::new([0u8; 32]);
            rng.try_fill_bytes(&mut key[..])
                .map_err(|_| Answer::failed(backend("rng"), "rng"))?;
            let made = store.create(request.policy, request.item, &key)?;
            if crate::testhooks::keystore_exit_after_store() {
                return Ok(None);
            }
            // A blob exactly where the backend keeps one.
            if made.is_some() != kind.keeps_blob() {
                return Err(Answer::failed(backend("blob_form"), "blob_form"));
            }
            (key, made)
        }
        Op::Open => (store.open(request.policy, request.item, blob)?, None),
        Op::Forget => {
            store.forget(request.policy, request.item)?;
            return Ok(Some(Answer::Done));
        }
    };
    let reply_key = request.reply_key.ok_or_else(bad_request)?;
    let aad = associated_data(request.op, request.item, blob.as_ref());
    let sealed = fc_seal::seal_with(&reply_key, &key, LABEL, &aad, rng)
        .map_err(|_| Answer::failed(backend("seal"), "seal"))?;
    let mut sealed_key = [0u8; SEALED_KEY_BYTES];
    sealed_key[..fc_seal::ENC_LEN].copy_from_slice(&sealed.enc);
    sealed_key[fc_seal::ENC_LEN..].copy_from_slice(&sealed.ciphertext);
    Ok(Some(Answer::Key { sealed_key, blob }))
}

/// The request argv spells, in form; `None` for anything else.
fn parse(mut args: impl Iterator<Item = OsString>) -> Option<Request> {
    let (mut op, mut policy, mut item, mut reply_key, mut reason) = (None, None, None, None, None);
    while let Some(flag) = args.next() {
        let value = args.next()?.into_string().ok()?;
        let slot_was_empty = match flag.to_str()? {
            "--op" => op.replace(Op::parse(&value)?).is_none(),
            "--policy" => policy.replace(Policy::parse(&value)?).is_none(),
            "--item" => item.replace(ItemId::parse(&value)?).is_none(),
            "--reply-key" => reply_key.replace(parse_reply_key(&value)?).is_none(),
            "--reason" => reason.replace(Reason::parse(&value)?).is_none(),
            _ => return None,
        };
        if !slot_was_empty {
            return None;
        }
    }
    let request = Request {
        op: op?,
        policy: policy?,
        item: item?,
        reply_key,
        reason,
    };
    let in_form = request.reply_key.is_some() == request.op.returns_key()
        && (request.reason.is_none() || request.op == Op::Open)
        && !(request.op == Op::Open
            && request.policy == Policy::UserPresence
            && request.reason.is_none());
    in_form.then_some(request)
}

/// Standard base64, padded, of a usable X25519 public key.
fn parse_reply_key(text: &str) -> Option<[u8; fc_seal::PUBLIC_KEY_LEN]> {
    if text.len() != fc_seal::PUBLIC_KEY_LEN.div_ceil(3) * 4 {
        return None;
    }
    let bytes = STANDARD.decode(text).ok()?;
    let key = <[u8; fc_seal::PUBLIC_KEY_LEN]>::try_from(bytes.as_slice()).ok()?;
    fc_seal::valid_recipient(&key).then_some(key)
}

#[cfg(test)]
mod tests {
    use std::cell::RefCell;
    use std::collections::BTreeMap;

    use super::*;

    /// An in-memory store for the helper's own logic; never in the binary.
    #[derive(Default)]
    struct Memory {
        items: RefCell<BTreeMap<ItemId, [u8; 32]>>,
        calls: RefCell<usize>,
    }

    impl OsStore for Memory {
        fn create(&self, _: Policy, item: ItemId, key: &[u8; 32]) -> Result<Option<Blob>, Answer> {
            *self.calls.borrow_mut() += 1;
            let mut items = self.items.borrow_mut();
            if items.contains_key(&item) {
                return Err(Answer::failed(backend("duplicate"), "duplicate"));
            }
            items.insert(item, *key);
            Ok(None)
        }

        fn open(
            &self,
            _: Policy,
            item: ItemId,
            blob: Option<&Blob>,
        ) -> Result<Zeroizing<[u8; 32]>, Answer> {
            assert!(blob.is_none(), "a blob for a store that keeps the item");
            *self.calls.borrow_mut() += 1;
            self.items
                .borrow()
                .get(&item)
                .map(|key| Zeroizing::new(*key))
                .ok_or(Answer::Failed {
                    error: KeyStoreError::NotFound,
                    reason: None,
                })
        }

        fn forget(&self, _: Policy, item: ItemId) -> Result<(), Answer> {
            *self.calls.borrow_mut() += 1;
            match self.items.borrow_mut().remove(&item) {
                Some(_) => Ok(()),
                None => Err(Answer::Failed {
                    error: KeyStoreError::NotFound,
                    reason: None,
                }),
            }
        }
    }

    const ITEM: &str = "00112233445566778899aabbccddeeff";

    fn recipient(_seed: u8) -> fc_seal::RecipientKey {
        fc_seal::RecipientKey::generate(&mut OsRng).unwrap()
    }

    fn args(list: &[&str]) -> Vec<OsString> {
        list.iter().map(OsString::from).collect()
    }

    fn ask(store: &Memory, list: &[&str], stdin: &[u8]) -> Answer {
        let caps = Capabilities {
            backend: Some(fc_keystore::Backend::MacosKeychain),
            unattended: true,
            user_presence: false,
        };
        answer(
            args(list).into_iter(),
            &mut &stdin[..],
            Some((store, caps)),
            &mut OsRng,
        )
        .unwrap()
    }

    fn open_key(answer: &Answer, recipient: fc_seal::RecipientKey, op: Op) -> [u8; 32] {
        let Answer::Key { sealed_key, blob } = answer else {
            panic!("not a key: {answer:?}");
        };
        assert!(blob.is_none());
        let (enc, ciphertext) = sealed_key.split_at(fc_seal::ENC_LEN);
        let aad = associated_data(op, ItemId::parse(ITEM).unwrap(), None);
        *recipient.open_with(enc, ciphertext, LABEL, &aad).unwrap()
    }

    fn code(answer: &Answer) -> (&'static str, Option<&str>) {
        let Answer::Failed { error, reason } = answer else {
            panic!("not a failure: {answer:?}");
        };
        (error.code(), reason.as_deref())
    }

    #[test]
    fn create_open_and_forget_through_the_store() {
        let store = Memory::default();
        let r1 = recipient(1);
        let reply = STANDARD.encode(r1.public_key());
        let created = ask(
            &store,
            &[
                "--op",
                "create",
                "--policy",
                "unattended",
                "--item",
                ITEM,
                "--reply-key",
                &reply,
            ],
            b"",
        );
        let key = open_key(&created, r1, Op::Create);
        assert_eq!(store.items.borrow().values().next(), Some(&key));
        // The create answer opens only as a create's, for its item.
        let r2 = recipient(2);
        let reply = STANDARD.encode(r2.public_key());
        let opened = ask(
            &store,
            &[
                "--op",
                "open",
                "--policy",
                "unattended",
                "--item",
                ITEM,
                "--reply-key",
                &reply,
            ],
            b"",
        );
        assert_eq!(open_key(&opened, r2, Op::Open), key);
        let r3 = recipient(3);
        let reply = STANDARD.encode(r3.public_key());
        let opened = ask(
            &store,
            &[
                "--reply-key",
                &reply,
                "--item",
                ITEM,
                "--policy",
                "unattended",
                "--op",
                "open",
            ],
            b"",
        );
        let Answer::Key { sealed_key, .. } = &opened else {
            panic!("not a key");
        };
        let (enc, ct) = sealed_key.split_at(fc_seal::ENC_LEN);
        let other_op = associated_data(Op::Create, ItemId::parse(ITEM).unwrap(), None);
        assert!(r3.open_with(enc, ct, LABEL, &other_op).is_err());
        let forgot = ask(
            &store,
            &["--op", "forget", "--policy", "unattended", "--item", ITEM],
            b"",
        );
        assert_eq!(forgot, Answer::Done);
        let again = ask(
            &store,
            &["--op", "forget", "--policy", "unattended", "--item", ITEM],
            b"",
        );
        assert_eq!(code(&again), ("not_found", None));
        let r4 = recipient(4);
        let reply = STANDARD.encode(r4.public_key());
        let gone = ask(
            &store,
            &[
                "--op",
                "open",
                "--policy",
                "unattended",
                "--item",
                ITEM,
                "--reply-key",
                &reply,
            ],
            b"",
        );
        assert_eq!(code(&gone), ("not_found", None));
        // No answer line carries the key in any spelling.
        for answer in [&created, &opened] {
            let text = answer.text();
            assert!(!text.contains(&STANDARD.encode(key)));
            assert!(!text.contains(&ItemId::from_bytes([0; 16]).hex()));
        }
    }

    #[test]
    fn requests_out_of_form_make_no_os_call() {
        let store = Memory::default();
        let reply = STANDARD.encode(recipient(5).public_key());
        let low_order = STANDARD.encode([0u8; 32]);
        let short = STANDARD.encode([9u8; 31]);
        let cases: Vec<Vec<&str>> = vec![
            vec![],
            vec!["--op", "create"],
            vec!["--op", "create", "--policy", "unattended", "--item", ITEM],
            vec![
                "--op",
                "forget",
                "--policy",
                "unattended",
                "--item",
                ITEM,
                "--reply-key",
                &reply,
            ],
            vec![
                "--op",
                "make",
                "--policy",
                "unattended",
                "--item",
                ITEM,
                "--reply-key",
                &reply,
            ],
            vec![
                "--op",
                "create",
                "--policy",
                "Unattended",
                "--item",
                ITEM,
                "--reply-key",
                &reply,
            ],
            vec![
                "--op",
                "create",
                "--policy",
                "unattended",
                "--item",
                "00112233445566778899AABBCCDDEEFF",
                "--reply-key",
                &reply,
            ],
            vec![
                "--op",
                "create",
                "--policy",
                "unattended",
                "--item",
                ITEM,
                "--reply-key",
                &low_order,
            ],
            vec![
                "--op",
                "create",
                "--policy",
                "unattended",
                "--item",
                ITEM,
                "--reply-key",
                &short,
            ],
            vec![
                "--op",
                "create",
                "--policy",
                "unattended",
                "--item",
                ITEM,
                "--reply-key",
                "!!!",
            ],
            vec![
                "--op",
                "create",
                "--policy",
                "unattended",
                "--item",
                ITEM,
                "--reply-key",
                &reply,
                "--reason",
                "export",
            ],
            vec![
                "--op",
                "forget",
                "--policy",
                "unattended",
                "--item",
                ITEM,
                "--reason",
                "export",
            ],
            vec![
                "--op",
                "open",
                "--policy",
                "unattended",
                "--item",
                ITEM,
                "--reply-key",
                &reply,
                "--reason",
                "unlock",
            ],
            vec![
                "--op",
                "open",
                "--policy",
                "user_presence",
                "--item",
                ITEM,
                "--reply-key",
                &reply,
            ],
            vec![
                "--op",
                "open",
                "--op",
                "open",
                "--policy",
                "unattended",
                "--item",
                ITEM,
                "--reply-key",
                &reply,
            ],
            vec![
                "--op",
                "open",
                "--policy",
                "unattended",
                "--item",
                ITEM,
                "--reply-key",
                &reply,
                "--sealed",
                "AQ==",
            ],
            vec![
                "--op",
                "open",
                "--policy",
                "unattended",
                "--item",
                ITEM,
                "--reply-key",
            ],
        ];
        for case in cases {
            assert_eq!(
                code(&ask(&store, &case, b"")),
                ("backend", Some("bad_request")),
                "{case:?}"
            );
        }
        // Bytes on stdin, for any op: one byte, and DPAPI's bound and more.
        for stdin in [&b"x"[..], &[0u8; MAX_STDIN_BYTES + 10][..]] {
            for case in [
                vec![
                    "--op",
                    "create",
                    "--policy",
                    "unattended",
                    "--item",
                    ITEM,
                    "--reply-key",
                    &reply,
                ],
                vec![
                    "--op",
                    "open",
                    "--policy",
                    "unattended",
                    "--item",
                    ITEM,
                    "--reply-key",
                    &reply,
                ],
                vec!["--op", "forget", "--policy", "unattended", "--item", ITEM],
            ] {
                assert_eq!(
                    code(&ask(&store, &case, stdin)),
                    ("backend", Some("bad_request"))
                );
            }
        }
        assert_eq!(*store.calls.borrow(), 0);
        assert!(store.items.borrow().is_empty());
    }

    #[test]
    fn policies_and_oses_without_a_backend_answer_unsupported() {
        let store = Memory::default();
        let reply = STANDARD.encode(recipient(6).public_key());
        let presence = [
            "--op",
            "open",
            "--policy",
            "user_presence",
            "--item",
            ITEM,
            "--reply-key",
            &reply,
            "--reason",
            "quick_unlock",
        ];
        assert_eq!(
            code(&ask(&store, &presence, b"")),
            ("unavailable", Some("unsupported"))
        );
        let create = [
            "--op",
            "create",
            "--policy",
            "unattended",
            "--item",
            ITEM,
            "--reply-key",
            &reply,
        ];
        let none = answer(args(&create).into_iter(), &mut &b""[..], None, &mut OsRng);
        assert_eq!(
            none.map(|a| a.text()),
            Some(r#"{"ok":false,"error":"unavailable","reason":"unsupported"}"#.to_owned())
        );
        // Still form-checked first.
        let none = answer(args(&create).into_iter(), &mut &b"x"[..], None, &mut OsRng);
        assert_eq!(
            none.map(|a| a.text()),
            Some(r#"{"ok":false,"error":"backend","reason":"bad_request"}"#.to_owned())
        );
        assert_eq!(*store.calls.borrow(), 0);
    }

    #[test]
    fn a_duplicate_item_is_refused() {
        let store = Memory::default();
        let reply = STANDARD.encode(recipient(7).public_key());
        let create = [
            "--op",
            "create",
            "--policy",
            "unattended",
            "--item",
            ITEM,
            "--reply-key",
            &reply,
        ];
        assert!(matches!(ask(&store, &create, b""), Answer::Key { .. }));
        let first = *store.items.borrow().values().next().unwrap();
        assert_eq!(
            code(&ask(&store, &create, b"")),
            ("backend", Some("duplicate"))
        );
        assert_eq!(store.items.borrow().values().next(), Some(&first));
    }

    /// A stand-in for a backend that keeps no item (DPAPI's kind): `create`
    /// hands back a blob of `size` bytes that "seals" the key, `open` takes
    /// a blob and opens only one it made, for that item. Never in the
    /// binary.
    struct BlobStore {
        size: usize,
        /// Each item's blob and key.
        made: RefCell<BTreeMap<ItemId, Made>>,
        calls: RefCell<Vec<(&'static str, Option<usize>)>>,
    }

    type Made = (Vec<u8>, [u8; 32]);

    impl BlobStore {
        fn new(size: usize) -> BlobStore {
            BlobStore {
                size,
                made: RefCell::default(),
                calls: RefCell::default(),
            }
        }

        fn calls(&self) -> usize {
            self.calls.borrow().len()
        }
    }

    impl OsStore for BlobStore {
        fn create(&self, _: Policy, item: ItemId, key: &[u8; 32]) -> Result<Option<Blob>, Answer> {
            self.calls.borrow_mut().push(("create", None));
            let mut bytes = vec![0u8; self.size];
            getrandom::fill(&mut bytes).unwrap();
            self.made.borrow_mut().insert(item, (bytes.clone(), *key));
            Ok(Blob::new(bytes))
        }

        fn open(
            &self,
            _: Policy,
            item: ItemId,
            blob: Option<&Blob>,
        ) -> Result<Zeroizing<[u8; 32]>, Answer> {
            self.calls
                .borrow_mut()
                .push(("open", blob.map(|b| b.as_bytes().len())));
            match (self.made.borrow().get(&item), blob) {
                (Some((made, key)), Some(blob)) if made.as_slice() == blob.as_bytes() => {
                    Ok(Zeroizing::new(*key))
                }
                _ => Err(Answer::Failed {
                    error: KeyStoreError::Invalidated,
                    reason: None,
                }),
            }
        }

        fn forget(&self, _: Policy, _: ItemId) -> Result<(), Answer> {
            self.calls.borrow_mut().push(("forget", None));
            Ok(())
        }
    }

    fn dpapi() -> Capabilities {
        Capabilities {
            backend: Some(fc_keystore::Backend::Dpapi),
            unattended: true,
            user_presence: false,
        }
    }

    fn ask_with(store: &dyn OsStore, caps: Capabilities, list: &[&str], stdin: &[u8]) -> Answer {
        answer(
            args(list).into_iter(),
            &mut &stdin[..],
            Some((store, caps)),
            &mut OsRng,
        )
        .unwrap()
    }

    fn create_args(reply: &str) -> Vec<&str> {
        vec![
            "--op",
            "create",
            "--policy",
            "unattended",
            "--item",
            ITEM,
            "--reply-key",
            reply,
        ]
    }

    fn open_args(reply: &str) -> Vec<&str> {
        vec![
            "--op",
            "open",
            "--policy",
            "unattended",
            "--item",
            ITEM,
            "--reply-key",
            reply,
        ]
    }

    /// A blob backend's stdin: 1 to 1,024 bytes for an `open`, none for a
    /// `create` or a `forget`. Anything else is `bad_request` before any
    /// OS call. (The helper reads decoded bytes: base64's form is the
    /// core's and main's to check, on the text they relay.)
    #[test]
    fn a_blob_backend_takes_its_blob_on_stdin_for_an_open_only() {
        let store = BlobStore::new(200);
        let reply = STANDARD.encode(recipient(8).public_key());
        let forget = ["--op", "forget", "--policy", "unattended", "--item", ITEM];
        let refused = ("backend", Some("bad_request"));
        let too_long = vec![7u8; fc_keystore::MAX_BLOB_BYTES + 1];
        let far_too_long = vec![7u8; 8192];
        // Bytes with a create or a forget.
        for stdin in [&b"x"[..], &[1u8; 200][..]] {
            assert_eq!(
                code(&ask_with(&store, dpapi(), &create_args(&reply), stdin)),
                refused
            );
            assert_eq!(code(&ask_with(&store, dpapi(), &forget, stdin)), refused);
        }
        // An open with its blob missing, of 1,025 bytes, or more.
        for stdin in [&b""[..], &too_long[..], &far_too_long[..]] {
            assert_eq!(
                code(&ask_with(&store, dpapi(), &open_args(&reply), stdin)),
                refused,
                "{} bytes",
                stdin.len()
            );
        }
        assert_eq!(store.calls(), 0, "an OS call for a refused request");
        // 1 and 1,024 bytes reach the OS, as the blob it opens.
        for size in [1, fc_keystore::MAX_BLOB_BYTES] {
            let answer = ask_with(&store, dpapi(), &open_args(&reply), &vec![3u8; size]);
            assert_eq!(code(&answer), ("invalidated", None));
            assert_eq!(store.calls.borrow().last(), Some(&("open", Some(size))));
        }
        // A forget with nothing on stdin reaches it too.
        assert_eq!(ask_with(&store, dpapi(), &forget, b""), Answer::Done);
        assert_eq!(store.calls(), 3);
        // A policy no blob backend serves takes no blob: without one, it's
        // `unsupported`; with one, `bad_request`.
        let presence = [
            "--op",
            "open",
            "--policy",
            "user_presence",
            "--item",
            ITEM,
            "--reply-key",
            &reply,
            "--reason",
            "quick_unlock",
        ];
        assert_eq!(
            code(&ask_with(&store, dpapi(), &presence, b"")),
            ("unavailable", Some("unsupported"))
        );
        assert_eq!(code(&ask_with(&store, dpapi(), &presence, b"x")), refused);
        // A backend that keeps the item takes no blob, not even on an open.
        let keychain = Memory::default();
        assert_eq!(code(&ask(&keychain, &open_args(&reply), b"x")), refused);
        assert_eq!(store.calls(), 3);
        assert_eq!(*keychain.calls.borrow(), 0);
    }

    /// A blob backend's `create` answers its blob beside the key; a 1 KiB
    /// blob's answer fits in 4 KiB; and the blob read back on stdin opens
    /// the key.
    #[test]
    fn a_blob_backends_create_answer_carries_its_blob_bound_to_the_key() {
        use super::super::client::{Taken, take};
        let item = ItemId::parse(ITEM).unwrap();
        for size in [1, 300, fc_keystore::MAX_BLOB_BYTES] {
            let store = BlobStore::new(size);
            let pair = recipient(9);
            let reply = STANDARD.encode(pair.public_key());
            let created = ask_with(&store, dpapi(), &create_args(&reply), b"");
            let text = created.text();
            assert!(
                text.len() < super::super::MAX_ANSWER_BYTES,
                "{size}: {} bytes",
                text.len()
            );
            let (made, key) = store.made.borrow().get(&item).cloned().unwrap();
            let Answer::Key { blob, .. } = &created else {
                panic!("not a key: {created:?}");
            };
            assert_eq!(blob.as_ref().map(Blob::as_bytes), Some(made.as_slice()));
            // The answer as the core reads it: the key, and the blob.
            let parsed = Answer::parse(text.as_bytes()).unwrap();
            let Ok(Taken::Key(opened, Some(kept))) =
                take(Op::Create, item, true, Some(pair), parsed)
            else {
                panic!("{size}: refused");
            };
            assert_eq!(opened.expose(), &key);
            assert_eq!(kept.as_bytes(), made.as_slice());
            // An open with the blob on stdin opens the key, its answer with
            // no blob.
            let pair = recipient(10);
            let reply = STANDARD.encode(pair.public_key());
            let opened = ask_with(&store, dpapi(), &open_args(&reply), &made);
            let Ok(Taken::Key(again, None)) = take(
                Op::Open,
                item,
                false,
                Some(pair),
                Answer::parse(opened.text().as_bytes()).unwrap(),
            ) else {
                panic!("{size}: the open refused");
            };
            assert_eq!(again.expose(), &key);
        }
    }

    /// A create answer whose blob changed on the way doesn't open, even
    /// under the request's own private half.
    #[test]
    fn a_create_answer_whose_blob_changed_on_the_way_doesnt_open() {
        use super::super::client::take;
        let item = ItemId::parse(ITEM).unwrap();
        let store = BlobStore::new(256);
        for change in 0..3 {
            let pair = recipient(11);
            let reply = STANDARD.encode(pair.public_key());
            let created = ask_with(&store, dpapi(), &create_args(&reply), b"");
            store.made.borrow_mut().clear();
            let Answer::Key { sealed_key, blob } = created else {
                panic!("not a key");
            };
            let mut bytes = blob.unwrap().as_bytes().to_vec();
            match change {
                0 => bytes[0] ^= 0x80,
                1 => bytes.truncate(255),
                _ => bytes.push(0),
            }
            let forged = Answer::Key {
                sealed_key,
                blob: Blob::new(bytes),
            };
            assert_eq!(
                take(
                    Op::Create,
                    item,
                    true,
                    Some(pair),
                    Answer::parse(forged.text().as_bytes()).unwrap()
                )
                .err(),
                Some(backend("answer_seal")),
                "change {change}"
            );
        }
    }

    /// A backend whose `create` answers the other kind of blob is
    /// `blob_form`: a blob from one that keeps the item, none from one that
    /// keeps a blob.
    #[test]
    fn a_create_with_the_wrong_kind_of_blob_is_blob_form() {
        let reply = STANDARD.encode(recipient(12).public_key());
        let keychain = Capabilities {
            backend: Some(fc_keystore::Backend::MacosKeychain),
            unattended: true,
            user_presence: false,
        };
        let blob_store = BlobStore::new(64);
        assert_eq!(
            code(&ask_with(&blob_store, keychain, &create_args(&reply), b"")),
            ("backend", Some("blob_form"))
        );
        let item_store = Memory::default();
        assert_eq!(
            code(&ask_with(&item_store, dpapi(), &create_args(&reply), b"")),
            ("backend", Some("blob_form"))
        );
    }
}
