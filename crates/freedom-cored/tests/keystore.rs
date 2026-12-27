//! The key-store helper, `freedom-cored keystore`, and the core's desktop
//! key store over `shell.keystore` (design 0013, PRF-1).
//!
//! - **The helper's contract, on every OS:** a request out of form, or any
//!   byte on stdin, is `bad_request` with no OS call; with no backend
//!   (`FREEDOM_CORED_TEST_KEYSTORE_BACKEND=none` takes macOS's away too, so
//!   these don't depend on which OS has one) it answers `unsupported`; one
//!   line, within 4 KiB. A blob backend's stdin (DPAPI's) is the helper's
//!   unit tests', through a stand-in store.
//! - **The core, on every OS:** where the key store offers no backend (or no
//!   policy), nothing is asked of main. On macOS the test plays main: it
//!   answers the core's `shell.keystore` with forged answers (no keychain
//!   touched) for the refusals and the deadline.
//! - **The OS's own key store,** only where CI made one for the job: on
//!   macOS a temporary keychain made the default (`FREEDOM_TEST_KEYCHAIN`
//!   names it, and the test checks that `security default-keychain` is that
//!   file before touching anything); on Linux a private session bus with its
//!   own gnome-keyring (`FREEDOM_TEST_SECRET_SERVICE` holds the bus's
//!   address, and the test checks it is this process's session bus and not
//!   the user's, [`common::secret_service_bus`]). Create, open, replace and
//!   forget through the helper, a second create of an id refused
//!   (`duplicate`: the Secret Service is searched before each create),
//!   `NotFound` after forget, a helper killed after the store, children
//!   refused, the core end to end through the real helper with no wrapping
//!   key in argv, stdin or what main relays, and 0013's D7 test: all of it
//!   after `serve` has confined itself. Elsewhere these tests return at
//!   once: they never reach the login keychain or keyring.
//! - **Linux, on every run:** the helper refuses child processes but starts
//!   threads (its seccomp program), and with no Secret Service (no session
//!   bus, a socket nothing listens on, a bus with no Secret Service, a
//!   `unixexec:` address whose program the helper may not start) each call
//!   is `unavailable`/`no_service`; through the core, every secret then
//!   stays where it is. The plain test job has no bus: that is the
//!   no-Secret-Service case.
//! - **A locked collection whose prompt is dismissed** is `cancelled`, on a
//!   private bus of its own (`FREEDOM_TEST_SECRET_SERVICE_LOCK`): headless
//!   gnome-keyring dismisses every prompt at once, and its collection can't
//!   be unlocked again.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use serde_json::{Value, json};

use common::BIN;

const ITEM: &str = "0123456789abcdef0123456789abcdef";

/// What main sees of one helper run.
struct Run {
    line: Option<String>,
    /// Everything on stdout, at most 4 KiB and one byte.
    stdout: Vec<u8>,
    status: Option<i32>,
}

/// Runs the helper as main does: argv, stdin the null device or `stdin`'s
/// bytes, at most 4 KiB and one byte read, killed past `deadline`.
fn helper(args: &[&str], stdin: Option<&[u8]>, env: &[(&str, &str)], deadline: Duration) -> Run {
    helper_in(args, stdin, env, &[], deadline)
}

/// [`helper`], with the variables `removed` taken out of its environment.
fn helper_in(
    args: &[&str],
    stdin: Option<&[u8]>,
    env: &[(&str, &str)],
    removed: &[&str],
    deadline: Duration,
) -> Run {
    let mut command = Command::new(BIN);
    for name in removed {
        command.env_remove(name);
    }
    command
        .arg("keystore")
        .args(args)
        .envs(env.iter().copied())
        .stdin(if stdin.is_some() {
            Stdio::piped()
        } else {
            Stdio::null()
        })
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    let mut child = {
        let _spawning = common::spawning();
        command.spawn().unwrap()
    };
    if let Some(bytes) = stdin {
        use std::io::Write;
        let mut pipe = child.stdin.take().unwrap();
        // The helper may answer before reading it all.
        let _ = pipe.write_all(bytes);
    }
    let mut stdout = child.stdout.take().unwrap();
    let reader = std::thread::spawn(move || {
        let mut bytes = Vec::new();
        let _ = (&mut stdout).take(4097).read_to_end(&mut bytes);
        bytes
    });
    let until = Instant::now() + deadline;
    let status = loop {
        if let Some(status) = child.try_wait().unwrap() {
            break status.code();
        }
        if Instant::now() >= until {
            let _ = child.kill();
            let _ = child.wait();
            break None;
        }
        std::thread::sleep(Duration::from_millis(10));
    };
    let stdout = reader.join().unwrap();
    let line = std::str::from_utf8(&stdout)
        .ok()
        .and_then(|text| text.strip_suffix('\n'))
        .filter(|line| !line.contains('\n'))
        .map(str::to_owned);
    Run {
        line,
        stdout,
        status,
    }
}

fn ask(args: &[&str]) -> Run {
    helper(args, None, &[], Duration::from_secs(60))
}

fn answer(run: &Run) -> Value {
    assert!(run.stdout.len() <= 4096, "answer over 4 KiB");
    assert_eq!(run.status, Some(0));
    serde_json::from_str(run.line.as_deref().expect("one line")).unwrap()
}

fn reply_key() -> (fc_seal::RecipientKey, String) {
    use base64::Engine as _;
    let pair = fc_seal::RecipientKey::generate(&mut OsRng).unwrap();
    let public = base64::engine::general_purpose::STANDARD.encode(pair.public_key());
    (pair, public)
}

/// The OS's RNG, for the test's own keys.
struct OsRng;

impl rand_core::TryRng for OsRng {
    type Error = std::convert::Infallible;
    fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
        let mut b = [0u8; 4];
        self.try_fill_bytes(&mut b)?;
        Ok(u32::from_le_bytes(b))
    }
    fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
        let mut b = [0u8; 8];
        self.try_fill_bytes(&mut b)?;
        Ok(u64::from_le_bytes(b))
    }
    fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Self::Error> {
        getrandom::fill(dst).unwrap();
        Ok(())
    }
}

impl rand_core::TryCryptoRng for OsRng {}

/// What the answer's seal binds, written out here apart from the core's:
/// `freedom-keystore/1`, 0, the op, 0, the item.
fn aad(op: &str, item: &str) -> Vec<u8> {
    [
        b"freedom-keystore/1".as_slice(),
        b"\0",
        op.as_bytes(),
        b"\0",
        item.as_bytes(),
    ]
    .concat()
}

/// The wrapping key a `create` or `open` answer carries.
fn opened(answer: &Value, pair: fc_seal::RecipientKey, op: &str, item: &str) -> [u8; 32] {
    use base64::Engine as _;
    assert_eq!(answer["ok"], true, "{answer}");
    let keys: Vec<&String> = answer.as_object().unwrap().keys().collect();
    assert_eq!(keys, ["ok", "key"]);
    let sealed = base64::engine::general_purpose::STANDARD
        .decode(answer["key"].as_str().unwrap())
        .unwrap();
    assert_eq!(sealed.len(), 80);
    *pair
        .open_with(
            &sealed[..32],
            &sealed[32..],
            b"freedom-keystore/1",
            &aad(op, item),
        )
        .expect("the answer opens under the request's key, op and item")
}

fn spellings(key: &[u8]) -> Vec<String> {
    use base64::Engine as _;
    vec![
        key.iter().map(|b| format!("{b:02x}")).collect(),
        key.iter().map(|b| format!("{b:02X}")).collect(),
        base64::engine::general_purpose::STANDARD.encode(key),
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(key),
    ]
}

fn holds(haystack: &[u8], key: &[u8]) -> bool {
    let text = String::from_utf8_lossy(haystack);
    haystack.windows(key.len()).any(|w| w == key)
        || spellings(key).iter().any(|s| text.contains(s.as_str()))
}

#[test]
fn requests_out_of_form_are_bad_requests() {
    let (_, reply) = reply_key();
    let low_order = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";
    let cases: Vec<Vec<&str>> = vec![
        vec![],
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
            "open",
            "--policy",
            "unattended",
            "--item",
            "0123",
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
            low_order,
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
            "open",
            "--policy",
            "unattended",
            "--item",
            ITEM,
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
            "--key",
            "00",
        ],
    ];
    for case in cases {
        let run = ask(&case);
        assert_eq!(
            answer(&run),
            json!({ "ok": false, "error": "backend", "reason": "bad_request" }),
            "{case:?}"
        );
    }
}

#[test]
fn bytes_on_stdin_are_refused_before_any_os_call() {
    let (_, reply) = reply_key();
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
    for stdin in [&b"x"[..], &[7u8; 1025][..], &[7u8; 8192][..]] {
        let run = helper(&create, Some(stdin), &[], Duration::from_secs(60));
        assert_eq!(
            answer(&run),
            json!({ "ok": false, "error": "backend", "reason": "bad_request" })
        );
    }
    // With no backend, the same; and an empty pipe is no bytes, which
    // reaches `unsupported`, so the refusal came first.
    for stdin in [&b"x"[..], &[7u8; 1025][..]] {
        let run = helper(&create, Some(stdin), &[NO_BACKEND], Duration::from_secs(60));
        assert_eq!(answer(&run)["reason"], "bad_request");
    }
    let run = helper(&create, Some(b""), &[NO_BACKEND], Duration::from_secs(60));
    assert_eq!(answer(&run)["reason"], "unsupported");
}

/// The test build's hook that leaves the helper, and the core's key store,
/// no backend on any OS.
const NO_BACKEND: (&str, &str) = ("FREEDOM_CORED_TEST_KEYSTORE_BACKEND", "none");

#[test]
fn oses_and_policies_without_a_backend_answer_unsupported() {
    let (_, reply) = reply_key();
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
    let unsupported = json!({ "ok": false, "error": "unavailable", "reason": "unsupported" });
    assert_eq!(answer(&ask(&presence)), unsupported);
    for args in [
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
        let run = helper(&args, None, &[NO_BACKEND], Duration::from_secs(60));
        assert_eq!(answer(&run), unsupported, "{args:?}");
        assert_eq!(
            run.line.as_deref(),
            Some(r#"{"ok":false,"error":"unavailable","reason":"unsupported"}"#)
        );
    }
}

// ----- The core over `shell.keystore`

fn serve(env: &[(&str, &str)]) -> (tempfile::TempDir, common::Core) {
    let (root, data, locks) = common::dirs();
    let mut all = vec![("FREEDOM_CORED_TEST_METHODS", "1")];
    all.extend_from_slice(env);
    let mut core = common::spawn_env("serve", &data, &locks, &[], &all);
    core.hello();
    (root, core)
}

/// Sends `test.keystore` with `params` as request `id`.
fn call(core: &mut common::Core, id: u64, params: Value) {
    core.send(&common::shell_request(id, "test.keystore", params));
}

/// The next frame: the core's `shell.keystore` request, or the response to
/// `id`.
enum Next {
    Asks(u64, Value),
    Answer(Value),
}

fn next(core: &mut common::Core, id: u64) -> Next {
    loop {
        let message = core.recv();
        if message["type"] == "request" && message["method"] == "shell.keystore" {
            return Next::Asks(message["id"].as_u64().unwrap(), message["params"].clone());
        }
        if message["type"] == "response" && message["id"] == id {
            return Next::Answer(message["result"].clone());
        }
        assert_eq!(message["type"], "event", "{message}");
    }
}

fn respond(core: &mut common::Core, id: u64, result: Value) {
    core.send(&json!({ "type": "response", "id": id, "result": result }));
}

/// Where the key store offers no backend, the core asks main nothing: a
/// create is `unavailable`, and an open of a Keychain key `not_found`. On
/// every OS: the hook takes this OS's backend away, as the runtime has none
/// on a host without one.
#[test]
fn without_a_backend_the_core_asks_nothing() {
    // UserPresence isn't offered on any OS yet.
    let (_root, mut core) = serve(&[]);
    call(
        &mut core,
        2,
        json!({ "op": "create", "policy": "user_presence", "item": ITEM }),
    );
    let Next::Answer(result) = next(&mut core, 2) else {
        panic!("asked main");
    };
    assert_eq!(
        result,
        json!({ "ok": false, "error": "unavailable", "reason": "unsupported" })
    );
    let (_root, mut core) = serve(&[NO_BACKEND]);
    call(
        &mut core,
        2,
        json!({ "op": "create", "policy": "unattended", "item": ITEM }),
    );
    let Next::Answer(result) = next(&mut core, 2) else {
        panic!("asked main");
    };
    assert_eq!(
        result,
        json!({ "ok": false, "error": "unavailable", "reason": "unsupported" })
    );
    call(
        &mut core,
        3,
        json!({ "op": "open", "policy": "unattended", "item": ITEM }),
    );
    let Next::Answer(result) = next(&mut core, 3) else {
        panic!("asked main");
    };
    assert_eq!(result, json!({ "ok": false, "error": "not_found" }));
    call(
        &mut core,
        4,
        json!({ "op": "forget", "policy": "unattended", "item": ITEM }),
    );
    let Next::Answer(result) = next(&mut core, 4) else {
        panic!("asked main");
    };
    assert_eq!(result, json!({ "ok": true }));
}

/// Where the OS offers a backend (macOS and Linux) the test plays main
/// with forged answers: an answer sealed to another key, a long one, an
/// error, and none within the deadline.
#[cfg(any(target_os = "macos", target_os = "linux"))]
#[test]
fn the_core_refuses_answers_not_its_own_and_gives_up_in_time() {
    use base64::Engine as _;
    let b64 = base64::engine::general_purpose::STANDARD;
    let (_root, mut core) = serve(&[("FREEDOM_CORED_TEST_KEYSTORE_DEADLINE_MS", "1500")]);
    let create = json!({ "op": "create", "policy": "unattended", "item": ITEM });
    let mut id = 1;
    let mut ask_core = |core: &mut common::Core, forge: &dyn Fn(&Value) -> Option<Value>| {
        id += 1;
        call(core, id, create.clone());
        let Next::Asks(request, params) = next(core, id) else {
            panic!("didn't ask main");
        };
        assert_eq!(params["op"], "create");
        assert_eq!(params["item"], ITEM);
        if let Some(result) = forge(&params) {
            respond(core, request, result);
        }
        let Next::Answer(result) = next(core, id) else {
            panic!("asked twice");
        };
        (request, result)
    };
    // Sealed to another key.
    let (_, result) = ask_core(&mut core, &|_| {
        let (_, other) = reply_key();
        let other: [u8; 32] = b64.decode(other).unwrap().try_into().unwrap();
        let sealed = fc_seal::seal_with(
            &other,
            &[1; 32],
            b"freedom-keystore/1",
            &aad("create", ITEM),
            &mut OsRng,
        )
        .unwrap();
        Some(
            json!({ "ok": true, "key": b64.encode([sealed.enc.as_slice(), &sealed.ciphertext].concat()) }),
        )
    });
    assert_eq!(
        result,
        json!({ "ok": false, "error": "backend", "reason": "answer_seal" })
    );
    // Sealed to the request's key, but for another op, or another item.
    for (op, item) in [
        ("open", ITEM),
        ("create", "ffffffffffffffffffffffffffffffff"),
    ] {
        let (_, result) = ask_core(&mut core, &|params| {
            let reply: [u8; 32] = b64
                .decode(params["reply_key"].as_str().unwrap())
                .unwrap()
                .try_into()
                .unwrap();
            let sealed = fc_seal::seal_with(
                &reply,
                &[1; 32],
                b"freedom-keystore/1",
                &aad(op, item),
                &mut OsRng,
            )
            .unwrap();
            Some(
                json!({ "ok": true, "key": b64.encode([sealed.enc.as_slice(), &sealed.ciphertext].concat()) }),
            )
        });
        assert_eq!(
            result,
            json!({ "ok": false, "error": "backend", "reason": "answer_seal" }),
            "{op} {item}"
        );
    }
    // Over 4 KiB.
    let (_, result) = ask_core(&mut core, &|_| {
        Some(json!({ "ok": true, "pad": "x".repeat(4096) }))
    });
    assert_eq!(
        result,
        json!({ "ok": false, "error": "backend", "reason": "answer_too_long" })
    );
    // Main's timeout answer, as its executor gives it.
    let (_, result) = ask_core(&mut core, &|_| {
        Some(json!({ "ok": false, "error": "unavailable", "reason": "timeout" }))
    });
    assert_eq!(
        result,
        json!({ "ok": false, "error": "unavailable", "reason": "timeout" })
    );
    // No answer within the deadline: unavailable. The late answer that
    // follows is dropped, and the core goes on.
    let started = Instant::now();
    let (late, result) = ask_core(&mut core, &|_| None);
    assert!(started.elapsed() >= Duration::from_millis(1500));
    assert_eq!(
        result,
        json!({ "ok": false, "error": "unavailable", "reason": "timeout" })
    );
    respond(&mut core, late, json!({ "ok": true }));
    let status = core.call(100, "vault.status", json!({}));
    assert!(status.get("result").is_some(), "{status}");
}

// ----- The OS's own key store: CI's temporary keychain or private bus only

/// Whether CI made this job's key store: a temporary keychain on macOS, a
/// private bus with its own Secret Service on Linux. Each guard panics,
/// before any key-store call, if it names one that isn't the one in use.
fn real_key_store() -> bool {
    temporary_keychain() || common::secret_service_bus()
}

/// Whether the job's key store holds Freedom's item `item`.
fn in_real_key_store(item: &str) -> bool {
    if cfg!(target_os = "macos") {
        in_temporary_keychain(item)
    } else {
        common::secret_service_holds(item)
    }
}

/// This OS's backend, as the core names it.
fn native_backend() -> &'static str {
    if cfg!(target_os = "macos") {
        "macos-keychain"
    } else {
        "secret-service"
    }
}

/// Whether CI made a temporary keychain the default. Panics, before any
/// Keychain call, if it names one that isn't the default: then the login
/// keychain would be used.
fn temporary_keychain() -> bool {
    if !cfg!(target_os = "macos") {
        return false;
    }
    let Some(path) = std::env::var_os("FREEDOM_TEST_KEYCHAIN") else {
        return false;
    };
    let path = PathBuf::from(path);
    let shown = Command::new("security")
        .args(["default-keychain", "-d", "user"])
        .output()
        .unwrap();
    assert!(shown.status.success(), "security default-keychain failed");
    let shown = String::from_utf8(shown.stdout).unwrap();
    let shown = PathBuf::from(shown.trim().trim_matches('"'));
    assert!(
        is_the_keychain(&path, &shown),
        "the default keychain is {shown:?}, not the temporary {path:?}"
    );
    true
}

/// A keychain's path in canonical form: the file itself, symlinks and dot
/// segments resolved, when it exists; else its canonical directory joined
/// with its name, since `security` shows a keychain the Keychain stores as
/// `<name>-db` by `<name>`. `None` for a relative path, or one whose
/// directory doesn't exist.
fn canonical_keychain(path: &Path) -> Option<PathBuf> {
    if !path.is_absolute() {
        return None;
    }
    if let Ok(canonical) = std::fs::canonicalize(path) {
        return Some(canonical);
    }
    let name = path.file_name()?;
    Some(std::fs::canonicalize(path.parent()?).ok()?.join(name))
}

/// Whether `shown`, the default keychain as `security` shows it, is the
/// keychain `expected` names: once both are canonical, the same complete
/// path, or the complete expected path with `-db` appended. Anything else
/// is refused: the same name in another directory, `-db` anywhere else, a
/// relative path, a path that can't be resolved.
fn is_the_keychain(expected: &Path, shown: &Path) -> bool {
    let (Some(expected), Some(shown)) = (canonical_keychain(expected), canonical_keychain(shown))
    else {
        return false;
    };
    let mut stored = expected.clone().into_os_string();
    stored.push("-db");
    shown == expected || shown == stored
}

/// The guard itself, on every OS: complete canonical paths, `-db` on the
/// expected path only.
#[test]
fn the_keychain_guard_compares_complete_canonical_paths() {
    let root = tempfile::tempdir().unwrap();
    let temp = root.path().join("temp");
    let other = root.path().join("other");
    std::fs::create_dir(&temp).unwrap();
    std::fs::create_dir(&other).unwrap();
    let name = "freedom-keystore-test.keychain";
    let expected = temp.join(name);
    // As the Keychain stores a new keychain: `<name>-db`.
    std::fs::write(temp.join(format!("{name}-db")), b"").unwrap();
    std::fs::write(other.join(format!("{name}-db")), b"").unwrap();

    // The exact path, and the exact path with `-db`.
    assert!(is_the_keychain(&expected, &expected));
    assert!(is_the_keychain(&expected, &temp.join(format!("{name}-db"))));
    // Dot segments resolve to the same path.
    assert!(is_the_keychain(
        &expected,
        &other.join("..").join("temp").join(name)
    ));

    // The same name in another directory, with or without `-db`, existing
    // or not: refused. The review's case: a temporary `login.keychain`
    // against the real `login.keychain-db`.
    assert!(!is_the_keychain(&expected, &other.join(name)));
    assert!(!is_the_keychain(
        &expected,
        &other.join(format!("{name}-db"))
    ));
    assert!(!is_the_keychain(
        &temp.join("login.keychain"),
        &other.join("login.keychain-db")
    ));
    // `-db` only on the complete expected path.
    assert!(!is_the_keychain(
        &temp.join(format!("{name}-db")),
        &expected
    ));
    assert!(!is_the_keychain(
        &expected,
        &temp.join("freedom-keystore-test-db.keychain")
    ));
    assert!(!is_the_keychain(
        &expected,
        &temp.join(format!("{name}-db-db"))
    ));
    assert!(!is_the_keychain(
        &expected,
        &temp.join("freedom-keystore-test.keychai")
    ));
    assert!(!is_the_keychain(&expected, &temp));
    // Relative paths, and a directory that doesn't exist: refused.
    assert!(!is_the_keychain(Path::new(name), Path::new(name)));
    let gone = root.path().join("gone").join(name);
    assert!(!is_the_keychain(&gone, &gone));

    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;
        // A symlinked directory and a symlinked file name the same keychain
        // once canonical.
        let alias = root.path().join("alias");
        symlink(&temp, &alias).unwrap();
        assert!(is_the_keychain(&alias.join(name), &expected));
        assert!(is_the_keychain(&expected, &alias.join(name)));
        assert!(is_the_keychain(
            &expected,
            &alias.join(format!("{name}-db"))
        ));
        let link = other.join("link.keychain-db");
        symlink(temp.join(format!("{name}-db")), &link).unwrap();
        assert!(is_the_keychain(&expected, &link));
        // The same name through a link to another directory: refused.
        let other_alias = root.path().join("other-alias");
        symlink(&other, &other_alias).unwrap();
        assert!(!is_the_keychain(&expected, &other_alias.join(name)));
        assert!(!is_the_keychain(
            &expected,
            &other_alias.join(format!("{name}-db"))
        ));
    }
}

/// Whether the temporary keychain itself holds Freedom's item `item`, read
/// with `security` (attributes only, which ask for nothing).
fn in_temporary_keychain(item: &str) -> bool {
    let keychain = std::env::var_os("FREEDOM_TEST_KEYCHAIN").unwrap();
    Command::new("security")
        .args([
            "find-generic-password",
            "-s",
            "baby.freedom.keystore",
            "-a",
            item,
        ])
        .arg(keychain)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .unwrap()
        .success()
}

fn fresh_item() -> String {
    let mut bytes = [0u8; 16];
    getrandom::fill(&mut bytes).unwrap();
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn create(item: &str) -> [u8; 32] {
    let (pair, reply) = reply_key();
    let run = ask(&[
        "--op",
        "create",
        "--policy",
        "unattended",
        "--item",
        item,
        "--reply-key",
        &reply,
    ]);
    let key = opened(&answer(&run), pair, "create", item);
    assert!(!holds(&run.stdout, &key));
    key
}

fn open(item: &str) -> Result<[u8; 32], Value> {
    let (pair, reply) = reply_key();
    let run = ask(&[
        "--op",
        "open",
        "--policy",
        "unattended",
        "--item",
        item,
        "--reply-key",
        &reply,
    ]);
    let answer = answer(&run);
    if answer["ok"] != true {
        return Err(answer);
    }
    let key = opened(&answer, pair, "open", item);
    assert!(!holds(&run.stdout, &key));
    Ok(key)
}

fn forget(item: &str) -> Value {
    answer(&ask(&[
        "--op",
        "forget",
        "--policy",
        "unattended",
        "--item",
        item,
    ]))
}

#[test]
fn the_keychain_creates_opens_replaces_and_forgets() {
    if !real_key_store() {
        return;
    }
    let first = fresh_item();
    assert!(!in_real_key_store(&first));
    let key = create(&first);
    assert!(
        in_real_key_store(&first),
        "the item is in the job's key store"
    );
    assert_eq!(open(&first).unwrap(), key, "a fresh helper opens it");
    // Each create makes a fresh key; a second create of the same id is
    // refused and leaves the first.
    let (_, reply) = reply_key();
    let again = answer(&ask(&[
        "--op",
        "create",
        "--policy",
        "unattended",
        "--item",
        &first,
        "--reply-key",
        &reply,
    ]));
    assert_eq!(
        again,
        json!({ "ok": false, "error": "backend", "reason": "duplicate" })
    );
    assert_eq!(open(&first).unwrap(), key);
    if cfg!(target_os = "linux") {
        // Searched before the create (0013, T7): still one item.
        assert_eq!(common::secret_service_count(&first), 1);
    }
    // A replace: a new key under a new id, then the old one forgotten.
    let second = fresh_item();
    let new_key = create(&second);
    assert_ne!(new_key, key);
    assert_eq!(forget(&first), json!({ "ok": true }));
    assert_eq!(
        open(&first),
        Err(json!({ "ok": false, "error": "not_found" }))
    );
    assert_eq!(open(&second).unwrap(), new_key);
    // Forgetting a missing item answers not_found, which counts as done.
    assert_eq!(forget(&first), json!({ "ok": false, "error": "not_found" }));
    assert_eq!(forget(&second), json!({ "ok": true }));
    assert_eq!(
        open(&second),
        Err(json!({ "ok": false, "error": "not_found" }))
    );
    assert!(!in_real_key_store(&first));
    assert!(!in_real_key_store(&second));
}

#[test]
fn stdin_bytes_leave_the_keychain_untouched() {
    if !real_key_store() {
        return;
    }
    let item = fresh_item();
    let (_, reply) = reply_key();
    let run = helper(
        &[
            "--op",
            "create",
            "--policy",
            "unattended",
            "--item",
            &item,
            "--reply-key",
            &reply,
        ],
        Some(b"blob"),
        &[],
        Duration::from_secs(60),
    );
    assert_eq!(answer(&run)["reason"], "bad_request");
    assert_eq!(
        open(&item),
        Err(json!({ "ok": false, "error": "not_found" }))
    );
}

/// A helper killed after the Keychain stored the item and before it
/// answered: the secrets file's committed state is as it was, its pending
/// item moves into `forget` at the next open, and its forget removes the
/// item.
#[test]
fn a_helper_killed_after_the_store_leaves_a_pending_item_to_forget() {
    use fc_keystore::{Backend, ItemId, Policy, SecretsFile};
    if !real_key_store() {
        return;
    }
    let item = fresh_item();
    let id = ItemId::parse(&item).unwrap();
    let before = SecretsFile::new();
    let backend = Backend::parse(native_backend()).unwrap();
    let pending = before
        .begin_create(Policy::Unattended, backend, id)
        .unwrap();
    let (_, reply) = reply_key();
    let run = helper(
        &[
            "--op",
            "create",
            "--policy",
            "unattended",
            "--item",
            &item,
            "--reply-key",
            &reply,
        ],
        None,
        &[("FREEDOM_CORED_TEST_KEYSTORE_EXIT_AFTER_STORE", "1")],
        Duration::from_secs(60),
    );
    assert_eq!(run.line, None, "no answer");
    assert!(run.stdout.is_empty());
    assert_ne!(run.status, Some(0));
    // The item is in the keychain, and the file names it, uncommitted.
    assert!(open(&item).is_ok());
    assert_eq!(pending.key(Policy::Unattended), None);
    assert_eq!(pending.pending(Policy::Unattended), Some((backend, id)));
    // The next open: pending into forget, then the forget.
    let settled = pending.settle();
    let records = settled.forget_list();
    assert_eq!(records.len(), 1);
    assert_eq!(records[0].item(), id);
    assert_eq!(forget(&item), json!({ "ok": true }));
    let done = settled.forgotten(id);
    assert!(done.items().is_empty());
    assert_eq!(done.text(), before.text());
    assert_eq!(
        open(&item),
        Err(json!({ "ok": false, "error": "not_found" }))
    );
}

#[test]
fn the_helper_cant_start_a_program() {
    if !real_key_store() {
        return;
    }
    let (_, reply) = reply_key();
    let run = helper(
        &[
            "--op",
            "create",
            "--policy",
            "unattended",
            "--item",
            &fresh_item(),
            "--reply-key",
            &reply,
        ],
        None,
        &[("FREEDOM_CORED_TEST_KEYSTORE_SPAWN_PROBE", "1")],
        Duration::from_secs(60),
    );
    assert_eq!(
        answer(&run),
        json!({ "ok": false, "error": "backend", "reason": "no_spawn" })
    );
}

/// The core end to end, the test as main running the real helper for
/// each `shell.keystore`: create, open, forget and `not_found`, and the
/// wrapping key nowhere in the request, argv, stdin or the relayed answer.
#[test]
fn the_core_uses_the_keychain_through_main_and_the_helper() {
    if !real_key_store() {
        return;
    }
    let (_root, mut core) = serve(&[]);
    let item = fresh_item();
    let mut seen: Vec<Vec<u8>> = Vec::new();
    let mut run_one = |core: &mut common::Core, id: u64, params: Value| -> Value {
        call(core, id, params);
        loop {
            match next(core, id) {
                Next::Asks(request, params) => {
                    seen.push(params.to_string().into_bytes());
                    let mut args = vec![
                        "--op".to_owned(),
                        params["op"].as_str().unwrap().to_owned(),
                        "--policy".to_owned(),
                        params["policy"].as_str().unwrap().to_owned(),
                        "--item".to_owned(),
                        params["item"].as_str().unwrap().to_owned(),
                    ];
                    assert!(params.get("sealed").is_none());
                    for (field, flag) in [("reply_key", "--reply-key"), ("reason", "--reason")] {
                        if let Some(value) = params.get(field) {
                            args.push(flag.to_owned());
                            args.push(value.as_str().unwrap().to_owned());
                        }
                    }
                    seen.push(args.join(" ").into_bytes());
                    let refs: Vec<&str> = args.iter().map(String::as_str).collect();
                    let run = helper(&refs, None, &[], Duration::from_secs(60));
                    seen.push(run.stdout.clone());
                    let line: Value = serde_json::from_str(run.line.as_deref().unwrap()).unwrap();
                    respond(core, request, line);
                }
                Next::Answer(result) => return result,
            }
        }
    };
    let created = run_one(
        &mut core,
        2,
        json!({ "op": "create", "policy": "unattended", "item": item }),
    );
    assert_eq!(created["ok"], true, "{created}");
    assert_eq!(created["item"], item.as_str());
    assert_eq!(created["backend"], native_backend());
    let key_hex = created["key"].as_str().unwrap().to_owned();
    let opened = run_one(
        &mut core,
        3,
        json!({ "op": "open", "policy": "unattended", "item": item, "reason": "quick_unlock", "backend": native_backend() }),
    );
    assert_eq!(opened["key"], key_hex.as_str());
    let forgot = run_one(
        &mut core,
        4,
        json!({ "op": "forget", "policy": "unattended", "item": item, "backend": native_backend() }),
    );
    assert_eq!(forgot, json!({ "ok": true }));
    let gone = run_one(
        &mut core,
        5,
        json!({ "op": "open", "policy": "unattended", "item": item, "backend": native_backend() }),
    );
    assert_eq!(gone, json!({ "ok": false, "error": "not_found" }));
    // A forget of the missing item is done, as the trait says.
    let again = run_one(
        &mut core,
        6,
        json!({ "op": "forget", "policy": "unattended", "item": item, "backend": native_backend() }),
    );
    assert_eq!(again, json!({ "ok": true }));
    let key: Vec<u8> = (0..32)
        .map(|i| u8::from_str_radix(&key_hex[2 * i..2 * i + 2], 16).unwrap())
        .collect();
    assert_eq!(seen.len(), 15, "five calls: request, argv, answer each");
    for bytes in &seen {
        assert!(!holds(bytes, &key), "{}", String::from_utf8_lossy(bytes));
    }
}

// ----- Quick unlock through main and the helper (PRF-1c)

/// Main's executor for one `shell.keystore` request: the real helper, run
/// with the request's fields as argv, its line relayed. Returns the op and
/// the item.
fn run_keystore_request(core: &mut common::Core, message: &Value) -> (String, String) {
    let params = &message["params"];
    assert!(params.get("sealed").is_none());
    let op = params["op"].as_str().unwrap().to_owned();
    let item = params["item"].as_str().unwrap().to_owned();
    let mut args = vec![
        "--op".to_owned(),
        op.clone(),
        "--policy".to_owned(),
        params["policy"].as_str().unwrap().to_owned(),
        "--item".to_owned(),
        item.clone(),
    ];
    for (field, flag) in [("reply_key", "--reply-key"), ("reason", "--reason")] {
        if let Some(value) = params.get(field) {
            args.push(flag.to_owned());
            args.push(value.as_str().unwrap().to_owned());
        }
    }
    let refs: Vec<&str> = args.iter().map(String::as_str).collect();
    let run = helper(&refs, None, &[], Duration::from_secs(60));
    let line: Value = serde_json::from_str(run.line.as_deref().unwrap()).unwrap();
    respond(core, message["id"].as_u64().unwrap(), line);
    (op, item)
}

/// Sends a request and plays main until its response.
fn main_call(
    core: &mut common::Core,
    id: u64,
    caller: &str,
    method: &str,
    params: Value,
    asked: &mut Vec<(String, String)>,
) -> Value {
    core.send(&json!({
        "type": "request", "id": id, "method": method, "params": params,
        "context": { "caller": caller },
    }));
    loop {
        let message = core.recv();
        if message["type"] == "request" && message["method"] == "shell.keystore" {
            asked.push(run_keystore_request(core, &message));
        } else if message["type"] == "response" && message["id"] == id {
            return message;
        }
    }
}

/// Quick unlock end to end in the temporary keychain: enroll makes the
/// Keychain item, unlock opens it with the vault locked, a password change
/// re-wraps the credential under the same item, and disable's forget
/// removes it.
#[test]
fn quick_unlock_through_main_and_the_helper() {
    use base64::Engine as _;
    if !real_key_store() {
        return;
    }
    let b64 = |text: &str| base64::engine::general_purpose::STANDARD.encode(text);
    let (_root, mut core) = serve(&[]);
    let mut asked = Vec::new();
    let imported = main_call(
        &mut core,
        2,
        "chrome",
        "vault.import",
        json!({
            "password_b64": b64("testpass1"),
            "mnemonic_b64": b64("abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about"),
        }),
        &mut asked,
    );
    assert!(imported["result"].is_object(), "{imported}");
    let enrolled = main_call(
        &mut core,
        3,
        "shell",
        "quick_unlock.enroll",
        json!({ "password_b64": b64("testpass1") }),
        &mut asked,
    );
    assert_eq!(enrolled["result"], json!({}), "{enrolled}");
    assert_eq!(asked.len(), 1);
    let (op, item) = asked[0].clone();
    assert_eq!(op, "create");
    assert!(in_real_key_store(&item));
    main_call(&mut core, 4, "chrome", "vault.lock", json!({}), &mut asked);
    let unlocked = main_call(
        &mut core,
        5,
        "chrome",
        "quick_unlock.unlock",
        json!({}),
        &mut asked,
    );
    assert!(unlocked["result"]["addresses"].is_object(), "{unlocked}");
    assert_eq!(asked.last().unwrap(), &("open".to_owned(), item.clone()));
    // The re-wrap (design 0013): the new vault's credential under the same
    // item, and quick unlock opens the new vault.
    let changed = main_call(
        &mut core,
        6,
        "chrome",
        "vault.change_password",
        json!({ "password_b64": b64("testpass1"), "new_password_b64": b64("testpass2") }),
        &mut asked,
    );
    assert_eq!(changed["result"], json!({}), "{changed}");
    assert_eq!(asked.last().unwrap(), &("open".to_owned(), item.clone()));
    main_call(&mut core, 7, "chrome", "vault.lock", json!({}), &mut asked);
    let unlocked = main_call(
        &mut core,
        8,
        "chrome",
        "quick_unlock.unlock",
        json!({}),
        &mut asked,
    );
    assert!(unlocked["result"]["addresses"].is_object(), "{unlocked}");
    assert_eq!(asked.last().unwrap(), &("open".to_owned(), item.clone()));
    assert!(!asked.iter().skip(1).any(|(op, _)| op == "create"));
    let disabled = main_call(
        &mut core,
        9,
        "chrome",
        "quick_unlock.disable",
        json!({}),
        &mut asked,
    );
    assert_eq!(disabled["result"], json!({}), "{disabled}");
    // The drain's forget follows the reply.
    while !asked.iter().any(|(op, _)| op == "forget") {
        let message = core.recv();
        if message["type"] == "request" && message["method"] == "shell.keystore" {
            asked.push(run_keystore_request(&mut core, &message));
        }
    }
    assert_eq!(asked.last().unwrap(), &("forget".to_owned(), item.clone()));
    assert!(!in_real_key_store(&item));
}

// ----- Linux: the helper's seccomp program, and no Secret Service

/// The helper refuses child processes and still starts threads (design
/// 0013, T6): its seccomp program refuses `fork`, `vfork`, exec and a
/// process `clone`, and answers `clone3` `ENOSYS` so that threads fall back
/// to `clone`. On every Linux run: the probe runs before any bus call.
#[cfg(target_os = "linux")]
#[test]
fn the_helper_refuses_children_and_starts_threads_on_linux() {
    let (_, reply) = reply_key();
    let run = helper(
        &[
            "--op",
            "create",
            "--policy",
            "unattended",
            "--item",
            &fresh_item(),
            "--reply-key",
            &reply,
        ],
        None,
        &[("FREEDOM_CORED_TEST_KEYSTORE_SPAWN_PROBE", "1")],
        Duration::from_secs(60),
    );
    assert_eq!(
        answer(&run),
        json!({ "ok": false, "error": "backend", "reason": "no_spawn" })
    );
}

/// A session bus's address with nothing behind it, in `dir`.
#[cfg(target_os = "linux")]
fn no_bus(dir: &Path) -> String {
    format!("unix:path={}", dir.join("no-bus").display())
}

/// Each op, for a fresh item.
#[cfg(target_os = "linux")]
fn every_op() -> Vec<Vec<String>> {
    let item = fresh_item();
    let (_, reply) = reply_key();
    let base = |op: &str| {
        vec![
            "--op".to_owned(),
            op.to_owned(),
            "--policy".to_owned(),
            "unattended".to_owned(),
            "--item".to_owned(),
            item.clone(),
        ]
    };
    let mut create = base("create");
    create.extend(["--reply-key".to_owned(), reply.clone()]);
    let mut open = base("open");
    open.extend(["--reply-key".to_owned(), reply]);
    vec![create, open, base("forget")]
}

/// No Secret Service is `unavailable`/`no_service`, the definitive answer
/// (design 0013, T2), for every op: no session bus named and none at
/// `$XDG_RUNTIME_DIR/bus`; a socket nothing listens on; a `unixexec:`
/// address, a transport this build doesn't have (zbus 6 without its
/// `unixexec` feature), so its program is never started (the marker it
/// would write never appears: the seccomp program that would refuse it is
/// what `the_helper_refuses_children_and_starts_threads_on_linux` checks);
/// and, where `dbus-daemon` is
/// installed, a bus of the test's own with no Secret Service on it and
/// nothing it may start for one.
#[cfg(target_os = "linux")]
#[test]
fn no_secret_service_is_no_service() {
    let dir = tempfile::tempdir().unwrap();
    let no_service = json!({ "ok": false, "error": "unavailable", "reason": "no_service" });
    let runtime = dir.path().to_str().unwrap().to_owned();
    let nowhere = no_bus(dir.path());
    let marker = dir.path().join("ran");
    let script = dir.path().join("bus.sh");
    std::fs::write(&script, format!("#!/bin/sh\ntouch {}\n", marker.display())).unwrap();
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).unwrap();
    }
    let unixexec = format!("unixexec:path={}", script.display());
    for args in every_op() {
        let args: Vec<&str> = args.iter().map(String::as_str).collect();
        let unset = helper_in(
            &args,
            None,
            &[("XDG_RUNTIME_DIR", &runtime)],
            &["DBUS_SESSION_BUS_ADDRESS"],
            Duration::from_secs(60),
        );
        assert_eq!(answer(&unset), no_service, "{args:?}");
        for address in [&nowhere, &unixexec] {
            let run = helper(
                &args,
                None,
                &[("DBUS_SESSION_BUS_ADDRESS", address)],
                Duration::from_secs(60),
            );
            assert_eq!(answer(&run), no_service, "{address} {args:?}");
        }
    }
    assert!(!marker.exists(), "the helper started the bus's program");
    if let Some(bus) = PrivateBus::start(dir.path()) {
        for args in every_op() {
            let args: Vec<&str> = args.iter().map(String::as_str).collect();
            let run = helper(
                &args,
                None,
                &[("DBUS_SESSION_BUS_ADDRESS", &bus.address)],
                Duration::from_secs(60),
            );
            assert_eq!(answer(&run), no_service, "{args:?}");
        }
    }
}

/// A `dbus-daemon` of the test's own, with no service directory: a session
/// bus with no Secret Service, and none it can start. `None` where
/// `dbus-daemon` isn't installed.
#[cfg(target_os = "linux")]
struct PrivateBus {
    child: std::process::Child,
    address: String,
}

#[cfg(target_os = "linux")]
impl PrivateBus {
    fn start(dir: &Path) -> Option<PrivateBus> {
        use std::io::BufRead;
        let config = dir.join("bus.conf");
        std::fs::write(
            &config,
            format!(
                "<!DOCTYPE busconfig PUBLIC \"-//freedesktop//DTD D-Bus Bus Configuration 1.0//EN\" \
                 \"http://www.freedesktop.org/standards/dbus/1.0/busconfig.dtd\">\n\
                 <busconfig><type>session</type><listen>unix:dir={}</listen>\
                 <policy context=\"default\"><allow send_destination=\"*\" eavesdrop=\"true\"/>\
                 <allow eavesdrop=\"true\"/><allow own=\"*\"/></policy></busconfig>\n",
                dir.display()
            ),
        )
        .unwrap();
        let mut command = Command::new("dbus-daemon");
        command
            .arg(format!("--config-file={}", config.display()))
            .args(["--nofork", "--print-address=1"])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null());
        let mut child = {
            let _spawning = common::spawning();
            command.spawn().ok()?
        };
        let mut line = String::new();
        std::io::BufReader::new(child.stdout.take().unwrap())
            .read_line(&mut line)
            .unwrap();
        let address = line.trim().to_owned();
        assert!(address.starts_with("unix:"), "{address}");
        Some(PrivateBus { child, address })
    }
}

#[cfg(target_os = "linux")]
impl Drop for PrivateBus {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// With no Secret Service, the core end to end through the real helper:
/// the first `create` (an RPC key's set) is `no_service`, so the key goes
/// into `rpc-api-keys.json`, no `pending` item or record is left, and the
/// start asks the key store nothing more (quick unlock refused with the
/// reason, its status unavailable). Every secret stays where it is (design
/// 0013, T2). On every Linux run.
#[cfg(target_os = "linux")]
#[test]
fn no_secret_service_through_the_core_keeps_each_secret_in_place() {
    use base64::Engine as _;
    let b64 = |text: &str| base64::engine::general_purpose::STANDARD.encode(text);
    let (root, data, locks) = common::dirs();
    let mut core = common::spawn_env(
        "serve",
        &data,
        &locks,
        &[],
        &[("FREEDOM_CORED_TEST_METHODS", "1")],
    );
    core.store_moved = vec!["rpc_api_keys"];
    core.hello();
    let address = no_bus(root.path());
    let env = [("DBUS_SESSION_BUS_ADDRESS", address.as_str())];
    let mut asked = Vec::new();
    let mut id = 1;
    let mut call = |core: &mut common::Core, caller: &str, method: &str, params: Value| {
        id += 1;
        core.send(&json!({
            "type": "request", "id": id, "method": method, "params": params,
            "context": { "caller": caller },
        }));
        loop {
            let message = core.recv();
            if message["type"] == "request" && message["method"] == "shell.keystore" {
                let params = &message["params"];
                asked.push(params["op"].as_str().unwrap().to_owned());
                let line = common::run_keystore_helper(params, &env).unwrap();
                respond(core, message["id"].as_u64().unwrap(), line);
            } else if message["type"] == "response" && message["id"] == id {
                return message;
            }
        }
    };
    let set = call(
        &mut core,
        "chrome",
        "secrets.set_rpc_api_key",
        json!({ "id": "alchemy", "api_key": "k-1" }),
    );
    assert_eq!(
        set["result"]["providers"],
        json!([{ "id": "alchemy", "present": true }]),
        "{set}"
    );
    let file: Value =
        serde_json::from_slice(&std::fs::read(core.grant_root.join("rpc-api-keys.json")).unwrap())
            .unwrap();
    assert_eq!(file["alchemy"]["apiKey"], "k-1");
    let keys = call(&mut core, "shell", "secrets.rpc_api_keys", json!({}));
    assert_eq!(
        keys["result"],
        json!({ "keys": [{ "id": "alchemy", "api_key": "k-1" }] })
    );
    let imported = call(
        &mut core,
        "chrome",
        "vault.import",
        json!({ "password_b64": b64("testpass1"), "mnemonic_b64": b64(ABANDON) }),
    );
    assert!(imported["result"].is_object(), "{imported}");
    let enrolled = call(
        &mut core,
        "shell",
        "quick_unlock.enroll",
        json!({ "password_b64": b64("testpass1") }),
    );
    assert_eq!(
        enrolled["error"]["code"], "key_store_unavailable",
        "{enrolled}"
    );
    assert_eq!(enrolled["error"]["data"]["reason"], "no_service");
    let status = call(&mut core, "chrome", "quick_unlock.status", json!({}));
    assert_eq!(status["result"]["available"], false, "{status}");
    // One create asked, answered `no_service`; nothing after it.
    assert_eq!(asked, ["create"]);
    let secrets = match std::fs::read(data.join("secrets.json")) {
        Ok(bytes) => fc_keystore::SecretsFile::parse(&bytes).unwrap(),
        Err(_) => fc_keystore::SecretsFile::new(),
    };
    assert!(secrets.items().is_empty(), "{:?}", secrets.items());
}

#[cfg(target_os = "linux")]
const ABANDON: &str =
    "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";

// ----- The Secret Service's own cases, on CI's private bus

/// Locks the private bus's default collection, with secret-service itself.
#[cfg(target_os = "linux")]
fn lock_default_collection() {
    use secret_service::{EncryptionType, blocking::SecretService};
    let service = SecretService::connect(EncryptionType::Plain).unwrap();
    let collection = service.get_default_collection().unwrap();
    collection.lock().unwrap();
    assert!(collection.is_locked().unwrap());
}

/// A locked collection whose unlock prompt is dismissed is `cancelled`
/// (design 0013): an `open` and a `forget` of an item in it, and a `create`
/// (which unlocks the default collection first), each answer `cancelled`
/// with nothing stored or removed; through the core, quick unlock is
/// `key_store_cancelled` and its entry stays. gnome-keyring with no
/// prompter, as CI runs it, dismisses each prompt at once. Only on a bus of
/// its own (`FREEDOM_TEST_SECRET_SERVICE_LOCK`), since the collection
/// can't be unlocked again without a prompt.
#[cfg(target_os = "linux")]
#[test]
fn a_locked_collection_whose_prompt_is_dismissed_is_cancelled() {
    use base64::Engine as _;
    if !common::secret_service_bus()
        || std::env::var_os("FREEDOM_TEST_SECRET_SERVICE_LOCK").is_none()
    {
        return;
    }
    let b64 = |text: &str| base64::engine::general_purpose::STANDARD.encode(text);
    let cancelled = json!({ "ok": false, "error": "cancelled", "reason": "dismissed" });
    // Quick unlock enrolled while the collection is open.
    let (_root, mut core) = serve(&[]);
    let mut asked = Vec::new();
    let imported = main_call(
        &mut core,
        2,
        "chrome",
        "vault.import",
        json!({ "password_b64": b64("testpass1"), "mnemonic_b64": b64(ABANDON) }),
        &mut asked,
    );
    assert!(imported["result"].is_object(), "{imported}");
    let enrolled = main_call(
        &mut core,
        3,
        "shell",
        "quick_unlock.enroll",
        json!({ "password_b64": b64("testpass1") }),
        &mut asked,
    );
    assert_eq!(enrolled["result"], json!({}), "{enrolled}");
    let enrolled_item = asked[0].1.clone();
    let item = fresh_item();
    let key = create(&item);
    lock_default_collection();
    // The helper: each op's prompt dismissed.
    assert_eq!(open(&item), Err(cancelled.clone()));
    assert_eq!(forget(&item), cancelled);
    assert!(in_real_key_store(&item));
    let other = fresh_item();
    let (_, reply) = reply_key();
    let made = answer(&ask(&[
        "--op",
        "create",
        "--policy",
        "unattended",
        "--item",
        &other,
        "--reply-key",
        &reply,
    ]));
    assert_eq!(made, cancelled);
    assert!(!in_real_key_store(&other));
    // The core: `key_store_cancelled`, and nothing deleted.
    main_call(&mut core, 4, "chrome", "vault.lock", json!({}), &mut asked);
    let unlock = main_call(
        &mut core,
        5,
        "chrome",
        "quick_unlock.unlock",
        json!({}),
        &mut asked,
    );
    assert_eq!(unlock["error"]["code"], "key_store_cancelled", "{unlock}");
    let status = main_call(
        &mut core,
        6,
        "chrome",
        "quick_unlock.status",
        json!({}),
        &mut asked,
    );
    assert_eq!(status["result"]["enabled"], true, "{status}");
    assert!(in_real_key_store(&enrolled_item));
    assert_eq!(key.len(), 32);
}

/// 0013's D7 test: through the helper, the `Unattended` key is created,
/// opened, replaced and forgotten after `serve` has confined itself, while
/// the confined `serve` itself can't reach the session bus's socket (on
/// Linux; its confinement refuses local sockets) nor start a program.
#[test]
fn the_key_store_works_after_serve_confines_itself() {
    if !real_key_store() {
        return;
    }
    let (_root, data, locks) = common::dirs();
    let mut core = common::spawn_env(
        "serve",
        &data,
        &locks,
        &[],
        &[("FREEDOM_CORED_TEST_METHODS", "1")],
    );
    let hello = core.hello();
    let report = &hello["result"]["confinement"];
    assert_eq!(report["exec"], "enforced", "{report}");
    let bus = std::env::var("DBUS_SESSION_BUS_ADDRESS").unwrap_or_default();
    if let Some(path) = bus
        .strip_prefix("unix:path=")
        .map(|rest| rest.split(',').next().unwrap())
    {
        let probe = core.call(2, "test.probe", json!({ "op": "unix", "path": path }));
        assert_eq!(probe["result"]["ok"], false, "{probe}");
    }
    let probe = core.call(3, "test.probe", json!({ "op": "exec", "path": BIN }));
    assert_eq!(probe["result"]["ok"], false, "{probe}");
    let run_one = |core: &mut common::Core, id: u64, params: Value| -> Value {
        call(core, id, params);
        loop {
            match next(core, id) {
                Next::Asks(request, params) => {
                    let line = common::run_keystore_helper(&params, &[]).unwrap();
                    respond(core, request, line);
                }
                Next::Answer(result) => return result,
            }
        }
    };
    let first = fresh_item();
    let created = run_one(
        &mut core,
        10,
        json!({ "op": "create", "policy": "unattended", "item": first }),
    );
    assert_eq!(created["ok"], true, "{created}");
    assert_eq!(created["backend"], native_backend());
    let opened = run_one(
        &mut core,
        11,
        json!({ "op": "open", "policy": "unattended", "item": first, "backend": native_backend() }),
    );
    assert_eq!(opened["key"], created["key"]);
    // The replace: a new key under a new id, then the old one forgotten.
    let second = fresh_item();
    let replaced = run_one(
        &mut core,
        12,
        json!({ "op": "create", "policy": "unattended", "item": second }),
    );
    assert_eq!(replaced["ok"], true, "{replaced}");
    assert_ne!(replaced["key"], created["key"]);
    let forgot = run_one(
        &mut core,
        13,
        json!({ "op": "forget", "policy": "unattended", "item": first, "backend": native_backend() }),
    );
    assert_eq!(forgot, json!({ "ok": true }));
    assert!(!in_real_key_store(&first));
    let gone = run_one(
        &mut core,
        14,
        json!({ "op": "open", "policy": "unattended", "item": first, "backend": native_backend() }),
    );
    assert_eq!(gone, json!({ "ok": false, "error": "not_found" }));
    let opened = run_one(
        &mut core,
        15,
        json!({ "op": "open", "policy": "unattended", "item": second, "backend": native_backend() }),
    );
    assert_eq!(opened["key"], replaced["key"]);
    let forgot = run_one(
        &mut core,
        16,
        json!({ "op": "forget", "policy": "unattended", "item": second, "backend": native_backend() }),
    );
    assert_eq!(forgot, json!({ "ok": true }));
    assert!(!in_real_key_store(&second));
}
