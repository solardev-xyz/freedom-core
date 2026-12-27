//! `nodes.adopt_bee_password` (design 0013, "#946's seal, read by the
//! core"; PRF-7h): #946's sealed password, or `config.yaml`'s `password:`
//! line, adopted into the profile's secrets file as the entry for the
//! keystore on disk, and the hand-off that then serves it.
//!
//! The test plays main over the Bee harness (`common/bee.rs`). An identity
//! "written while no key store answered" is a Bee write under the `none`
//! backend, which keeps its password on `config.yaml`'s line (PRF-7g), then
//! a core with the key store: the keystore has no entry, as on a profile
//! from before PRF-7. `vectors/bee-seal.json` (PRF-7f) gives #946's seal
//! records, the serde_yaml fixture's lines, and two keystores with their
//! passwords.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

#[path = "common/bee.rs"]
mod bee;
mod common;

use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use bee::*;
use serde_json::{Value, json};

const METHOD: &str = "nodes.adopt_bee_password";

/// `vectors/bee-seal.json`.
fn vectors() -> Value {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../vectors/bee-seal.json");
    serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap()
}

/// One of the vectors' keystores: its text, SHA-256 and password.
struct Keystore {
    text: String,
    sha256: String,
    password: String,
}

fn keystore(v: &Value, id: &str) -> Keystore {
    let k = v["keystores"]
        .as_array()
        .unwrap()
        .iter()
        .find(|k| k["id"] == id)
        .unwrap();
    Keystore {
        text: k["text"].as_str().unwrap().to_owned(),
        sha256: k["sha256"].as_str().unwrap().to_owned(),
        password: k["password"].as_str().unwrap().to_owned(),
    }
}

/// How main asks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Form {
    Seal,
    Line,
}

/// A seal record of #946's form, bound to `digest` (null: no keystore).
/// The core never opens its ciphertext.
fn record(digest: Option<&str>) -> String {
    json!({ "version": 2, "ciphertext": "djExNzQ2NTczNzQ3MDYxNzM3Mw==", "keystoreSha256": digest })
        .to_string()
}

fn seal_params(m: &Main, record: &str, password: &str) -> Value {
    json!({ "data_dir": m.bee, "record": record, "password_b64": STANDARD.encode(password) })
}

fn line_params(m: &Main) -> Value {
    json!({ "data_dir": m.bee, "from_config": true })
}

/// An adoption from a seal: `None` if the core exited first.
fn try_seal(m: &mut Main, record: &str, password: &str) -> Option<Value> {
    let params = seal_params(m, record, password);
    m.try_call(METHOD, params)
}

fn adopt_seal(m: &mut Main, record: &str, password: &str) -> Value {
    let reply = try_seal(m, record, password).expect("the core exited");
    assert!(!reply.to_string().contains(password), "{reply}");
    reply
}

fn adopt_line(m: &mut Main) -> Value {
    let params = line_params(m);
    m.call(METHOD, params)
}

fn assert_adopted(reply: &Value) {
    assert_eq!(reply["result"], json!({}), "{reply}");
}

fn assert_refused(reply: &Value, reason: &str) {
    assert_eq!(reply["error"]["code"], "not_found", "{reply}");
    assert_eq!(reply["error"]["data"]["reason"], reason, "{reply}");
}

/// The keystore `text` at `keys/swarm.key`.
fn place(m: &Main, text: &str) {
    std::fs::create_dir_all(m.bee.join("keys")).unwrap();
    std::fs::write(m.keystore(), text).unwrap();
}

fn write_config(m: &Main, text: &str) {
    std::fs::create_dir_all(&m.bee).unwrap();
    std::fs::write(m.bee.join("config.yaml"), text).unwrap();
}

/// The secrets file's bytes, if there is one.
fn secrets_bytes(m: &Main) -> Option<Vec<u8>> {
    std::fs::read(m.data.join("secrets.json")).ok()
}

/// Starts the next case afresh: no entry, no key (the keychain keeps its
/// items, and each case's `create` makes a new one).
fn forget_entries(m: &Main) {
    let _ = std::fs::remove_file(m.data.join("secrets.json"));
}

/// The password on `config.yaml`'s line, as a write under no key store
/// writes it (64 hex digits, plain).
fn line_password(config: &str) -> String {
    config
        .lines()
        .find_map(|line| line.strip_prefix("password: "))
        .unwrap_or_else(|| panic!("{config}"))
        .to_owned()
}

/// A profile whose keystore has no entry: an identity written while no key
/// store answered (its password on the line), then a core with the key
/// store, unlocked. Its keystore's password.
fn unadopted(m: &mut Main) -> String {
    m.backend = "none";
    m.start(&[]);
    m.unlock();
    let written = m.write("op-0", None).unwrap();
    assert_eq!(written["result"]["status"], "installed", "{written}");
    let password = line_password(&m.config());
    assert!(m.opens(&password));
    m.backend = "secret-service";
    m.start(&[]);
    m.unlock();
    assert!(m.entries().is_empty());
    password
}

/// The hand-off's password, its file then done.
fn handed(m: &mut Main) -> String {
    let (path, password) = handed_off(&m.handoff(RUN));
    assert_eq!(m.done(&path)["result"], json!({}));
    password
}

/// Ant's start as main makes it (design 0013, "At each Ant start"): the
/// hand-off, and where it answers `not_found`, the adoption (`form`, the
/// seal of `seal`'s digest with `password`, or the line), then the hand-off
/// again. The password handed.
fn ant_start(m: &mut Main, form: Form, seal: &str, password: &str) -> String {
    let reply = m.handoff(RUN);
    let reply = if reply["error"]["code"] == "not_found" {
        let adopted = match form {
            Form::Seal => adopt_seal(m, &record(Some(seal)), password),
            Form::Line => adopt_line(m),
        };
        assert_adopted(&adopted);
        m.handoff(RUN)
    } else {
        reply
    };
    let (path, handed) = handed_off(&reply);
    m.done(&path);
    handed
}

/// Design 0013, "#946's seal, read by the core": main sends the seal's
/// text and the password it opened; the core checks the record (fc-bee, as
/// `readSeal`), its digest against `swarm.key` as it is now and the
/// password with one scrypt run, then writes the entry bound to the
/// keystore. The seal stays, `config.yaml` isn't touched, and the hand-off
/// serves the adopted password. Asked again, it answers `{}` with nothing
/// written: the keystore has its entry.
#[test]
fn a_seal_is_adopted_and_handed_off() {
    let mut m = Main::new("secret-service");
    let password = unadopted(&mut m);
    let digest = m.digest().unwrap();
    let seal = record(Some(&digest));
    std::fs::write(m.seal(), &seal).unwrap();
    let config = m.config();
    assert_eq!(m.handoff(RUN)["error"]["code"], "not_found");

    assert_adopted(&adopt_seal(&mut m, &seal, &password));
    assert_eq!(m.entries(), [(ENTRY.to_owned(), digest.clone())]);
    assert_eq!(std::fs::read_to_string(m.seal()).unwrap(), seal);
    assert_eq!(m.config(), config);
    assert_eq!(handed(&mut m), password);

    // Adopted once: asked again, with any password, nothing is written.
    let file = secrets_bytes(&m);
    let calls = m.keychain.calls.len();
    assert_adopted(&adopt_seal(&mut m, &seal, "another password"));
    assert_adopted(&adopt_line(&mut m));
    assert_eq!(secrets_bytes(&m), file);
    assert!(
        m.keychain.calls[calls..].iter().all(|op| op == "open"),
        "{:?}",
        m.keychain.calls
    );
    assert_eq!(handed(&mut m), password);
}

/// Design 0013, "#946's seal, read by the core", and PRF-7f's vectors:
/// every seal record of `bee-seal.json`, in each world it names (no
/// keystore, and each keystore), is adopted where `readSeal` reads it and
/// its digest names that world's keystore, and refused otherwise: a record
/// `readSeal` refuses (and the one nested past fc-json's 512 levels, the
/// `json-depth` deviation) isn't a seal, and one bound elsewhere is another
/// keystore's. With no keystore, no scrypt runs, and any password serves.
#[test]
fn every_seal_record_of_the_vectors_is_adopted_as_read_seal_reads_it() {
    let v = vectors();
    let mut m = Main::new("secret-service");
    m.start(&[]);
    let records = v["records"].as_array().unwrap();
    let mut counts = (0, 0, 0);
    for world in ["none", "ascii", "unicode-nfc"] {
        let (digest, password) = match world {
            "none" => {
                std::fs::create_dir_all(&m.bee).unwrap();
                let _ = std::fs::remove_file(m.keystore());
                ("none".to_owned(), "any password at all".to_owned())
            }
            id => {
                let k = keystore(&v, id);
                place(&m, &k.text);
                (k.sha256, k.password)
            }
        };
        for r in records {
            let id = r["id"].as_str().unwrap();
            let text = r["text"].as_str().unwrap();
            let not_a_seal = match &r["deviation"] {
                Value::Null => r["read_seal"].get("error").is_some(),
                _ => r["core"].is_null(),
            };
            let binds = r["binds"]
                .as_array()
                .is_some_and(|b| b.iter().any(|w| w == world));
            let reply = adopt_seal(&mut m, text, &password);
            if not_a_seal {
                assert_refused(&reply, "not_a_seal");
                counts.0 += 1;
            } else if binds {
                assert_adopted(&reply);
                assert_eq!(
                    m.entries(),
                    [(ENTRY.to_owned(), digest.clone())],
                    "{world}: {id}"
                );
                assert_eq!(handed(&mut m), password, "{world}: {id}");
                forget_entries(&m);
                counts.1 += 1;
            } else {
                assert_refused(&reply, "other_keystore");
                counts.2 += 1;
            }
            assert!(m.entries().is_empty(), "{world}: {id}");
        }
    }
    // 46 records aren't seals, 27 are; each seal binds one world.
    assert_eq!(counts, (46 * 3, 27, 27 * 2), "{counts:?}");
}

/// Design 0013, "#946's seal, read by the core", step 2, and PRF-7f's
/// fixture: every `password:` line of `bee-seal.json` (the serde_yaml
/// fixture's 86 cases and the generator's own), in a node with no keystore
/// (so no scrypt, and any password serves): a line fc-bee decodes is
/// adopted, and the hand-off serves exactly the decoded password; one it
/// keeps as it stands (`raw`, the 12 serde_yaml decodes among them) is
/// `line_form`, and no password `no_line`. `config.yaml` is never touched.
#[test]
fn every_password_line_of_the_fixture_is_adopted_as_ant_reads_it() {
    let v = vectors();
    let mut m = Main::new("secret-service");
    m.start(&[]);
    let lines = &v["config_password"];
    let cases = lines["cases"]
        .as_array()
        .unwrap()
        .iter()
        .chain(lines["extra"].as_array().unwrap());
    let mut counts = (0, 0, 0);
    let mut serde_yaml_reads = 0;
    for case in cases {
        let text = case["text"].as_str().unwrap();
        write_config(&m, text);
        let reply = adopt_line(&mut m);
        match case["decoded"]["kind"].as_str().unwrap() {
            "value" => {
                assert_adopted(&reply);
                let value = case["decoded"]["value"].as_str().unwrap();
                // Never in the reply (a short value could match its frame).
                assert!(value.len() < 8 || !reply.to_string().contains(value));
                assert_eq!(m.entries(), [(ENTRY.to_owned(), "none".to_owned())]);
                assert_eq!(handed(&mut m), value, "{text:?}");
                forget_entries(&m);
                counts.0 += 1;
            }
            "raw" => {
                assert_refused(&reply, "line_form");
                if case["serdeYaml"]["kind"] == "value" {
                    serde_yaml_reads += 1;
                }
                counts.1 += 1;
            }
            "none" => {
                assert_refused(&reply, "no_line");
                counts.2 += 1;
            }
            other => panic!("{other}"),
        }
        assert!(m.entries().is_empty(), "{text:?}");
        assert_eq!(
            std::fs::read_to_string(m.bee.join("config.yaml")).unwrap(),
            text
        );
    }
    assert_eq!(serde_yaml_reads, 12);
    assert_eq!(counts, (90, 56, 14), "{counts:?}");
    // No config.yaml at all: no line either.
    std::fs::remove_file(m.bee.join("config.yaml")).unwrap();
    assert_refused(&adopt_line(&mut m), "no_line");
}

/// Design 0013, step 2 with a keystore: the line's password opens it with
/// one scrypt run (NFKC-normalized, as ethers does), whatever form the line
/// gives it in; one that doesn't is `wrong_password`. The line a write left
/// while no key store answered is adopted, and `config.yaml` keeps it for
/// main to drop.
#[test]
fn a_line_is_adopted_where_the_keystore_opens_with_it() {
    let v = vectors();
    let mut m = Main::new("secret-service");
    let password = unadopted(&mut m);
    let config = m.config();
    assert_adopted(&adopt_line(&mut m));
    assert_eq!(m.config(), config);
    assert_eq!(m.entries(), [(ENTRY.to_owned(), m.digest().unwrap())]);
    assert_eq!(handed(&mut m), password);

    let ascii = keystore(&v, "ascii");
    let unicode = keystore(&v, "unicode-nfc");
    for (k, line) in [
        (&ascii, "password: testpass\n".to_owned()),
        (
            &ascii,
            "api-addr: :1\r\npassword: \"testpass\" # sealed\r\n".to_owned(),
        ),
        (
            &ascii,
            "password:   'testpass'   \ndata-dir: /x\n".to_owned(),
        ),
        (&unicode, format!("password: \"{}\"\n", unicode.password)),
        // NFD: the keystore was made under the NFKC form.
        (
            &unicode,
            "password: Cafe\u{301}-\u{1f510}-password\n".to_owned(),
        ),
    ] {
        forget_entries(&m);
        place(&m, &k.text);
        write_config(&m, &line);
        assert_adopted(&adopt_line(&mut m));
        assert_eq!(m.entries(), [(ENTRY.to_owned(), k.sha256.clone())]);
    }
    forget_entries(&m);
    place(&m, &ascii.text);
    write_config(&m, "password: testpass2\n");
    assert_refused(&adopt_line(&mut m), "wrong_password");
    assert!(m.entries().is_empty());
}

/// Design 0013, step 3: a record's digest must be `swarm.key`'s as the core
/// reads it now. One naming another keystore is refused even with a
/// password that opens this one, and so is a null digest beside a keystore
/// (#946: a broken pair); nothing is written.
#[test]
fn a_seal_of_another_keystore_is_refused_even_with_the_right_password() {
    let v = vectors();
    let (ascii, unicode) = (keystore(&v, "ascii"), keystore(&v, "unicode-nfc"));
    let mut m = Main::new("secret-service");
    m.start(&[]);
    place(&m, &ascii.text);
    for seal in [record(Some(&unicode.sha256)), record(None)] {
        assert_refused(&adopt_seal(&mut m, &seal, "testpass"), "other_keystore");
        assert_eq!(secrets_bytes(&m), None);
    }
    assert!(m.keychain.calls.is_empty());
    assert_adopted(&adopt_seal(
        &mut m,
        &record(Some(&ascii.sha256)),
        "testpass",
    ));
}

/// Design 0013, step 3: one scrypt run with the password must open the
/// keystore to its own `address`. A password that doesn't, and a keystore
/// that declares no address (as `keystoreOpensWith` reads it), are refused
/// with nothing written.
#[test]
fn a_password_that_doesnt_open_the_keystore_is_refused() {
    let v = vectors();
    let ascii = keystore(&v, "ascii");
    let mut m = Main::new("secret-service");
    m.start(&[]);
    place(&m, &ascii.text);
    for wrong in ["testpas", "testpass ", "Testpass"] {
        let reply = adopt_seal(&mut m, &record(Some(&ascii.sha256)), wrong);
        assert_refused(&reply, "wrong_password");
    }
    let mut keystore: Value = serde_json::from_str(&ascii.text).unwrap();
    keystore.as_object_mut().unwrap().remove("address");
    let text = keystore.to_string();
    place(&m, &text);
    let digest = m.digest().unwrap();
    let reply = adopt_seal(&mut m, &record(Some(&digest)), "testpass");
    assert_refused(&reply, "wrong_password");
    assert_eq!(secrets_bytes(&m), None);
    assert!(m.keychain.calls.is_empty());
}

/// Design 0013, step 3: `swarm.key` must still be the file checked when the
/// entry is written. Replaced, removed, or appearing where there was none,
/// after the password's check and before the entry's write (paused there,
/// or inside the write, right before its commit), the adoption answers
/// `keystore_changed` with no entry written: the reference's runs
/// `keystore-replaced-while-opening`, `-removed-` and `-appears-`.
#[test]
fn a_keystore_changed_between_the_check_and_the_write_is_refused() {
    let v = vectors();
    let (ascii, unicode) = (keystore(&v, "ascii"), keystore(&v, "unicode-nfc"));
    for hold in ["bee-adopt-checked", "before-bee-adopt"] {
        for change in ["replaced", "removed", "appears"] {
            let mut m = Main::new("secret-service");
            m.start(&[]);
            let seal = if change == "appears" {
                record(None)
            } else {
                place(&m, &ascii.text);
                record(Some(&ascii.sha256))
            };
            m.hold_at(hold);
            let params = seal_params(&m, &seal, "testpass");
            let id = m.send(METHOD, params);
            m.wait_held(id);
            match change {
                "removed" => std::fs::remove_file(m.keystore()).unwrap(),
                _ => place(&m, &unicode.text),
            }
            m.release();
            let reply = m.response(id, Duration::from_secs(60)).unwrap();
            assert_refused(&reply, "keystore_changed");
            assert!(m.entries().is_empty(), "{hold} {change}");
            // Nothing for the new keystore either: it asks for adoption.
            if change != "removed" {
                let reply = m.handoff(RUN);
                assert_eq!(reply["error"]["code"], "not_found", "{reply}");
            }
        }
    }
}

/// Design 0013, "Keystore-less starts" (T4): a null-digest seal is adopted
/// only where there is no keystore, with no scrypt run (any password
/// serves), and the entry is bound to none. Once antd made a keystore, the
/// same seal is another keystore's, and so is one with a digest while there
/// is none.
#[test]
fn a_null_digest_seal_is_adopted_only_with_no_keystore() {
    let v = vectors();
    let ascii = keystore(&v, "ascii");
    let mut m = Main::new("secret-service");
    m.start(&[]);
    assert_refused(
        &adopt_seal(&mut m, &record(Some(&ascii.sha256)), "testpass"),
        "other_keystore",
    );
    assert_adopted(&adopt_seal(&mut m, &record(None), "minted by main"));
    assert_eq!(m.entries(), [(ENTRY.to_owned(), "none".to_owned())]);
    assert_eq!(handed(&mut m), "minted by main");

    // antd's keystore: the entry bound to none doesn't serve it.
    place(&m, &ascii.text);
    assert_eq!(m.handoff(RUN)["error"]["code"], "not_found");
    let file = secrets_bytes(&m);
    assert_refused(
        &adopt_seal(&mut m, &record(None), "minted by main"),
        "other_keystore",
    );
    assert_eq!(secrets_bytes(&m), file);
    // Its own seal: adopted, and the entry bound to none goes.
    assert_adopted(&adopt_seal(
        &mut m,
        &record(Some(&ascii.sha256)),
        "testpass",
    ));
    assert_eq!(m.entries(), [(ENTRY.to_owned(), ascii.sha256.clone())]);
    assert_eq!(handed(&mut m), "testpass");
}

/// Design 0013, 5.4c, "Two names": an adoption leaves only
/// `bee-keystore-password`, bound to the keystore it adopted for. A `.next`
/// a crash left for a keystore that never landed goes in the same write,
/// as a re-injection replaces both.
#[test]
fn an_adoption_leaves_one_name_bound_to_the_keystore() {
    let v = vectors();
    let ascii = keystore(&v, "ascii");
    let mut m = Main::new("secret-service");
    m.start(&[]);
    m.unlock();
    m.write("op-0", None).unwrap();
    // A write that staged `.next` and died before its commit.
    m.start(&[(CRASH, "after-bee-stage")]);
    m.unlock();
    assert!(m.write("op-1", None).is_none());
    assert_eq!(m.core().exit_code(Duration::from_secs(10)), 99);
    m.start(&[]);
    assert_eq!(m.entries().len(), 2, "{:?}", m.entries());
    // The user put another keystore in place, with its seal.
    place(&m, &ascii.text);
    assert_adopted(&adopt_seal(
        &mut m,
        &record(Some(&ascii.sha256)),
        "testpass",
    ));
    assert_eq!(m.entries(), [(ENTRY.to_owned(), ascii.sha256.clone())]);
    assert_eq!(handed(&mut m), "testpass");
}

/// Design 0013, "Where the core has no key store" (T12) and T2: with no key
/// store on this OS the adoption answers `key_store_unavailable` and writes
/// nothing, so main keeps #946's path; a definitive `unavailable` from the
/// `create` does the same, its `pending` item dropped; a dead `Unattended`
/// key (its item gone) answers its error with the file as it was, and the
/// line stays, as PRF-7g's write keeps it.
#[test]
fn with_no_key_store_or_a_dead_key_nothing_is_adopted() {
    let v = vectors();
    let ascii = keystore(&v, "ascii");
    let mut m = Main::new("none");
    m.start(&[]);
    place(&m, &ascii.text);
    write_config(&m, "password: testpass\n");
    let reply = adopt_line(&mut m);
    assert_eq!(reply["error"]["code"], "key_store_unavailable", "{reply}");
    assert_eq!(reply["error"]["data"]["reason"], "unsupported", "{reply}");
    assert_eq!(secrets_bytes(&m), None);

    m.backend = "secret-service";
    m.start(&[]);
    m.keychain.create_answer =
        Some(json!({ "ok": false, "error": "unavailable", "reason": "no_service" }));
    let reply = adopt_seal(&mut m, &record(Some(&ascii.sha256)), "testpass");
    assert_eq!(reply["error"]["code"], "key_store_unavailable", "{reply}");
    assert_eq!(reply["error"]["data"]["reason"], "no_service", "{reply}");
    assert!(m.entries().is_empty());
    assert_eq!(m.secrets().pending(fc_keystore::Policy::Unattended), None);
    // Remembered for the rest of the start.
    let reply = adopt_line(&mut m);
    assert_eq!(reply["error"]["data"]["reason"], "no_service", "{reply}");

    // A dead key: adopted once, then the keyring lost its item.
    m.keychain.create_answer = None;
    m.start(&[]);
    assert_adopted(&adopt_line(&mut m));
    m.keychain.items.clear();
    let file = secrets_bytes(&m);
    let reply = adopt_line(&mut m);
    assert_eq!(reply["error"]["code"], "key_store_unavailable", "{reply}");
    assert_eq!(reply["error"]["data"]["reason"], "not_found", "{reply}");
    // A keystore of its own, its line kept by the re-injection: the same.
    let unicode = keystore(&v, "unicode-nfc");
    place(&m, &unicode.text);
    write_config(&m, &format!("password: \"{}\"\n", unicode.password));
    let reply = adopt_line(&mut m);
    assert_eq!(reply["error"]["data"]["reason"], "not_found", "{reply}");
    assert_eq!(secrets_bytes(&m), file);
}

/// Design 0013, "The Bee lock" and PRF-7h's row: an adoption racing an
/// identity write, held at each of the write's steps (before `.next`, after
/// it, after the journal's commit, after the install, after the
/// settlement), waits for the write. Let go, the write installs its
/// keystore with its entry, and the adoption, of the old keystore's seal or
/// line, then answers `{}` with nothing written, since the new keystore has
/// its entry. Killed there instead, the next start's hand-off (with the
/// adoption main makes after a `not_found`) serves whichever keystore is on
/// disk. No adoption answers while the write holds the lock, the committed
/// `swarm.key` always keeps its entry, and no hand-off returns the other
/// generation's password.
#[test]
fn an_adoption_racing_a_write_waits_for_it_at_each_step() {
    for form in [Form::Seal, Form::Line] {
        for step in STEPS {
            for kill in [false, true] {
                let label = format!("{form:?} {step} kill={kill}");
                let mut m = Main::new("secret-service");
                let old_password = unadopted(&mut m);
                let old = m.digest().unwrap();

                m.hold_at(step);
                let params = m.write_params("op-1", Some(RUN));
                let write = m.send("nodes.write_identity", params);
                m.wait_held(write);
                let params = match form {
                    Form::Seal => seal_params(&m, &record(Some(&old)), &old_password),
                    Form::Line => line_params(&m),
                };
                let adoption = m.send(METHOD, params);
                assert!(
                    m.response(adoption, Duration::from_millis(800)).is_none(),
                    "{label}: an adoption answered while the write held the lock"
                );
                if kill {
                    m.core = None;
                    m.release();
                    m.start(&[]);
                    assert_eq!(m.digest().unwrap() != old, committed_at(step), "{label}");
                    let handed = ant_start(&mut m, form, &old, &old_password);
                    assert!(m.opens(&handed), "{label}");
                } else {
                    m.release();
                    let written = m.response(write, Duration::from_secs(60)).unwrap();
                    assert_eq!(
                        written["result"]["status"], "installed",
                        "{label}: {written}"
                    );
                    let reply = m.response(adoption, Duration::from_secs(60)).unwrap();
                    assert_adopted(&reply);
                    assert_ne!(m.digest().unwrap(), old, "{label}");
                    assert!(!m.opens(&old_password), "{label}");
                    let handed = handed(&mut m);
                    assert!(m.opens(&handed), "{label}");
                }
                assert_eq!(
                    m.entries(),
                    [(ENTRY.to_owned(), m.digest().unwrap())],
                    "{label}"
                );
            }
        }
    }
}

/// Design 0013, "The Bee lock": the adoption holds it for its whole call,
/// the checks and the entry's write with its key-store calls included. A
/// write that finds it held, at each of those points, waits at most 5 s,
/// then answers `lock_held` with nothing changed; the adoption then goes
/// on.
#[test]
fn a_write_behind_a_held_adoption_answers_lock_held_within_5_s() {
    for hold in ["bee-adopt-locked", "bee-adopt-checked", "before-bee-adopt"] {
        let mut m = Main::new("secret-service");
        let password = unadopted(&mut m);
        let before = m.state();
        m.hold_at(hold);
        let params = line_params(&m);
        let adoption = m.send(METHOD, params);
        m.wait_held(adoption);
        let started = Instant::now();
        let reply = m.write("op-1", Some(RUN)).unwrap();
        let waited = started.elapsed();
        assert_lock_held(&reply);
        assert!(
            waited >= Duration::from_millis(4500) && waited < Duration::from_secs(12),
            "{hold}: {waited:?}"
        );
        assert_eq!(m.state(), before, "{hold}");
        m.release();
        let reply = m.response(adoption, Duration::from_secs(60)).unwrap();
        assert_adopted(&reply);
        assert_eq!(handed(&mut m), password, "{hold}");
    }
}

/// A crash at each step of an adoption (its lock taken, its checks passed,
/// before and after its new key's `pending` write and its entry's write):
/// the next start's Ant start adopts again where the entry wasn't written,
/// and the hand-off serves the keystore on disk.
#[test]
fn a_crash_at_each_step_of_an_adoption_leaves_it_to_the_next_start() {
    for step in [
        "bee-adopt-locked",
        "bee-adopt-checked",
        "before-bee-adopt-pending",
        "after-bee-adopt-pending",
        "before-bee-adopt",
        "after-bee-adopt",
    ] {
        let mut m = Main::new("secret-service");
        let password = unadopted(&mut m);
        let digest = m.digest().unwrap();
        m.start(&[(CRASH, step)]);
        assert!(try_seal(&mut m, &record(Some(&digest)), &password).is_none());
        assert_eq!(m.core().exit_code(Duration::from_secs(10)), 99, "{step}");
        assert_eq!(m.entries().is_empty(), step != "after-bee-adopt", "{step}");
        m.start(&[]);
        assert_eq!(ant_start(&mut m, Form::Seal, &digest, &password), password);
        assert_eq!(m.entries(), [(ENTRY.to_owned(), digest.clone())], "{step}");
    }
}

/// Design 0013, "The failure contract": an adoption whose new key's record
/// can't be flushed makes no key-store item and is a `storage` error. The
/// line stays, and the next try adopts it, in the same process or after a
/// restart, with an item of its own.
#[test]
fn no_item_is_made_before_an_adoption_s_record_is_durable() {
    for restart in [false, true] {
        let mut m = Main::new("secret-service");
        let password = unadopted(&mut m);
        m.start(&[(FAIL, "bee-adopt-pending-flush")]);
        let reply = adopt_line(&mut m);
        assert_eq!(reply["error"]["code"], "storage", "{reply}");
        let unflushed = m.no_item_made();
        assert_eq!(line_password(&m.config()), password);
        if restart {
            m.start(&[]);
        }
        assert_adopted(&adopt_line(&mut m));
        assert_eq!(handed(&mut m), password);
        m.made_another_item(&unflushed);
    }
}

/// Parameters are checked before anything runs: `data_dir` as for
/// `nodes.bee_handoff`, and exactly one form, `{ record, password_b64 }` or
/// `{ from_config: true }`; both together, a member of the other form, a
/// `null` one, and a password that is empty, not base64 or not UTF-8 are
/// `invalid_argument`. The method is main's own. A Bee root that is missing
/// and a committed write not yet installed are storage errors, and a
/// password longer than an entry holds is `too_long`; nothing is written.
#[test]
fn the_method_checks_its_parameters() {
    let v = vectors();
    let ascii = keystore(&v, "ascii");
    let mut m = Main::new("secret-service");
    m.start(&[]);
    place(&m, &ascii.text);
    write_config(&m, "password: testpass\n");
    let seal = record(Some(&ascii.sha256));
    let pw = STANDARD.encode("testpass");
    let elsewhere = m.root.path().join("elsewhere");
    let dotted = m.bee.join("..").join("bee-data");
    for params in [
        json!({ "data_dir": m.bee }),
        json!({ "data_dir": m.bee, "from_config": true, "record": seal, "password_b64": pw }),
        json!({ "data_dir": m.bee, "from_config": true, "record": seal }),
        json!({ "data_dir": m.bee, "from_config": true, "password_b64": pw }),
        json!({ "data_dir": m.bee, "from_config": true, "record": null }),
        json!({ "data_dir": m.bee, "from_config": false }),
        json!({ "data_dir": m.bee, "from_config": "true" }),
        json!({ "data_dir": m.bee, "from_config": null }),
        json!({ "data_dir": m.bee, "record": seal }),
        json!({ "data_dir": m.bee, "password_b64": pw }),
        json!({ "data_dir": m.bee, "record": seal, "password_b64": pw, "from_config": false }),
        json!({ "data_dir": m.bee, "record": 5, "password_b64": pw }),
        json!({ "data_dir": m.bee, "record": null, "password_b64": pw }),
        json!({ "data_dir": m.bee, "record": seal, "password_b64": "not base64!" }),
        json!({ "data_dir": m.bee, "record": seal, "password_b64": "" }),
        json!({ "data_dir": m.bee, "record": seal, "password_b64": STANDARD.encode([0xff, 0xfe]) }),
        json!({ "data_dir": m.bee, "record": seal, "password_b64": 5 }),
        json!({ "data_dir": m.bee, "record": seal, "password_b64": null }),
        json!({ "data_dir": "relative", "from_config": true }),
        json!({ "data_dir": elsewhere, "from_config": true }),
        json!({ "data_dir": dotted, "from_config": true }),
        json!({ "from_config": true }),
    ] {
        let reply = m.call(METHOD, params.clone());
        assert_eq!(
            reply["error"]["code"], "invalid_argument",
            "{params}: {reply}"
        );
    }
    assert_eq!(secrets_bytes(&m), None);
    let id = m.next_id;
    m.next_id += 1;
    let params = line_params(&m);
    let reply = m.core().call(id, METHOD, params);
    assert_eq!(reply["error"]["code"], "forbidden", "{reply}");

    // Longer than an entry holds, from either form.
    let long = "x".repeat(fc_keystore::MAX_SECRET_BYTES + 1);
    std::fs::remove_file(m.keystore()).unwrap();
    assert_refused(&adopt_seal(&mut m, &record(None), &long), "too_long");
    write_config(&m, &format!("password: {long}\n"));
    assert_refused(&adopt_line(&mut m), "too_long");
    assert_eq!(secrets_bytes(&m), None);

    // A committed Bee write not yet installed: nothing read or written.
    let mut files = Vec::new();
    for (target, contents) in [
        (m.keystore(), "new key"),
        (m.bee.join("config.yaml"), "new config"),
    ] {
        let staged = PathBuf::from(format!("{}.freedom-new", target.display()));
        std::fs::write(&staged, contents).unwrap();
        files.push(json!({ "target": target, "staged": staged,
            "sha256": sha256_hex(contents.as_bytes()) }));
    }
    files.push(json!({ "target": m.seal(), "remove": true }));
    let journal = json!({ "op_id": "op-stuck", "node": "bee", "root": m.bee, "files": files });
    std::fs::write(
        m.data.join("node-identity-journal.json"),
        journal.to_string(),
    )
    .unwrap();
    let reply = adopt_seal(&mut m, &record(None), "testpass");
    assert_eq!(reply["error"]["code"], "storage", "{reply}");
    assert_eq!(
        reply["error"]["data"]["kind"], "pending_recovery",
        "{reply}"
    );
    std::fs::remove_file(m.data.join("node-identity-journal.json")).unwrap();

    // No Bee root.
    std::fs::remove_dir_all(&m.bee).unwrap();
    for params in [line_params(&m), seal_params(&m, &record(None), "testpass")] {
        let reply = m.call(METHOD, params);
        assert_eq!(reply["error"]["code"], "storage", "{reply}");
        assert_eq!(reply["error"]["data"]["kind"], "no_root", "{reply}");
    }
    assert_eq!(secrets_bytes(&m), None);
}
