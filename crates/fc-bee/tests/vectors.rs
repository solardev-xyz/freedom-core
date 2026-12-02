//! Replays vectors/bee-seal.json, which the stores reference's own
//! ant-keystore-password.js and ant-config-password.js produced: each seal
//! file reads as readSeal reads it, binds to the keystore unsealPassword
//! opens it with (a null digest only to no keystore), and every `password:`
//! text, the serde_yaml fixture's 86 and the generator's own, decodes as
//! readConfigPassword decodes it.
//!
//! The vectors are read as JSON.parse reads them (fc-json).

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::path::PathBuf;

use fc_bee::{ConfigPassword, SealRecord, keystore_sha256, read_config_password};
use fc_json::JsValue;

static UNDEFINED: JsValue = JsValue::Undefined;

/// unsealPassword's refusal when the record's digest names another keystore.
const OTHER_KEYSTORE: &str = "the seal belongs to another keystore";

fn vectors() -> JsValue {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../vectors/bee-seal.json");
    let text = std::fs::read_to_string(path).expect("vectors/bee-seal.json");
    fc_json::parse(&text).expect("bee-seal.json parses")
}

fn field<'a>(value: &'a JsValue, key: &str) -> &'a JsValue {
    value.get(key).unwrap_or(&UNDEFINED)
}

fn items(value: &JsValue) -> &[JsValue] {
    value.as_array().expect("an array")
}

fn text(value: &JsValue) -> &str {
    let s = value.as_js_string().expect("a string");
    assert!(s.is_well_formed(), "a well-formed string");
    s.as_str()
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn unhex(text: &str) -> Vec<u8> {
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).expect("hex"))
        .collect()
}

/// Each world's keys/swarm.key, by the name the vectors give it.
fn worlds(v: &JsValue) -> Vec<(String, Option<Vec<u8>>)> {
    let mut worlds = vec![("none".to_owned(), None)];
    for keystore in items(field(v, "keystores")) {
        worlds.push((
            text(field(keystore, "id")).to_owned(),
            Some(text(field(keystore, "text")).as_bytes().to_vec()),
        ));
    }
    worlds
}

#[test]
fn keystore_digests_are_the_references() {
    let v = vectors();
    let keystores = items(field(&v, "keystores"));
    assert_eq!(keystores.len(), 2);
    for keystore in keystores {
        let bytes = text(field(keystore, "text")).as_bytes();
        assert_eq!(
            hex(&keystore_sha256(bytes)),
            text(field(keystore, "sha256")),
            "{}",
            text(field(keystore, "id"))
        );
    }
}

#[test]
fn every_seal_file_reads_as_read_seal_reads_it() {
    let v = vectors();
    let (mut seals, mut refused, mut deviations) = (0, 0, 0);
    for record in items(field(&v, "records")) {
        let id = text(field(record, "id"));
        let file = text(field(record, "text"));
        // Bytes that aren't UTF-8 reach the parser as Node decodes them.
        if let JsValue::String(bytes) = field(record, "hex") {
            assert_eq!(
                String::from_utf8_lossy(&unhex(bytes.as_str())),
                file,
                "{id}"
            );
        }
        let parsed = SealRecord::parse(file);
        let read = field(record, "read_seal");
        if let JsValue::String(row) = field(record, "deviation") {
            assert_eq!(row.as_str(), "json-depth", "{id}");
            assert_eq!(field(record, "core"), &JsValue::Null, "{id}");
            assert!(
                field(read, "error") == &UNDEFINED,
                "{id}: the reference reads it"
            );
            assert!(parsed.is_err(), "{id}: not a seal for the core");
            deviations += 1;
            continue;
        }
        match (parsed, field(read, "error")) {
            (Err(e), JsValue::String(error)) => {
                assert_eq!(e.to_string(), error.as_str(), "{id}");
                refused += 1;
            }
            (Ok(seal), JsValue::Undefined) => {
                match field(read, "keystore_sha256") {
                    JsValue::Null => assert_eq!(seal.keystore_sha256(), None, "{id}"),
                    digest => assert_eq!(
                        seal.keystore_sha256().map(|d| hex(d)).as_deref(),
                        Some(text(digest)),
                        "{id}"
                    ),
                }
                seals += 1;
            }
            (parsed, error) => panic!("{id}: core {parsed:?}, reference {error:?}"),
        }
    }
    assert_eq!((seals, refused, deviations), (27, 45, 1));
}

#[test]
fn a_seal_binds_to_the_keystore_unseal_opens_it_with() {
    let v = vectors();
    let worlds = worlds(&v);
    let mut null_digests = 0;
    for record in items(field(&v, "records")) {
        let id = text(field(record, "id"));
        let Ok(seal) = SealRecord::parse(text(field(record, "text"))) else {
            continue;
        };
        let binds: Vec<&str> = items(field(record, "binds")).iter().map(text).collect();
        for (world, keystore) in &worlds {
            let expected = binds.contains(&world.as_str());
            assert_eq!(
                seal.binds_to(keystore.as_deref()),
                expected,
                "{id}: {world}"
            );
            // On macOS nothing but the parse comes before the binding check,
            // so its verdict shows the binding.
            let darwin = field(
                field(field(field(record, "unseal"), world), "darwin"),
                "refused",
            );
            assert_eq!(
                darwin != &JsValue::string(OTHER_KEYSTORE),
                expected,
                "{id}: {world}"
            );
        }
        // T4: a null digest beside a keystore is a broken pair, on every
        // platform.
        if seal.keystore_sha256().is_none() {
            assert_eq!(binds, ["none"], "{id}");
            for (world, _) in worlds.iter().filter(|(w, _)| w != "none") {
                for platform in ["linux", "darwin", "win32"] {
                    let verdict = field(field(field(record, "unseal"), world), platform);
                    assert_eq!(
                        field(verdict, "refused"),
                        &JsValue::string(OTHER_KEYSTORE),
                        "{id}: {world} {platform}"
                    );
                }
            }
            null_digests += 1;
        }
    }
    assert_eq!(null_digests, 2);
}

/// `decoded`, as read_config_password gives it for `input`.
fn assert_decodes(id: &str, input: &str, decoded: &JsValue) -> &'static str {
    match (read_config_password(input), text(field(decoded, "kind"))) {
        (ConfigPassword::None, "none") => "none",
        (ConfigPassword::Value(password), "value") => {
            assert_eq!(password.expose(), text(field(decoded, "value")), "{id}");
            "value"
        }
        (ConfigPassword::Raw(line), "raw") => {
            assert_eq!(line, text(field(decoded, "line")), "{id}");
            "raw"
        }
        (got, kind) => panic!("{id}: {got:?}, the reference's {kind}"),
    }
}

#[test]
fn every_fixture_case_decodes_as_read_config_password_decodes_it() {
    let v = vectors();
    let config = field(&v, "config_password");
    assert_eq!(
        text(field(field(config, "fixture"), "serdeYaml")),
        "0.9.34+deprecated"
    );
    let cases = items(field(config, "cases"));
    assert_eq!(cases.len(), 86);
    let mut kinds = std::collections::BTreeMap::new();
    for (i, case) in cases.iter().enumerate() {
        let id = format!("case {i}");
        let input = text(field(case, "text"));
        let kind = assert_decodes(&id, input, field(case, "decoded"));
        *kinds.entry(kind).or_insert(0) += 1;
        // A password decoded, or none found, is what Ant's serde_yaml reads.
        let serde = field(case, "serdeYaml");
        if let ConfigPassword::Value(password) = read_config_password(input) {
            assert_eq!(text(field(serde, "kind")), "value", "{id}");
            assert_eq!(text(field(serde, "value")), password.expose(), "{id}");
        }
        if kind == "none" {
            assert_eq!(text(field(serde, "kind")), "none", "{id}");
        }
        // What Freedom writes back reads as exactly the password written.
        if let JsValue::String(written) = field(case, "written") {
            assert!(
                matches!(read_config_password(input), ConfigPassword::Value(p) if p.expose() == written.as_str()),
                "{id}"
            );
        }
    }
    assert_eq!(
        kinds,
        [("none", 7), ("raw", 23), ("value", 56)]
            .into_iter()
            .collect()
    );
}

#[test]
fn every_extra_text_decodes_as_read_config_password_decodes_it() {
    let v = vectors();
    let extra = items(field(field(&v, "config_password"), "extra"));
    assert_eq!(extra.len(), 67);
    for case in extra {
        assert_decodes(
            text(field(case, "id")),
            text(field(case, "text")),
            field(case, "decoded"),
        );
    }
}
