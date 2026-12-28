//! `getEncryptionKey` and `deriveSharedSecrets` (freedom-browser #991;
//! main's `handleGetEncryptionKey` and `handleDeriveSharedSecrets`): the
//! site's encryption public key, and ECDH between that key and up to 256
//! keys the page names, after the feed grant.
//!
//! The key is one per site, the same whatever publisher identity it signs
//! with, and never another site's: a Bee wallet identity is every site's,
//! so key agreement on it would let any of them read what was encrypted to
//! another. The vault derives it and keeps it; the page gets each shared
//! point's x coordinate, the input of Bee's and Ant's ACT session keys.
//!
//! As for `getSigningIdentity`, disclosing the answer is the effect: the
//! guard runs once the vault answered, on the live facts asked then.

use fc_json::JsString;

use super::writes::{feed_not_granted, guard};
use super::{limits, live_of, permitted};
use crate::chunks::hex;
use crate::machine::params::{empty_options, require_params, strip_0x};
use crate::machine::{self, Approval, AskId, Cx, Event, Failure, Outcome, Step, World, done, fail};
use crate::stores::manifests::Capability;
use crate::value::Value;

pub(crate) struct Encryption {
    approval: Option<Approval>,
    stage: Stage,
}

enum Stage {
    Vault(AskId),
    /// The live facts for the guard, with the answer to disclose: secrets
    /// a refusal drops are wiped as they go ([`machine::SharedSecrets`]).
    Guard {
        id: AskId,
        answer: machine::Encryption,
    },
    Gone,
}

impl Encryption {
    /// `handleGetEncryptionKey`.
    pub(crate) fn key<W: World>(
        cx: &mut Cx<'_, W>,
        approval: Option<Approval>,
    ) -> Result<Self, Outcome> {
        permitted(cx)?;
        Encryption::start(cx, approval, None)
    }

    /// `handleDeriveSharedSecrets`.
    pub(crate) fn secrets<W: World>(
        cx: &mut Cx<'_, W>,
        params: &Value,
        approval: Option<Approval>,
    ) -> Result<Self, Outcome> {
        permitted(cx)?;
        let keys = public_keys(params)?;
        Encryption::start(cx, approval, Some(keys))
    }

    fn start<W: World>(
        cx: &mut Cx<'_, W>,
        approval: Option<Approval>,
        keys: Option<Vec<[u8; 33]>>,
    ) -> Result<Self, Outcome> {
        if !cx.world.feeds().has_feed_grant(cx.origin) {
            return Err(feed_not_granted().into());
        }
        Ok(Encryption {
            approval,
            stage: Stage::Vault(cx.encryption(keys)),
        })
    }

    pub(crate) fn on<W: World>(&mut self, cx: &mut Cx<'_, W>, id: AskId, event: Event) -> Step {
        match std::mem::replace(&mut self.stage, Stage::Gone) {
            Stage::Vault(asked) if asked == id => {
                let answer = match event {
                    Event::Encryption(Ok(Some(answer))) => answer,
                    Event::Encryption(Ok(None)) => {
                        return fail(Failure::internal(
                            "Vault must be unlocked to derive encryption keys",
                        ));
                    }
                    Event::Encryption(Err(text)) => return fail(Failure::internal(text)),
                    _ => return fail(Failure::internal_error()),
                };
                self.stage = Stage::Guard {
                    id: cx.live(),
                    answer,
                };
                Step::Wait
            }
            Stage::Guard { id: asked, answer } if asked == id => {
                let Some(live) = live_of(&event) else {
                    return fail(Failure::internal_error());
                };
                if let Err(refused) = guard(cx, live, self.approval, Capability::Signing, None) {
                    return fail(refused);
                }
                match answer {
                    machine::Encryption::Public(key) => done(Value::object([
                        ("publicKey", Value::str(&hex(&key))),
                        ("curve", Value::str("secp256k1")),
                    ])),
                    // Never a value: the daemon writes them into the
                    // answer's own wiped buffer.
                    machine::Encryption::Secrets(secrets) => Step::Done(Outcome::Secrets(secrets)),
                }
            }
            _ => fail(Failure::internal_error()),
        }
    }
}

/// `swarm.describe` of a `swarm_deriveSharedSecrets`: the keys as the prompt
/// shows them, in lowercase hex, each as whole as the page gave it.
pub(crate) fn describe<W: World>(cx: &Cx<'_, W>, params: &Value) -> Result<Value, Outcome> {
    permitted(cx)?;
    public_keys(params)?;
    let keys: Vec<_> = match params.get("publicKeys") {
        Value::Array(keys) => keys.iter().flatten().filter_map(sec1).collect(),
        _ => Vec::new(),
    };
    let keys = keys
        .iter()
        .map(|key| Value::str(&format!("0x{}", hex(key))));
    Ok(Value::object([("publicKeys", Value::array(keys))]))
}

/// `handleDeriveSharedSecrets`'s checks of its params alone, before the
/// feed grant: the params check (`swarm.describe`'s `check: "params"`)
/// gives the same refusal.
pub(crate) fn check_params(params: &Value) -> Result<(), Outcome> {
    public_keys(params).map(drop).map_err(Outcome::from)
}

/// shared-secrets-request.js's `validateSharedSecretsRequest(params)`: the
/// page's keys, in its order, compressed.
fn public_keys(params: &Value) -> Result<Vec<[u8; 33]>, Failure> {
    require_params(params)?;
    empty_options(params.get("options"))?;
    let keys = match params.get("publicKeys") {
        Value::Array(keys) if !keys.is_empty() => keys,
        _ => {
            return Err(Failure::invalid_params(
                "publicKeys must be a non-empty array",
                "invalid_public_key",
            ));
        }
    };
    let (limit, actual) = (limits::MAX_SHARED_SECRET_KEYS, keys.len() as u64);
    if actual > limit {
        return Err(Failure::invalid_params_with(
            format!("publicKeys may hold at most {limit} keys"),
            "payload_too_large",
            vec![("limit", Value::int(limit)), ("actual", Value::int(actual))],
        ));
    }
    let refuse = |message: &str, index: usize| {
        Failure::invalid_params_with(
            message,
            "invalid_public_key",
            vec![("index", Value::int(index as u64))],
        )
    };
    keys.iter()
        .enumerate()
        .map(|(index, key)| {
            let Some(sec1) = key.as_ref().and_then(sec1) else {
                return Err(refuse(
                    "each public key must be a hex secp256k1 public key, compressed (66 characters) or uncompressed (130)",
                    index,
                ));
            };
            k256::PublicKey::from_sec1_bytes(&sec1)
                .map(|key| compressed(&key))
                .map_err(|_| refuse("public key is not a point on secp256k1", index))
        })
        .collect()
}

/// `parsePublicKey(value)`: a compressed (33-byte) or uncompressed
/// (65-byte) key's SEC1 bytes, from its hex with or without `0x`.
fn sec1(key: &Value) -> Option<Vec<u8>> {
    let Value::String(text) = key else {
        return None;
    };
    let text: JsString = strip_0x(text);
    if !text.is_well_formed() {
        return None;
    }
    let bytes = match text.len() {
        66 => crate::chunks::unhex::<33>(text.as_str())?.to_vec(),
        130 => crate::chunks::unhex::<65>(text.as_str())?.to_vec(),
        _ => return None,
    };
    let form = matches!((bytes[0], bytes.len()), (2 | 3, 33) | (4, 65));
    form.then_some(bytes)
}

fn compressed(key: &k256::PublicKey) -> [u8; 33] {
    use k256::elliptic_curve::sec1::ToSec1Point;
    let mut out = [0; 33];
    out.copy_from_slice(key.as_affine().to_sec1_point(true).as_bytes());
    out
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;

    /// The generator, compressed and whole, and the point of private key 2.
    const G: &str = "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798";
    const G_WHOLE: &str = "0479be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798483ada7726a3c4655da4fbfc0e1108a8fd17b448a68554199c47d08ffb10d4b8";
    const G2: &str = "02c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5";

    fn params(keys: Vec<Value>) -> Value {
        Value::object([("publicKeys", Value::array(keys))])
    }

    fn refusal(params: &Value) -> (String, String) {
        let failure = public_keys(params).unwrap_err();
        let data = failure.data.unwrap();
        (
            failure.message.as_str().to_owned(),
            data.stringify().unwrap().as_str().to_owned(),
        )
    }

    #[test]
    fn the_keys_are_read_as_the_reference_reads_them() {
        let g: [u8; 33] = crate::chunks::unhex(G).unwrap();
        let g2: [u8; 33] = crate::chunks::unhex(G2).unwrap();
        let read = public_keys(&params(vec![
            Value::str(G),
            Value::str(&format!("0x{}", G.to_uppercase())),
            Value::str(G_WHOLE),
            Value::str(G2),
        ]));
        assert_eq!(read.unwrap(), [g, g, g, g2]);
        assert_eq!(
            public_keys(&params(vec![Value::str(G); 256]))
                .unwrap()
                .len(),
            256
        );
        // Both null and an empty object are no options.
        let with = |options: Value| {
            Value::object([
                ("options", options),
                ("publicKeys", Value::array([Value::str(G)])),
            ])
        };
        assert!(public_keys(&with(Value::Null)).is_ok());
        assert!(public_keys(&with(Value::Object(Vec::new()))).is_ok());
        assert_eq!(
            refusal(&with(Value::object([("kdf", Value::Null)]))),
            (
                "Unsupported option: kdf".into(),
                r#"{"reason":"unsupported_option","option":"kdf"}"#.into()
            )
        );
    }

    #[test]
    fn a_request_main_refuses_is_refused() {
        let no_params = (
            "params is required".to_owned(),
            r#"{"reason":"invalid_params"}"#.to_owned(),
        );
        for params in [Value::Undefined, Value::Null, Value::str(G)] {
            assert_eq!(refusal(&params), no_params);
        }
        let empty = (
            "publicKeys must be a non-empty array".to_owned(),
            r#"{"reason":"invalid_public_key"}"#.to_owned(),
        );
        for keys in [
            Value::Undefined,
            Value::str(G),
            Value::array([]),
            Value::object([("0", Value::str(G))]),
        ] {
            assert_eq!(refusal(&Value::object([("publicKeys", keys)])), empty);
        }
        assert_eq!(
            refusal(&params(vec![Value::Null; 257])),
            (
                "publicKeys may hold at most 256 keys".into(),
                r#"{"reason":"payload_too_large","limit":256,"actual":257}"#.into()
            )
        );
        let malformed = "each public key must be a hex secp256k1 public key, compressed (66 characters) or uncompressed (130)";
        let short = &G[..64];
        let tag = format!("05{}", &G[2..]);
        // An uncompressed key's tag on a compressed one's length, and the
        // other way.
        let whole = format!("04{}", &G[2..]);
        let long = format!("02{}", &G_WHOLE[2..]);
        let upper = format!("0X{G}");
        for key in [
            Value::Null,
            Value::Number(2.0),
            Value::str(""),
            Value::str(short),
            Value::str(&tag),
            Value::str(&whole),
            Value::str(&long),
            Value::str(&upper),
            Value::str(&G.replace('7', "g")),
        ] {
            assert_eq!(
                refusal(&params(vec![Value::str(G), key.clone()])),
                (
                    malformed.into(),
                    r#"{"reason":"invalid_public_key","index":1}"#.into()
                ),
                "{key:?}"
            );
        }
        // Not on the curve: x = 5, and x past the field's prime; a whole
        // key whose y isn't its x's.
        let wrong = format!("{}00", &G_WHOLE[..128]);
        for key in [
            format!("02{:064x}", 5),
            format!("02{}", "f".repeat(64)),
            wrong,
        ] {
            assert_eq!(
                refusal(&params(vec![Value::str(&key)])),
                (
                    "public key is not a point on secp256k1".into(),
                    r#"{"reason":"invalid_public_key","index":0}"#.into()
                ),
                "{key}"
            );
        }
    }
}
