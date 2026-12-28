//! `openAct` (freedom-browser main's #1187: swarm-provider-ipc.js's
//! `handleOpenAct`, act-request.js's `validateActRequest`, act-service.js's
//! `openActShare`): content a publisher shared with the node through ACT,
//! which the node opens with its own key. The core never sees a key: it
//! names the share and the publisher, and the node finds its own grantee
//! entry, or answers 404.
//!
//! The order: the site's connection (main's `executeSwarmMethod` reads
//! `getPermission(origin)` before `handleOpenAct`: 4100 `not_connected`),
//! main's check of the params, then the user's consent for this
//! (site, publisher) pair, either the prompt's (`approval: user`) or the
//! site's ACT grant for exactly this publisher (0012, "A page's ACT
//! grants"), then one request charged to the read budget, the reachability
//! check, the read's guard, and one `act_bytes` or `act_bzz` call. A
//! declared length is refused past the budget's bytes and reserved before
//! the body; an undeclared one is reserved as it streams.
//!
//! The guard reads the live facts asked after the reachability check, just
//! before the call, in every guard's order (design 0015, "Name checks"):
//! the name; for a request the grant answered, Agent custody and the grant
//! for exactly this publisher, read again; the document's key; the site's
//! connection, as every permissioned method's guard reads it last. Main's
//! dispatcher reads custody once, before it hands the request over, and a
//! grant never answers in custody: custody taken or the grant removed
//! while the request waits for admission or for the probe is refused here,
//! with no call. A prompt's request is the user's one answer for the share:
//! the guard reads the name and the key only, so it goes through in
//! custody.

use fc_json::JsString;

use crate::chunks::hex;
use crate::js;
use crate::machine::node::{ActShare, header};
use crate::machine::params::{empty_options, require_params};
use crate::machine::{
    Abort, Approval, AskId, Cx, Event, Failed, Failure, Live, NodeCall, Outcome, ReadyCheck, Reply,
    Step, World, done, fail,
};
use crate::methods::{live_of, no_address, permitted};
use crate::value::{Value, encode_base64};

/// act-request.js's `ACT_MAX_PATH_BYTES`: a path is capped like a URL's.
pub const ACT_MAX_PATH_BYTES: usize = 1024;

/// act-service.js's `MAX_ERROR_BODY_BYTES`: an error body is read for its
/// message only.
const MAX_ERROR_BODY_BYTES: usize = 4096;

/// Ant's and Bee's body for `accesscontrol.ErrNotFound`.
const ACT_NOT_FOUND_MESSAGE: &str = "act or history entry not found";

/// A share as main's check gives it: its canonical values.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Share {
    /// Lowercase hex, 64 or 128 characters.
    reference: String,
    publisher: [u8; 33],
    history: [u8; 32],
    timestamp: Option<u64>,
    /// `Some` for a file in a manifest: the path as the node is asked it,
    /// each segment as `encodeURIComponent` encodes it.
    path: Option<String>,
}

enum Stage {
    Ready(AskId),
    /// The live facts for the read's guard.
    Guard(AskId),
    Open {
        id: AskId,
        /// The reply's `content-type`, once its head came.
        content_type: Option<Value>,
        /// The body's declared length, where it has one it can be held to.
        declared: Option<u64>,
        data: Vec<u8>,
    },
}

/// `handleOpenAct`.
pub(crate) struct OpenAct {
    share: Share,
    approval: Option<Approval>,
    stage: Stage,
}

impl OpenAct {
    pub(crate) fn start<W: World>(
        cx: &mut Cx<'_, W>,
        params: &Value,
        approval: Option<Approval>,
    ) -> Result<Self, Outcome> {
        permitted(cx)?;
        let share = validate(params)?;
        // The prompt names the publisher; anything else needs the site's
        // grant for exactly this one.
        if approval != Some(Approval::User) && !cx.act_grant(&share.publisher) {
            return Err(Failure::not_authorized("act_not_granted").into());
        }
        cx.consume(1, 0)?;
        let ready = cx.ready(ReadyCheck::Reachable);
        Ok(OpenAct {
            share,
            approval,
            stage: Stage::Ready(ready),
        })
    }

    pub(crate) fn on<W: World>(&mut self, cx: &mut Cx<'_, W>, id: AskId, event: Event) -> Step {
        let stage = std::mem::replace(&mut self.stage, Stage::Ready(AskId(u64::MAX)));
        match stage {
            Stage::Ready(ready_id) if id == ready_id => {
                match event {
                    Event::Ready(Ok(())) => {}
                    Event::Ready(Err(reason)) => return fail(Failure::node_unavailable(&reason)),
                    _ => return fail(Failure::internal_error()),
                }
                self.stage = Stage::Guard(cx.live());
                Step::Wait
            }
            Stage::Guard(guard_id) if id == guard_id => {
                let Some(live) = live_of(&event) else {
                    return fail(Failure::internal_error());
                };
                if let Err(refused) = guard(cx, live, self.approval, &self.share.publisher) {
                    return fail(refused);
                }
                let max = cx.max_bytes();
                let share = ActShare {
                    reference: &self.share.reference,
                    path: self.share.path.as_deref(),
                    publisher: &self.share.publisher,
                    history: &self.share.history,
                    timestamp: self.share.timestamp,
                };
                let call = NodeCall::act(&share, usize::try_from(max).unwrap_or(usize::MAX));
                self.stage = Stage::Open {
                    id: cx.stream(call, max),
                    content_type: None,
                    declared: None,
                    data: Vec::new(),
                };
                Step::Wait
            }
            Stage::Open {
                id: open_id,
                mut content_type,
                mut declared,
                mut data,
            } if id == open_id => {
                let max = cx.max_bytes();
                match event {
                    Event::Head(head) => {
                        content_type = Some(match header(&head.headers, "content-type") {
                            Some(value) if !value.text().is_empty() => {
                                Value::String(value.text().into())
                            }
                            _ => Value::Null,
                        });
                        declared = declared_length(&head.headers);
                        if let Some(length) = declared {
                            if length > max {
                                return fail(too_large(max, Some(length)));
                            }
                            if let Err(refused) = cx.reserve(length) {
                                return fail(refused);
                            }
                        }
                    }
                    Event::Data(bytes) => {
                        let total = data.len() as u64 + bytes.len() as u64;
                        match declared {
                            Some(length) if total > length => {
                                return fail(Failure::internal(format!(
                                    "Node sent more than the {length} bytes it declared"
                                )));
                            }
                            Some(_) => {}
                            None => {
                                if total > max {
                                    return fail(too_large(max, None));
                                }
                                if let Err(refused) = cx.reserve(bytes.len() as u64) {
                                    return fail(refused);
                                }
                            }
                        }
                        data.extend_from_slice(&bytes);
                        cx.credit(open_id, bytes.len());
                    }
                    Event::End => {
                        if let Some(length) = declared
                            && data.len() as u64 != length
                        {
                            return fail(Failure::internal(format!(
                                "Node sent {} of the {length} bytes it declared",
                                data.len()
                            )));
                        }
                        return done(Value::object([
                            ("data", Value::String(encode_base64(&data).into())),
                            ("encoding", Value::str("base64")),
                            ("contentType", content_type.unwrap_or(Value::Null)),
                        ]));
                    }
                    Event::Reply(reply) => return fail(reply_error(&reply)),
                    // Past the budget's bytes, main's cap: an undeclared
                    // length, as the reference's own count refuses it.
                    Event::Abort(Abort::TooLarge) | Event::Failed(Failed::TooLarge) => {
                        return fail(too_large(max, None));
                    }
                    Event::Abort(_) => return fail(Failure::internal(ERROR_TEXT)),
                    Event::Failed(failed) => return fail(failed_open(failed)),
                    _ => return fail(Failure::internal_error()),
                }
                self.stage = Stage::Open {
                    id: open_id,
                    content_type,
                    declared,
                    data,
                };
                Step::Wait
            }
            _ => fail(Failure::internal_error()),
        }
    }
}

/// `swarm.describe` of a `swarm_openAct` (swarm-permissions.js's
/// `describeActRequest`): the share as the prompt shows it, in its canonical
/// form and never the page's text, and whether the site's grant for this
/// publisher answers.
pub(crate) fn describe<W: World>(cx: &Cx<'_, W>, params: &Value) -> Result<Value, Outcome> {
    permitted(cx)?;
    let share = validate(params)?;
    let mut shown = vec![
        ("publisher", Value::str(&publisher_hex(&share.publisher))),
        (
            "address",
            Value::str(&fc_evm::checksum_address(&act_address(&share.publisher)?)),
        ),
        ("granted", Value::Bool(cx.act_grant(&share.publisher))),
        ("reference", Value::str(&share.reference)),
        ("historyAddress", Value::str(&hex(&share.history))),
    ];
    if let Some(timestamp) = share.timestamp {
        shown.push(("timestamp", Value::int(timestamp)));
    }
    if share.path.is_some() {
        // As the page wrote it: what is asked of the node is encoded.
        shown.push(("path", params.get("path").clone()));
    }
    Ok(Value::object(shown))
}

/// The address of a publisher's key (ethers' `computeAddress`).
fn act_address(publisher: &[u8; 33]) -> Result<[u8; 20], Failure> {
    let key = k256::ecdsa::VerifyingKey::from_sec1_bytes(publisher)
        .map_err(|_| Failure::internal_error())?;
    Ok(fc_evm::address_of_public(&key))
}

/// The read's guard, on the live facts just asked (page-swarm.js's
/// `guardEffect`, with the site's grant for this publisher as the rule):
/// the name still binds the key; for a request the grant answered
/// (anything but the user's prompt, as main's `agentCustodyRefusal` reads
/// it), the agent doesn't hold the tab (`agent_custody`) and the grant
/// still stands (`act_not_granted`, main's answer for no grant); the
/// document is still under the key; the site is still connected
/// (`not_connected`), for the prompt's request too, as every permissioned
/// method's guard reads it after the key.
fn guard<W: World>(
    cx: &Cx<'_, W>,
    live: Live,
    approval: Option<Approval>,
    publisher: &[u8; 33],
) -> Result<(), Failure> {
    if !live.name {
        return Err(no_address());
    }
    if approval != Some(Approval::User) {
        if live.agent {
            return Err(Failure::not_authorized("agent_custody"));
        }
        if !cx.act_grant(publisher) {
            return Err(Failure::not_authorized("act_not_granted"));
        }
    }
    if !live.live {
        return Err(no_address());
    }
    if !cx.connected() {
        return Err(Failure::not_connected());
    }
    Ok(())
}

/// undici's text for a body the node cut off.
const ERROR_TEXT: &str = crate::machine::node::ERROR_TEXT;

/// `data_too_large`, with the read's limit and, for a declared length, its
/// size.
fn too_large(limit: u64, actual: Option<u64>) -> Failure {
    let mut data = vec![("limit", Value::int(limit))];
    if let Some(actual) = actual {
        data.push(("actual", Value::int(actual)));
    }
    Failure::invalid_params_with(
        format!("Content exceeds the maximum read size of {limit} bytes"),
        "data_too_large",
        data,
    )
}

/// A call that failed before any reply: `Swarm node request failed: …` as
/// `openActShare` rethrows it; main without a node is `node-stopped`, and
/// main's pool full `busy`.
fn failed_open(failed: Failed) -> Failure {
    match failed {
        Failed::Busy => Failure::busy(),
        // `getAntApiUrl()` with no node: `node-stopped`, main's own text.
        Failed::Stopped => Failure {
            code: crate::errors::NODE_UNAVAILABLE,
            message: JsString::from("Swarm node is not running"),
            data: Some(Value::object([("reason", Value::str("node-stopped"))])),
        },
        class => Failure::internal(format!(
            "Swarm node request failed: {}",
            crate::machine::node::transport_text(class)
        )),
    }
}

/// The node's refusal (`openActShare`'s `!response.ok`): its message, from
/// the body's JSON `message` or its trimmed text (none for a redirect,
/// whose body isn't read), else the status text, else `HTTP <status>`.
fn reply_error(reply: &Reply) -> Failure {
    let status = reply.status;
    let text: JsString = if (300..400).contains(&status) {
        JsString::from("")
    } else {
        let body = &reply.body[..reply.body.len().min(MAX_ERROR_BODY_BYTES)];
        JsString::from(String::from_utf8_lossy(body).as_ref())
    };
    let parsed = match crate::errors::transcode(text.as_str().as_bytes()) {
        Ok(crate::errors::Parsed::Json {
            message: Some(message),
            ..
        }) => Some(message),
        _ => None,
    };
    let message: JsString = match parsed {
        Some(message) => message,
        None => js::trim(&text),
    };
    let message: JsString = if !message.is_empty() {
        message
    } else if !reply.status_text.is_empty() {
        JsString::from(reply.status_text.as_str())
    } else {
        JsString::from(format!("HTTP {status}").as_str())
    };
    match status {
        404 if message.as_str().to_lowercase() == ACT_NOT_FOUND_MESSAGE => Failure::invalid_params(
            "No ACT grant for this node from that publisher, or no such history",
            "act_not_found",
        ),
        404 => Failure::invalid_params(
            js::concat(&[&JsString::from("Content not found: "), &message]),
            "content_not_found",
        ),
        400 => Failure::invalid_params(
            js::concat(&[&JsString::from("The node refused the request: "), &message]),
            "invalid_params",
        ),
        _ => Failure::internal(js::concat(&[
            &JsString::from(
                format!("The node could not open the share (HTTP {status}): ").as_str(),
            ),
            &message,
        ])),
    }
}

/// `declaredLength(response)`: `content-length`'s digits, unless the body
/// is encoded, and only a safe integer.
fn declared_length(headers: &[(String, String)]) -> Option<u64> {
    if let Some(encoding) = header(headers, "content-encoding")
        && encoding.text().to_lowercase() != "identity"
    {
        return None;
    }
    let value = header(headers, "content-length")?.text();
    let trimmed = js::trim(&JsString::from(value.as_str()));
    let digits = trimmed.as_str();
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    // `Number(...)`, held to a safe integer: a run of digits past 2^53 − 1
    // has none.
    let length: f64 = digits.parse().ok()?;
    (length <= MAX_SAFE_INTEGER as f64).then_some(length as u64)
}

const MAX_SAFE_INTEGER: u64 = (1 << 53) - 1;

/// `refuse(reason, message)`: -32602 with `data.reason`.
fn refuse(reason: &str, message: &str) -> Outcome {
    Failure::invalid_params(message, reason).into()
}

/// A string param's text, or `''` for any other value (`typeof … ===
/// 'string' ? … : ''`).
fn text_of(value: &Value) -> JsString {
    match value {
        Value::String(text) => text.clone(),
        _ => JsString::from(""),
    }
}

fn is_hex_of(text: &JsString, lengths: &[usize]) -> bool {
    text.is_well_formed()
        && lengths.contains(&text.as_str().len())
        && text.as_str().bytes().all(|b| b.is_ascii_hexdigit())
}

/// `validateActRequest(params)`, in its order.
/// `handleOpenAct`'s checks of its params alone, before the ACT grant: the
/// params check (`swarm.describe`'s `check: "params"`) gives the same
/// refusal.
pub(crate) fn check_params(params: &Value) -> Result<(), Outcome> {
    validate(params).map(drop)
}

fn validate(params: &Value) -> Result<Share, Outcome> {
    require_params(params)?;
    empty_options(params.get("options"))?;
    let reference = text_of(params.get("reference"));
    // A Swarm address: 32 bytes, or 64 for content uploaded encrypted.
    if !is_hex_of(&reference, &[64, 128]) {
        return Err(refuse(
            "invalid_reference",
            "reference must be a 64- or 128-character hex string",
        ));
    }
    let Some(publisher) = act_publisher(params.get("publisher")) else {
        return Err(refuse(
            "invalid_publisher",
            "publisher must be a secp256k1 public key: 66 hex characters starting 02 or 03, or 130 starting 04",
        ));
    };
    let history = text_of(params.get("historyAddress"));
    let history = match is_hex_of(&history, &[64]) {
        true => bytes_of::<32>(history.as_str()),
        false => None,
    };
    let Some(history) = history else {
        return Err(refuse(
            "invalid_history_address",
            "historyAddress must be a 64-character hex string",
        ));
    };
    let timestamp = match params.get("timestamp") {
        value if value.is_nullish() => None,
        Value::Number(n) if n.fract() == 0.0 && n.abs() <= MAX_SAFE_INTEGER as f64 && *n >= 0.0 => {
            // `-0` is one, and is sent as `0`.
            Some(*n as u64)
        }
        _ => {
            return Err(refuse(
                "invalid_timestamp",
                "timestamp must be a non-negative integer (unix seconds)",
            ));
        }
    };
    let path = act_path(params.get("path"))?;
    Ok(Share {
        reference: reference.as_str().to_ascii_lowercase(),
        publisher,
        history,
        timestamp,
        path,
    })
}

/// `validateActPath(path)`, and the path as `nodePath` sends it: each
/// segment `encodeURIComponent`'d.
fn act_path(value: &Value) -> Result<Option<String>, Outcome> {
    let path = match value {
        value if value.is_nullish() => return Ok(None),
        Value::String(path) => path,
        _ => return Err(refuse("invalid_path", "path must be a string")),
    };
    if path.as_str().is_empty() {
        return Ok(Some(String::new()));
    }
    // A lone surrogate has no UTF-8 form.
    if !path.is_well_formed() {
        return Err(refuse(
            "invalid_path",
            "path must be well-formed Unicode (no lone surrogates)",
        ));
    }
    let text = path.as_str();
    if text.len() > ACT_MAX_PATH_BYTES {
        return Err(refuse(
            "invalid_path",
            &format!("path exceeds {ACT_MAX_PATH_BYTES} UTF-8 bytes"),
        ));
    }
    if text.starts_with('/') || text.contains('\\') {
        return Err(refuse(
            "invalid_path",
            "path must be relative and use / as its separator",
        ));
    }
    if text.chars().any(|c| c < ' ' || c == '\u{7f}') {
        return Err(refuse(
            "invalid_path",
            "path must not contain control characters",
        ));
    }
    if text
        .split('/')
        .any(|segment| segment.is_empty() || segment == "." || segment == "..")
    {
        return Err(refuse(
            "invalid_path",
            "path must not contain empty, \".\" or \"..\" segments",
        ));
    }
    Ok(Some(
        text.split('/')
            .map(encode_uri_component)
            .collect::<Vec<_>>()
            .join("/"),
    ))
}

/// `encodeURIComponent` of well-formed text: every byte of its UTF-8 but
/// `A–Z a–z 0–9 - _ . ! ~ * ' ( )` as `%XX`.
fn encode_uri_component(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for byte in text.bytes() {
        if byte.is_ascii_alphanumeric() || b"-_.!~*'()".contains(&byte) {
            out.push(char::from(byte));
        } else {
            out.push_str(&format!("%{byte:02X}"));
        }
    }
    out
}

/// act-publisher.js's `normalizeActPublisher`: a secp256k1 public key,
/// compressed (`02`/`03`) or whole (`04`), in hex of either case with or
/// without a lowercase `0x`, and a point on the curve: its compressed key.
/// A hybrid key (`06`/`07`) is refused.
pub fn act_publisher(value: &Value) -> Option<[u8; 33]> {
    use k256::elliptic_curve::sec1::ToSec1Point;
    let Value::String(text) = value else {
        return None;
    };
    if !text.is_well_formed() {
        return None;
    }
    let text = text.as_str();
    let hex = text.strip_prefix("0x").unwrap_or(text);
    let bytes: Vec<u8> = match (hex.get(..2)?, hex.len()) {
        ("02" | "03", 66) => bytes_of::<33>(hex)?.to_vec(),
        ("04", 130) => bytes_of::<65>(hex)?.to_vec(),
        _ => return None,
    };
    let key = k256::PublicKey::from_sec1_bytes(&bytes).ok()?;
    let mut out = [0; 33];
    out.copy_from_slice(key.as_affine().to_sec1_point(true).as_bytes());
    Some(out)
}

/// `N` bytes from `2N` hex digits of either case.
fn bytes_of<const N: usize>(hex: &str) -> Option<[u8; N]> {
    if hex.len() != 2 * N || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let mut out = [0; N];
    for (at, byte) in out.iter_mut().enumerate() {
        *byte = u8::from_str_radix(hex.get(2 * at..2 * at + 2)?, 16).ok()?;
    }
    Some(out)
}

/// The publisher's compressed key as the grant store keys it.
pub fn publisher_hex(publisher: &[u8; 33]) -> String {
    hex(publisher)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;

    const G_X: &str = "79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798";
    const G_Y: &str = "483ada7726a3c4655da4fbfc0e1108a8fd17b448a68554199c47d08ffb10d4b8";

    #[test]
    fn a_publisher_is_any_spelling_of_one_point() {
        let compressed = act_publisher(&Value::str(&format!("02{G_X}"))).unwrap();
        for spelling in [
            format!("0x02{}", G_X.to_uppercase()),
            format!("04{G_X}{G_Y}"),
            format!("0x04{G_X}{G_Y}"),
        ] {
            assert_eq!(
                act_publisher(&Value::str(&spelling)),
                Some(compressed),
                "{spelling}"
            );
        }
        assert_eq!(hex(&compressed), format!("02{G_X}"));
        for refused in [
            format!("0X02{G_X}"),
            format!("06{G_X}{G_Y}"),
            format!("02{}", "ff".repeat(32)),
            format!("04{G_X}{}9", &G_Y[..63]),
            G_X.to_owned(),
            format!(" 02{G_X}"),
        ] {
            assert_eq!(act_publisher(&Value::str(&refused)), None, "{refused}");
        }
        assert_eq!(act_publisher(&Value::Number(2.0)), None);
    }

    #[test]
    fn a_path_is_encoded_per_segment() {
        let path = act_path(&Value::str("docs/a b/ü.txt")).unwrap();
        assert_eq!(path.as_deref(), Some("docs/a%20b/%C3%BC.txt"));
        assert_eq!(act_path(&Value::str("")).unwrap().as_deref(), Some(""));
        assert_eq!(act_path(&Value::Null).unwrap(), None);
        assert_eq!(
            act_path(&Value::str("a!~*'()-_.z")).unwrap().as_deref(),
            Some("a!~*'()-_.z")
        );
    }

    #[test]
    fn a_declared_length_is_digits_without_an_encoding() {
        let headers = |pairs: &[(&str, &str)]| -> Vec<(String, String)> {
            pairs
                .iter()
                .map(|(n, v)| ((*n).to_owned(), (*v).to_owned()))
                .collect()
        };
        assert_eq!(
            declared_length(&headers(&[("content-length", " 12 ")])),
            Some(12)
        );
        assert_eq!(
            declared_length(&headers(&[("content-length", "1e3")])),
            None
        );
        assert_eq!(declared_length(&headers(&[("content-length", "")])), None);
        assert_eq!(
            declared_length(&headers(&[
                ("content-length", "12"),
                ("content-encoding", "gzip")
            ])),
            None
        );
        assert_eq!(
            declared_length(&headers(&[
                ("content-length", "12"),
                ("content-encoding", "Identity")
            ])),
            Some(12)
        );
        assert_eq!(
            declared_length(&headers(&[("content-length", "9007199254740992")])),
            None
        );
    }
}
