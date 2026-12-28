//! The swarm thread's messages (design 0015, "The protocol"), read
//! strictly and written: `swarm.request`'s params in main's typed form,
//! the core's asks of main (`shell.swarm_ready`, `shell.swarm_api`,
//! `shell.swarm_subscribe`, `shell.swarm_unsubscribe` and 0012's
//! `approval.recheck`), main's answers to them as the machines' events,
//! and a request's outcome as its typed answer (SWM-4's D5).
//!
//! - **Strict both ways** ("Requests the core makes"): an unknown member, a
//!   value of another type, a status outside 100–599 or base64 that doesn't
//!   decode is refused here, and the thread ends the connection (D5: a
//!   malformed reply from main is a protocol error, as 0001 and 0009 make
//!   it). The machines then hold what passed to their own bounds (a reply
//!   past its cap, a header past its size), which end it the same way.
//! - **The answer is always typed** (D5): `{ result_typed }` or `{
//!   error_typed }`, `vectors/swarm.json`'s `formats.typed`, which carries
//!   what JSON loses: bytes, BigInt, `undefined`, `-0`, lone surrogates and
//!   key order.

use fc_json::{JsString, JsValue, number_to_string};
use fc_protocol::error::{ErrorBody, ErrorCode};
use fc_swarm_provider::machine::{
    Approval, Body, Event, Failed, Failure, Head, NodeCall, OpenFailed, ReadyCheck, Reply, Rule,
    SharedSecrets, Subscription,
};
use fc_swarm_provider::value::{BytesKind, Source, Value, decode_base64, encode_base64};
use serde::Deserialize;
use zeroize::Zeroizing;

/// The largest integer JavaScript keeps exactly.
const MAX_SAFE: f64 = 9_007_199_254_740_991.0;

// ---------------------------------------------------------------------------
// swarm.request's params.

/// `swarm.request { method, params, approval, deadline_ms }`, read.
#[derive(Debug, Clone, PartialEq)]
pub struct Params {
    /// The method, in the typed form: the machine answers a missing or
    /// unknown one itself, as `executeSwarmMethod` does.
    pub method: Value,
    /// The params, in the typed form.
    pub params: Value,
    /// How main approved it: its prompt or a standing rule; none for a
    /// method without approval.
    pub approval: Option<Approval>,
    /// `approved_owner`: for a request the user approved, the owner its
    /// prompt showed, `0x` and 40 hex digits (design 0015, "The approved
    /// owner"). A signed write goes on only for that owner.
    pub approved_owner: Option<[u8; 20]>,
    /// The page's own timer (60 s or 300 s by today's list), which the
    /// `swarm` deadline kind takes when shorter.
    pub deadline_ms: Option<u64>,
    /// `swarm.describe`: main's description of the method's request
    /// before its prompt (#1416's `swarm_addBatch`), not the request.
    pub describe: bool,
    /// `swarm.describe`'s `check: "params"`: the refusal the request's own
    /// params would give, or none, before any prompt (design 0015's
    /// amendment "A request's params before its prompt").
    pub check: bool,
}

/// The methods whose request is only ever main's after its prompt or a
/// standing rule, so `approval` must be there (#1416's `swarm_addBatch` and
/// `swarm_signIn`): an absent one is main's malformed hand-off, refused
/// before any effect, never read as either.
const APPROVAL_REQUIRED: [&str; 2] = ["swarm_addBatch", "swarm_signIn"];

/// Reads `swarm.request`'s params: their message names what is wrong, a
/// fixed text, never input. A method that needs an approval
/// ([`APPROVAL_REQUIRED`]) without one is refused.
pub fn request_params(text: Option<&str>) -> Result<Params, &'static str> {
    let params = read_params(text)?;
    if params.check {
        return Err("swarm.request's params have an unknown member");
    }
    let needs = matches!(
        &params.method,
        Value::String(name) if APPROVAL_REQUIRED.iter().any(|m| *name == *m)
    );
    if needs && params.approval.is_none() {
        return Err("swarm.request needs an approval for this method");
    }
    Ok(params)
}

/// `swarm.request`'s params, read strictly, whatever the method.
fn read_params(text: Option<&str>) -> Result<Params, &'static str> {
    let value = fc_json::parse(text.ok_or("swarm.request needs params")?)
        .map_err(|_| "swarm.request's params aren't JSON")?;
    let JsValue::Object(members) = &value else {
        return Err("swarm.request's params must be an object");
    };
    let (mut method, mut params, mut approval, mut deadline_ms) = (None, None, None, None);
    let mut approved_owner = None;
    let mut check = false;
    for (key, member) in members {
        match key.as_str() {
            "method" => {
                method = Some(Value::from_typed(member).map_err(|_| "method isn't a typed value")?);
            }
            "params" => {
                params = Some(Value::from_typed(member).map_err(|_| "params isn't a typed value")?);
            }
            "approval" => {
                approval = Some(match member.as_str() {
                    Some("user") => Approval::User,
                    Some("auto") => Approval::Auto,
                    _ => return Err("approval must be \"user\" or \"auto\""),
                });
            }
            "approved_owner" => {
                approved_owner = Some(
                    member
                        .as_str()
                        .and_then(owner_of)
                        .ok_or("approved_owner must be 0x and 40 hex digits")?,
                );
            }
            "deadline_ms" => match member {
                JsValue::Number(n) if *n >= 1.0 && n.fract() == 0.0 && *n <= MAX_SAFE => {
                    #[expect(
                        clippy::cast_possible_truncation,
                        clippy::cast_sign_loss,
                        reason = "a positive integer below 2^53"
                    )]
                    let ms = *n as u64;
                    deadline_ms = Some(ms);
                }
                _ => return Err("deadline_ms must be a positive integer"),
            },
            // `swarm.describe`'s alone: `swarm.request` refuses it.
            "check" => {
                if member.as_str() != Some("params") {
                    return Err("check must be \"params\"");
                }
                check = true;
            }
            _ => return Err("swarm.request's params have an unknown member"),
        }
    }
    if approved_owner.is_some() && approval != Some(Approval::User) {
        return Err("approved_owner needs approval \"user\"");
    }
    Ok(Params {
        method: method.ok_or("swarm.request needs a method")?,
        params: params.ok_or("swarm.request needs params")?,
        approval,
        approved_owner,
        deadline_ms,
        describe: false,
        check,
    })
}

/// An owner as main sends it: `0x` and 40 hex digits, either case.
fn owner_of(text: &str) -> Option<[u8; 20]> {
    let digits = text.strip_prefix("0x")?;
    if digits.len() != 40 || !digits.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let mut owner = [0u8; 20];
    for (byte, pair) in owner.iter_mut().zip(digits.as_bytes().chunks(2)) {
        let pair = std::str::from_utf8(pair).ok()?;
        *byte = u8::from_str_radix(pair, 16).ok()?;
    }
    Some(owner)
}

/// `swarm.describe { method, params, deadline_ms, check? }`, read as
/// `swarm.request`'s are; it has no approval of its own: main describes a
/// request before its prompt. `check: "params"` asks only whether the
/// request's own params would refuse it.
pub fn describe_params(text: Option<&str>) -> Result<Params, &'static str> {
    let params = read_params(text)?;
    if params.approval.is_some() {
        return Err("swarm.describe takes no approval");
    }
    Ok(Params {
        describe: true,
        ..params
    })
}

// ---------------------------------------------------------------------------
// The core's asks of main.

/// `shell.swarm_ready { for, check }`.
pub fn ready_params(parent: u64, check: ReadyCheck) -> Vec<u8> {
    format!(r#"{{"for":{parent},"check":"{}"}}"#, check.as_str()).into_bytes()
}

/// `shell.swarm_api { for, form, method, path, query, headers, body?,
/// max_bytes, stream, feed?, tree? }`. `query` and `headers` are `[name,
/// value]` pairs in order; `body` is absent, `{ base64 }` or `{ stream:
/// <bytes> }`; `feed` is `{ owner, index }`, the index a number up to 2^53
/// − 1 and its decimal text past it (a feed index is 64 bits, which a
/// JavaScript number can't hold); `tree` is `{ length, depth }`.
pub fn api_params(parent: u64, call: &NodeCall) -> Vec<u8> {
    let pairs = |pairs: &[(String, String)]| -> serde_json::Value {
        serde_json::Value::Array(
            pairs
                .iter()
                .map(|(name, value)| serde_json::json!([name, value]))
                .collect(),
        )
    };
    let mut params = serde_json::Map::new();
    params.insert("for".into(), parent.into());
    params.insert("form".into(), call.form.as_str().into());
    params.insert("method".into(), call.method().into());
    params.insert("path".into(), call.path.clone().into());
    params.insert("query".into(), pairs(&call.query));
    params.insert("headers".into(), pairs(&call.headers));
    match &call.body {
        None => {}
        Some(Body::Base64(bytes)) => {
            params.insert(
                "body".into(),
                serde_json::json!({ "base64": encode_base64(bytes) }),
            );
        }
        Some(Body::Stream { bytes }) => {
            params.insert("body".into(), serde_json::json!({ "stream": bytes }));
        }
    }
    params.insert("max_bytes".into(), call.max_bytes.into());
    params.insert("stream".into(), call.stream().into());
    if let Some(feed) = call.feed {
        let index = if feed.index <= MAX_SAFE as u64 {
            serde_json::Value::from(feed.index)
        } else {
            serde_json::Value::from(feed.index.to_string())
        };
        params.insert(
            "feed".into(),
            serde_json::json!({ "owner": hex(&feed.owner), "index": index }),
        );
    }
    if let Some(tree) = call.tree {
        params.insert(
            "tree".into(),
            serde_json::json!({ "length": tree.length, "depth": tree.depth }),
        );
    }
    serde_json::to_vec(&serde_json::Value::Object(params)).unwrap_or_default()
}

/// `shell.swarm_subscribe { for, kind, key, history }` (D16): `key` the 32
/// bytes the subscription listens on, in lowercase hex.
pub fn subscribe_params(parent: u64, subscription: &Subscription) -> Vec<u8> {
    format!(
        r#"{{"for":{parent},"kind":"{}","key":"{}","history":{}}}"#,
        subscription.kind.as_str(),
        hex(&subscription.key),
        subscription.history
    )
    .into_bytes()
}

/// D6's `shell.swarm_manifest { for, url }`: main's fetch of one of a
/// check's manifest files, `bzz://<host>/swarm-manifest.json`, then
/// `bzz://<host>/freedom-manifest.json` where the check asks for it too
/// (#1160).
pub fn manifest_params(parent: u64, url: &str) -> Vec<u8> {
    serde_json::json!({ "for": parent, "url": url })
        .to_string()
        .into_bytes()
}

/// `shell.swarm_unsubscribe { id }` (D16): main's id for the subscription,
/// as it gave it. No `for`: a close can outlive its request.
pub fn unsubscribe_params(id: &JsString) -> Vec<u8> {
    let mut out = String::from(r#"{"id":"#);
    id.quote_into(&mut out);
    out.push('}');
    out.into_bytes()
}

/// `approval.recheck { request, page }` (0012's APR-5, design 0015's D1):
/// `page` the request's `PageContext`, as JSON.
pub fn recheck_params(request: u64, page: &str) -> Vec<u8> {
    format!(r#"{{"request":{request},"page":{page}}}"#).into_bytes()
}

fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    bytes.iter().fold(String::new(), |mut out, b| {
        let _ = write!(out, "{b:02x}");
        out
    })
}

// ---------------------------------------------------------------------------
// Main's answers.

/// `text` read as `T` when it is a JSON object: serde's derived structs
/// would also take an array of their members in order, which isn't one of
/// main's forms.
pub fn object<'a, T: Deserialize<'a>>(text: &'a str) -> Option<T> {
    if !text.trim_start().starts_with('{') {
        return None;
    }
    serde_json::from_str(text).ok()
}

/// `shell.swarm_ready`'s `{ ok: true }` or `{ ok: false, reason }`.
pub fn ready_reply(text: &str) -> Option<Result<(), JsString>> {
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Ready {
        ok: bool,
        reason: Option<String>,
    }
    let ready: Ready = object(text)?;
    readiness(ready.ok, ready.reason)
}

fn readiness(ok: bool, reason: Option<String>) -> Option<Result<(), JsString>> {
    match (ok, reason) {
        (true, None) => Some(Ok(())),
        (false, Some(reason)) if !reason.is_empty() => Some(Err(JsString::from(reason))),
        _ => None,
    }
}

/// `shell.swarm_ready`'s answer to `capabilities`: the same, and
/// `pss_history`, always.
pub fn capabilities_reply(text: &str) -> Option<Event> {
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Capabilities {
        ok: bool,
        reason: Option<String>,
        pss_history: bool,
    }
    let answer: Capabilities = object(text)?;
    Some(Event::Capabilities {
        ready: readiness(answer.ok, answer.reason)?,
        pss_history: answer.pss_history,
    })
}

/// A status, a reason phrase and the reply headers main forwards.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ApiReply<'a> {
    status: u16,
    status_text: String,
    headers: Vec<(String, String)>,
    #[serde(borrow, default)]
    body_base64: Option<&'a str>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct FailedReply {
    failed: String,
}

/// `shell.swarm_api`'s answer to a call that streams its reply (`stream`)
/// or not: a whole reply `{ status, status_text, headers, body_base64 }`
/// (for a streamed call only an error status, its body at most 8 KiB), a
/// streamed reply's head `{ status, status_text, headers }`, or `{ failed
/// }` before any reply. The machine holds each to its bounds.
pub fn api_reply(text: &str, stream: bool) -> Option<Event> {
    if let Some(failed) = object::<FailedReply>(text) {
        return failed_class(&failed.failed).map(Event::Failed);
    }
    let reply: ApiReply<'_> = object(text)?;
    if !(100..=599).contains(&reply.status) {
        return None;
    }
    match reply.body_base64 {
        Some(body) => {
            let body = decode_base64(body)?;
            Some(Event::Reply(Reply {
                status: reply.status,
                status_text: reply.status_text,
                headers: reply.headers,
                body,
            }))
        }
        None if stream => Some(Event::Head(Head {
            status: reply.status,
            status_text: reply.status_text,
            headers: reply.headers,
        })),
        None => None,
    }
}

/// `failed`'s closed set (design 0015, `shell.swarm_api`).
fn failed_class(name: &str) -> Option<Failed> {
    Some(match name {
        "unreachable" => Failed::Unreachable,
        "error" => Failed::Error,
        "aborted" => Failed::Aborted,
        "too_large" => Failed::TooLarge,
        "busy" => Failed::Busy,
        "stopped" => Failed::Stopped,
        _ => return None,
    })
}

/// D6's `shell.swarm_manifest`'s answer, as D12's vectors record it: `{
/// status, body_base64 }`, at most 8 KiB and a byte of the manifest's body
/// (main reads no more), or `{ failed: true }` (the fetch threw, or its
/// body stalled or broke).
pub fn manifest_reply(text: &str) -> Option<fc_swarm_provider::ops::Fetch> {
    use fc_swarm_provider::ops::Fetch;
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Fetched<'a> {
        status: u16,
        #[serde(borrow)]
        body_base64: &'a str,
    }
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Failed {
        failed: bool,
    }
    if let Some(failed) = object::<Failed>(text) {
        return failed.failed.then_some(Fetch::Failed);
    }
    let fetched: Fetched<'_> = object(text)?;
    if !(100..=599).contains(&fetched.status) {
        return None;
    }
    let body = decode_base64(fetched.body_base64)?;
    if body.len() > super::engine::MANIFEST_MOST {
        return None;
    }
    Some(Fetch::Answered {
        status: fetched.status,
        body,
    })
}

/// `shell.swarm_subscribe`'s `{ id }` once the subscription is open, or `{
/// failed: { reason?, message } }` with the registry's reason and text
/// (D16).
pub fn subscribe_reply(text: &str) -> Option<Result<JsString, OpenFailed>> {
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Open<'a> {
        id: Option<String>,
        #[serde(borrow)]
        failed: Option<&'a serde_json::value::RawValue>,
    }
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Why {
        reason: Option<String>,
        message: String,
    }
    let open: Open<'_> = object(text)?;
    let failed = match open.failed {
        Some(why) => Some(object::<Why>(why.get())?),
        None => None,
    };
    match (open.id, failed) {
        (Some(id), None) if !id.is_empty() => Some(Ok(JsString::from(id))),
        (None, Some(why)) => Some(Err(OpenFailed {
            reason: why.reason.map(JsString::from),
            message: JsString::from(why.message),
        })),
        _ => None,
    }
}

/// `shell.swarm_unsubscribe`'s `{}`: closed, or already gone.
pub fn unsubscribe_reply(text: &str) -> bool {
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Closed {}
    object::<Closed>(text).is_some()
}

/// How main refused one of the core's asks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refusal {
    /// `cancelled`: the answer to a cancel the core sent.
    Cancelled,
    /// `invalid_argument` with `data: { rule }`: main's grammar refused a
    /// call (or a part).
    Rule(Rule),
}

/// Main's error answer to one of the core's asks: one of the two forms it
/// gives, else `None` (a protocol error).
pub fn refusal(text: &str) -> Option<Refusal> {
    let raw: &serde_json::value::RawValue = serde_json::from_str(text).ok()?;
    let error = ErrorBody::from_raw(raw).ok()?;
    match error.code {
        ErrorCode::Cancelled if error.data.is_none() => Some(Refusal::Cancelled),
        ErrorCode::InvalidArgument => {
            let data = error.data?;
            let object = data.as_object()?;
            if object.len() != 1 {
                return None;
            }
            rule(object.get("rule")?.as_str()?).map(Refusal::Rule)
        }
        _ => None,
    }
}

/// Whether `text` is an error member of 0001's shape at all.
pub fn is_error(text: &str) -> bool {
    serde_json::from_str::<&serde_json::value::RawValue>(text)
        .ok()
        .is_some_and(|raw| ErrorBody::from_raw(raw).is_ok())
}

/// The grammar's rule names (design 0015, "The operation grammar").
fn rule(name: &str) -> Option<Rule> {
    Some(match name {
        "form" => Rule::Form,
        "order" => Rule::Order,
        "count" => Rule::Count,
        "value" => Rule::Value,
        "header" => Rule::Header,
        "query" => Rule::Query,
        "body" => Rule::Body,
        "ended" => Rule::Ended,
        _ => return None,
    })
}

// ---------------------------------------------------------------------------
// The answer.

/// `{ result_typed: <value> }`: a method's result, as JavaScript holds it.
pub fn result_typed(value: &Value) -> String {
    let mut out = String::from(r#"{"result_typed":"#);
    typed_into(value, &mut out);
    out.push('}');
    out
}

/// `swarm.request` `id`'s whole response with `deriveSharedSecrets`'
/// result, `{"type":"response","id":…,"result":{"result_typed":{"object":
/// [["sharedSecrets",{"array":[{"string":"<hex>"},…]}]]}}}`, the bytes
/// [`result_typed`] gives the same result as a value. The page's secrets
/// never pass through a value or a string: the response is sized first,
/// in one buffer wiped when dropped, and each secret's hex is written
/// straight into it (design 0001, "Secrets in memory", as
/// `fc_protocol::secret::SecretResponse` writes the vault's exports).
pub fn secrets_response(id: u64, secrets: &SharedSecrets) -> Zeroizing<Vec<u8>> {
    const HEAD: &[u8] = br#"{"type":"response","id":"#;
    const RESULT: &[u8] = br#","result":{"result_typed":{"object":[["sharedSecrets",{"array":["#;
    const OPEN: &[u8] = br#"{"string":""#;
    const CLOSE: &[u8] = br#""}"#;
    const TAIL: &[u8] = br#"]}]]}}}"#;
    let id = id.to_string();
    let count = secrets.len();
    let each = OPEN.len() + 2 * 32 + CLOSE.len();
    let len =
        HEAD.len() + id.len() + RESULT.len() + count * each + count.saturating_sub(1) + TAIL.len();
    let mut out = Zeroizing::new(Vec::with_capacity(len));
    out.extend_from_slice(HEAD);
    out.extend_from_slice(id.as_bytes());
    out.extend_from_slice(RESULT);
    for (i, secret) in secrets.as_slice().iter().enumerate() {
        if i > 0 {
            out.push(b',');
        }
        out.extend_from_slice(OPEN);
        fc_protocol::secret::hex_into(secret, &mut out);
        out.extend_from_slice(CLOSE);
    }
    out.extend_from_slice(TAIL);
    debug_assert_eq!(out.capacity(), len, "no reallocation");
    out
}

/// `{ error_typed: { code, message, data? } }`: a page's error (D5), the
/// admission's `busy` among them.
pub fn error_typed(failure: &Failure) -> String {
    let mut members = vec![
        (
            JsString::from("code"),
            Value::Number(f64::from(failure.code)),
        ),
        (
            JsString::from("message"),
            Value::String(failure.message.clone()),
        ),
    ];
    if let Some(data) = &failure.data {
        members.push((JsString::from("data"), data.clone()));
    }
    let mut out = String::from(r#"{"error_typed":"#);
    typed_into(&Value::Object(members), &mut out);
    out.push('}');
    out
}

/// `{ error_typed: <value> }`: what main's own method threw, in today's
/// shape (a service's `{ message, code?, status?, capacity? }`, a store's
/// `{ name, message, code? }`).
pub fn thrown_typed(value: &Value) -> String {
    let mut out = String::from(r#"{"error_typed":"#);
    typed_into(value, &mut out);
    out.push('}');
    out
}

/// A value in the typed form (`formats.typed`).
pub fn typed_into(value: &Value, out: &mut String) {
    match value {
        Value::Undefined => out.push_str(r#"{"undefined":true}"#),
        Value::Null => out.push_str(r#"{"null":true}"#),
        Value::Bool(b) => out.push_str(if *b {
            r#"{"boolean":true}"#
        } else {
            r#"{"boolean":false}"#
        }),
        Value::Number(n) => {
            out.push_str(r#"{"number":""#);
            if *n == 0.0 && n.is_sign_negative() {
                out.push_str("-0");
            } else {
                out.push_str(&number_to_string(*n));
            }
            out.push_str(r#""}"#);
        }
        Value::BigInt(digits) => {
            out.push_str(r#"{"bigint":""#);
            out.push_str(digits);
            out.push_str(r#""}"#);
        }
        Value::String(s) => {
            out.push_str(r#"{"string":"#);
            s.quote_into(out);
            out.push('}');
        }
        Value::Array(items) => {
            out.push_str(r#"{"array":["#);
            for (i, item) in items.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                match item {
                    Some(item) => typed_into(item, out),
                    None => out.push_str(r#"{"hole":true}"#),
                }
            }
            out.push_str("]}");
        }
        Value::Object(members) => {
            out.push_str(r#"{"object":["#);
            for (i, (key, member)) in members.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                out.push('[');
                key.quote_into(out);
                out.push(',');
                typed_into(member, out);
                out.push(']');
            }
            out.push_str("]}");
        }
        Value::Bytes(bytes) => {
            let tag = match (bytes.kind, bytes.data) {
                (BytesKind::String, _) => r#"{"string_bytes":"#,
                (_, true) => r#"{"bytes":"#,
                (_, false) => r#"{"bytes_elsewhere":"#,
            };
            out.push_str(tag);
            out.push_str(&bytes.len.to_string());
            let kind = match bytes.kind {
                BytesKind::Buffer => Some("Buffer"),
                BytesKind::Uint8Array => Some("Uint8Array"),
                BytesKind::ArrayBuffer => Some("ArrayBuffer"),
                BytesKind::BufferJson => Some("BufferJSON"),
                BytesKind::String => None,
            };
            if let Some(kind) = kind {
                out.push_str(r#","kind":""#);
                out.push_str(kind);
                out.push('"');
            }
            match &bytes.source {
                Source::Inline(data) => {
                    out.push_str(r#","base64":""#);
                    out.push_str(&encode_base64(data));
                    out.push('"');
                }
                Source::Part(part) => {
                    out.push_str(r#","part":"#);
                    out.push_str(&part.to_string());
                }
            }
            out.push('}');
        }
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;
    use fc_swarm_provider::machine::{Form, SubscriptionKind};
    use fc_swarm_provider::value::Bytes;

    fn typed(value: &Value) -> String {
        let mut out = String::new();
        typed_into(value, &mut out);
        out
    }

    /// `deriveSharedSecrets`' response is byte for byte the one a value
    /// of its result gives, in the thread's envelope (`answer`), and fills
    /// its buffer exactly: never reallocated, so no copy is left behind.
    /// Each nibble's digit, both cases of the letters' threshold, one
    /// secret and the most a page may name.
    #[test]
    fn the_secrets_response_is_the_value_s_and_sized_exactly() {
        let mut every = [0u8; 32];
        for (i, byte) in every.iter_mut().enumerate() {
            *byte = (i as u8).wrapping_mul(0x37) ^ 0x9a;
        }
        let one = [[0x09; 32]];
        let many: Vec<[u8; 32]> = (0..=255u8).map(|n| [n; 32]).collect();
        let lists: [&[[u8; 32]]; 4] = [&[every, [0xff; 32], [0; 32]], &one, &many, &[]];
        for (list, id) in lists.into_iter().zip([7, 0, 9_007_199_254_740_991, 12]) {
            let mut secrets = SharedSecrets::with_capacity(list.len());
            for secret in list {
                assert!(secrets.push(secret));
            }
            let value = Value::object([(
                "sharedSecrets",
                Value::array(
                    list.iter()
                        .map(|s| Value::str(&fc_swarm_provider::chunks::hex(s))),
                ),
            )]);
            let want = format!(
                r#"{{"type":"response","id":{id},"result":{}}}"#,
                result_typed(&value)
            );
            let got = secrets_response(id, &secrets);
            assert_eq!(std::str::from_utf8(&got).unwrap(), want);
            assert_eq!(got.capacity(), got.len(), "{} secrets", list.len());
        }
    }

    /// Every typed form reads back as it was written, as main reads it.
    #[test]
    fn a_typed_answer_reads_back_whole() {
        let lone = JsString::from_units(&[u16::from(b'a'), 0xd800]);
        let value = Value::Object(vec![
            (JsString::from("u"), Value::Undefined),
            (JsString::from("n"), Value::Null),
            (JsString::from("t"), Value::Bool(true)),
            (JsString::from("zero"), Value::Number(-0.0)),
            (JsString::from("nan"), Value::Number(f64::NAN)),
            (JsString::from("inf"), Value::Number(f64::NEG_INFINITY)),
            (JsString::from("x"), Value::Number(1e21)),
            (JsString::from("big"), Value::BigInt("-123".into())),
            (lone.clone(), Value::String(lone.clone())),
            (
                JsString::from("a"),
                Value::Array(vec![Some(Value::int(1)), None]),
            ),
            (
                JsString::from("b"),
                Value::Bytes(Bytes {
                    len: 3,
                    kind: BytesKind::Uint8Array,
                    source: Source::Inline(vec![1, 2, 3]),
                    data: true,
                }),
            ),
            (
                JsString::from("s"),
                Value::Bytes(Bytes {
                    len: 2,
                    kind: BytesKind::String,
                    source: Source::Inline(b"hi".to_vec()),
                    data: true,
                }),
            ),
        ]);
        let text = typed(&value);
        let back = Value::from_typed(&fc_json::parse(&text).unwrap()).unwrap();
        // NaN isn't equal to itself: compared by text.
        assert_eq!(typed(&back), text);
        assert!(text.contains(r#"{"number":"-0"}"#), "{text}");
        assert!(text.contains(r#"{"number":"NaN"}"#), "{text}");
        assert!(text.contains(r#"{"number":"1e+21"}"#), "{text}");
        assert!(text.contains(r#"\ud800"#), "{text}");
    }

    #[test]
    fn an_error_is_typed_with_its_data() {
        let text = error_typed(&Failure::busy());
        assert_eq!(
            text,
            r#"{"error_typed":{"object":[["code",{"number":"4900"}],["message",{"string":"busy"}],["data",{"object":[["reason",{"string":"busy"}]]}]]}}"#
        );
        assert_eq!(
            result_typed(&Value::str("ok")),
            r#"{"result_typed":{"string":"ok"}}"#
        );
    }

    /// Design 0015, "The approved owner": `approved_owner` is `0x` and 40
    /// hex digits, either case, and only with `approval: "user"`; a
    /// describe takes none, as it takes no approval.
    #[test]
    fn an_approved_owner_comes_only_with_the_users_approval() {
        let owner = "0x".to_owned() + &"Ab".repeat(20);
        let with = |approval: &str, owner: &str| {
            request_params(Some(&format!(
                r#"{{"method":{{"string":"swarm_writeSingleOwnerChunk"}},"params":{{"object":[]}}{approval},"approved_owner":{owner}}}"#
            )))
        };
        let ok = with(r#","approval":"user""#, &format!("\"{owner}\"")).unwrap();
        assert_eq!(ok.approved_owner, Some([0xab; 20]));
        assert_eq!(ok.approval, Some(Approval::User));
        let none = request_params(Some(
            r#"{"method":{"string":"swarm_readChunk"},"params":{"object":[]},"approval":"user"}"#,
        ))
        .unwrap();
        assert_eq!(none.approved_owner, None, "absent: unchecked");
        for (approval, value) in [
            (r#","approval":"auto""#, format!("\"{owner}\"")),
            ("", format!("\"{owner}\"")),
            (r#","approval":"user""#, format!("\"{}\"", &owner[2..])),
            (r#","approval":"user""#, format!("\"{}\"", &owner[..41])),
            (
                r#","approval":"user""#,
                format!("\"0x{}\"", "zz".repeat(20)),
            ),
            (r#","approval":"user""#, "null".to_owned()),
            (r#","approval":"user""#, "1".to_owned()),
        ] {
            assert!(with(approval, &value).is_err(), "{approval} {value}");
        }
        assert!(
            describe_params(Some(&format!(
                r#"{{"method":{{"string":"swarm_writeSingleOwnerChunk"}},"params":{{"object":[]}},"approved_owner":"{owner}"}}"#
            )))
            .is_err()
        );
    }

    #[test]
    fn swarm_request_params_are_read_strictly() {
        let ok = request_params(Some(
            r#"{"method":{"string":"swarm_readChunk"},"params":{"object":[]},"approval":"auto","deadline_ms":60000}"#,
        ))
        .unwrap();
        assert_eq!(ok.method, Value::str("swarm_readChunk"));
        assert_eq!(ok.params, Value::Object(Vec::new()));
        assert_eq!(ok.approval, Some(Approval::Auto));
        assert_eq!(ok.deadline_ms, Some(60_000));
        let bare = request_params(Some(
            r#"{"method":{"number":"1"},"params":{"undefined":true}}"#,
        ))
        .unwrap();
        assert_eq!(bare.approval, None);
        assert_eq!(bare.deadline_ms, None);
        for bad in [
            None,
            Some("[]"),
            Some("{"),
            Some(r#"{"params":{"null":true}}"#),
            Some(r#"{"method":{"string":"m"}}"#),
            Some(r#"{"method":"m","params":{"null":true}}"#),
            Some(r#"{"method":{"string":"m"},"params":{"null":true},"extra":1}"#),
            Some(r#"{"method":{"string":"m"},"params":{"null":true},"approval":"prompt"}"#),
            Some(r#"{"method":{"string":"m"},"params":{"null":true},"approval":null}"#),
            Some(r#"{"method":{"string":"m"},"params":{"null":true},"deadline_ms":0}"#),
            Some(r#"{"method":{"string":"m"},"params":{"null":true},"deadline_ms":1.5}"#),
            Some(r#"{"method":{"string":"m"},"params":{"null":true},"deadline_ms":"1"}"#),
        ] {
            assert!(request_params(bad).is_err(), "{bad:?}");
        }
        // swarm_addBatch is main's only after its prompt or the site's rule:
        // with no approval it is a malformed hand-off, whatever it adds.
        let add = |approval: &str| {
            request_params(Some(&format!(
                r#"{{"method":{{"string":"swarm_addBatch"}},"params":{{"object":[]}}{approval}}}"#
            )))
        };
        assert!(add("").is_err());
        assert_eq!(
            add(r#","approval":"user""#).unwrap().approval,
            Some(Approval::User)
        );
        assert_eq!(
            add(r#","approval":"auto""#).unwrap().approval,
            Some(Approval::Auto)
        );
        // As is a sign-in.
        assert!(
            request_params(Some(
                r#"{"method":{"string":"swarm_signIn"},"params":{"object":[]}}"#
            ))
            .is_err()
        );
        // Its description has none.
        assert!(
            describe_params(Some(
                r#"{"method":{"string":"swarm_addBatch"},"params":{"object":[]}}"#
            ))
            .is_ok()
        );
    }

    /// `check: "params"` is `swarm.describe`'s alone, with that one value;
    /// `swarm.request` refuses it as any other member it doesn't know.
    #[test]
    fn a_params_check_is_a_description_s() {
        let with = |check: &str| {
            format!(r#"{{"method":{{"string":"swarm_signIn"}},"params":{{"object":[]}}{check}}}"#)
        };
        let checked = describe_params(Some(&with(r#","check":"params""#))).unwrap();
        assert!(checked.describe && checked.check);
        let described = describe_params(Some(&with(""))).unwrap();
        assert!(described.describe && !described.check);
        for bad in [
            r#","check":"all""#,
            r#","check":true"#,
            r#","check":null"#,
            r#","check":"params","approval":"user""#,
        ] {
            assert!(describe_params(Some(&with(bad))).is_err(), "{bad}");
        }
        let request =
            r#"{"method":{"string":"swarm_readChunk"},"params":{"object":[]},"check":"params"}"#;
        assert_eq!(
            request_params(Some(request)),
            Err("swarm.request's params have an unknown member")
        );
    }

    #[test]
    fn a_node_call_is_written_as_its_row_reads_it() {
        let call = NodeCall::chunk(&[0xab; 32]).with_feed([0x11; 20], 7);
        let params: serde_json::Value = serde_json::from_slice(&api_params(9, &call)).unwrap();
        assert_eq!(
            params,
            serde_json::json!({
                "for": 9, "form": "chunk", "method": "GET",
                "path": format!("/chunks/{}", "ab".repeat(32)),
                "query": [], "headers": [], "max_bytes": 4201, "stream": false,
                "feed": { "owner": "11".repeat(20), "index": 7 },
            })
        );
        let far = NodeCall::chunk(&[0; 32]).with_feed([0; 20], u64::MAX);
        let params: serde_json::Value = serde_json::from_slice(&api_params(1, &far)).unwrap();
        assert_eq!(params["feed"]["index"], "18446744073709551615");
        let upload = NodeCall::upload(
            Form::ChunkUp,
            "/chunks",
            vec![("q".into(), "1".into())],
            vec![("content-type".into(), "application/octet-stream".into())],
            Body::Base64(vec![1, 2, 3]),
        );
        let params: serde_json::Value = serde_json::from_slice(&api_params(2, &upload)).unwrap();
        assert_eq!(params["body"], serde_json::json!({ "base64": "AQID" }));
        assert_eq!(params["query"], serde_json::json!([["q", "1"]]));
        assert_eq!(params["method"], "POST");
        let tree = NodeCall::chunk(&[0; 32]).with_tree(8192, 1);
        let params: serde_json::Value = serde_json::from_slice(&api_params(3, &tree)).unwrap();
        assert_eq!(
            params["tree"],
            serde_json::json!({ "length": 8192, "depth": 1 })
        );
        let subscription = Subscription {
            kind: SubscriptionKind::Pss,
            key: [0xcd; 32],
            history: true,
        };
        assert_eq!(
            String::from_utf8(subscribe_params(4, &subscription)).unwrap(),
            format!(
                r#"{{"for":4,"kind":"pss","key":"{}","history":true}}"#,
                "cd".repeat(32)
            )
        );
        assert_eq!(
            String::from_utf8(unsubscribe_params(&JsString::from("s\"1"))).unwrap(),
            r#"{"id":"s\"1"}"#
        );
    }

    #[test]
    fn mains_answers_are_read_strictly() {
        assert_eq!(ready_reply(r#"{"ok":true}"#), Some(Ok(())));
        assert_eq!(
            ready_reply(r#"{"ok":false,"reason":"node-stopped"}"#),
            Some(Err(JsString::from("node-stopped")))
        );
        for bad in [
            r#"{"ok":true,"reason":"x"}"#,
            r#"{"ok":false}"#,
            r#"{"ok":false,"reason":""}"#,
            r#"{"ok":1}"#,
            r#"{"ok":true,"more":1}"#,
            r#"[true]"#,
            r#"[false,"node-stopped"]"#,
        ] {
            assert_eq!(ready_reply(bad), None, "{bad}");
        }
        assert_eq!(
            capabilities_reply(r#"{"ok":true,"pss_history":true}"#),
            Some(Event::Capabilities {
                ready: Ok(()),
                pss_history: true
            })
        );
        assert_eq!(
            capabilities_reply(r#"{"ok":false,"reason":"node-stopped","pss_history":false}"#),
            Some(Event::Capabilities {
                ready: Err(JsString::from("node-stopped")),
                pss_history: false
            })
        );
        for bad in [
            r#"{"ok":true}"#,
            r#"{"ok":true,"pss_history":null}"#,
            r#"{"ok":true,"pss_history":"true"}"#,
            r#"{"ok":false,"pss_history":true}"#,
            r#"{"ok":true,"reason":"x","pss_history":true}"#,
            r#"{"ok":true,"pss_history":true,"more":1}"#,
            r#"[true,null,true]"#,
        ] {
            assert_eq!(capabilities_reply(bad), None, "{bad}");
        }
        // No other check's answer has it.
        assert_eq!(ready_reply(r#"{"ok":true,"pss_history":true}"#), None);
        let whole = r#"{"status":200,"status_text":"OK","headers":[["content-type","x"]],"body_base64":"AQI="}"#;
        assert_eq!(
            api_reply(whole, false),
            Some(Event::Reply(Reply {
                status: 200,
                status_text: "OK".into(),
                headers: vec![("content-type".into(), "x".into())],
                body: vec![1, 2],
            }))
        );
        let head = r#"{"status":200,"status_text":"OK","headers":[]}"#;
        assert!(matches!(api_reply(head, true), Some(Event::Head(_))));
        assert_eq!(api_reply(head, false), None, "a whole call needs its body");
        assert_eq!(
            api_reply(r#"{"failed":"busy"}"#, false),
            Some(Event::Failed(Failed::Busy))
        );
        for bad in [
            r#"{"failed":"gone"}"#,
            r#"{"status":99,"status_text":"","headers":[],"body_base64":""}"#,
            r#"{"status":600,"status_text":"","headers":[],"body_base64":""}"#,
            r#"{"status":200,"status_text":"","headers":[],"body_base64":"AQ"}"#,
            r#"{"status":200,"status_text":"","headers":[["a"]],"body_base64":""}"#,
            r#"{"status":200,"status_text":"","headers":[],"body_base64":"","x":1}"#,
            r#"{"status":"200","status_text":"","headers":[],"body_base64":""}"#,
            r#"[200,"",[],""]"#,
            r#"["busy"]"#,
        ] {
            assert_eq!(api_reply(bad, false), None, "{bad}");
        }
        assert_eq!(
            subscribe_reply(r#"{"id":"sub-1"}"#),
            Some(Ok(JsString::from("sub-1")))
        );
        assert_eq!(
            subscribe_reply(r#"{"failed":{"reason":"too_many_subscriptions","message":"m"}}"#),
            Some(Err(OpenFailed {
                reason: Some(JsString::from("too_many_subscriptions")),
                message: JsString::from("m"),
            }))
        );
        for bad in [
            r#"{}"#,
            r#"{"id":""}"#,
            r#"{"id":"a","failed":{"message":"m"}}"#,
            r#"{"failed":{"reason":"x"}}"#,
            r#"["sub-1"]"#,
            r#"{"failed":["x","m"]}"#,
        ] {
            assert_eq!(subscribe_reply(bad), None, "{bad}");
        }
        assert!(unsubscribe_reply("{}"));
        assert!(!unsubscribe_reply(r#"{"closed":true}"#));
        assert!(!unsubscribe_reply("[]"));
        assert_eq!(
            refusal(r#"{"code":"cancelled","message":"Cancelled"}"#),
            Some(Refusal::Cancelled)
        );
        assert_eq!(
            refusal(r#"{"code":"invalid_argument","message":"m","data":{"rule":"ended"}}"#),
            Some(Refusal::Rule(Rule::Ended))
        );
        for bad in [
            r#"{"code":"invalid_argument","message":"m"}"#,
            r#"{"code":"invalid_argument","message":"m","data":{"rule":"other"}}"#,
            r#"{"code":"invalid_argument","message":"m","data":{"rule":"form","x":1}}"#,
            r#"{"code":"busy","message":"m"}"#,
        ] {
            assert_eq!(refusal(bad), None, "{bad}");
        }
    }
}
