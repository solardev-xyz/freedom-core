//! Node calls (design 0015, "Node access" > `shell.swarm_api`): the forms,
//! the call a machine asks for and what each costs the swarm thread's
//! memory ("The swarm thread's memory"), and main's answers, read strictly
//! (design 0015, "Requests the core makes").

use crate::chunks::hex;
use crate::errors::{self, ERROR_BODY_CAP, NodeError, Site};
use crate::json::ReadError;
use crate::stamps::{ELEMENT_BYTES, STAMPS_BATCH_CAP, STAMPS_REPLY_CAP};

const KIB: usize = 1024;

/// A whole chunk reply's cap: a SOC, 32 + 65 + 8 + 4,096 bytes.
pub const CHUNK_REPLY_CAP: usize = 4201;
/// A whole JSON reply's cap but `/stamps`'.
pub const JSON_REPLY_CAP: usize = 64 * KIB;
/// The least a whole call reserves: any call can bring an error body and
/// its transcoding (design 0015, "The swarm thread's memory").
pub const CHARGE_FLOOR: usize = 512 * KIB;
/// The serialized reply's room beside its body.
const ENVELOPE: usize = 16 * KIB;

/// Reply headers: at most this many, names and values and the reason
/// phrase within their bounds (design 0015, `shell.swarm_api`).
pub const MAX_REPLY_HEADERS: usize = 8;
pub const MAX_HEADER_NAME: usize = 64;
pub const MAX_HEADER_VALUE: usize = KIB;
pub const MAX_REASON: usize = KIB;

/// 0007's per-stream window, which credit extends.
pub const WINDOW: u64 = 128 * 1024;
/// A data frame's most bytes.
pub const MAX_FRAME: usize = 64 * 1024;

/// `shell.swarm_api`'s forms.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Form {
    Chunk,
    Bytes,
    FeedHead,
    Tag,
    Addresses,
    /// Ant's own `GET /health` (#1416's claim check: its wallet scan and
    /// version), an Ant-only route (design 0015's D2).
    Health,
    Stamps,
    Stamp,
    BzzFile,
    BzzTar,
    BytesUp,
    ChunkUp,
    SocUp,
    FeedManifest,
    PssSend,
    /// An ACT share (freedom-browser #1187): `GET /bytes/<r>` with
    /// `swarm-act-*` headers, which the node opens with its own key.
    ActBytes,
    /// An ACT share's file in a manifest: `GET /bzz/<r>/<path>`.
    ActBzz,
    /// Ant's adoption of a batch a site paid for (#1416's `connectBatch`):
    /// `POST /v0/storage/connect` with a JSON body, an Ant-only route
    /// (design 0015's D2).
    StorageConnect,
}

impl Form {
    /// The form's name on the wire.
    pub fn as_str(self) -> &'static str {
        match self {
            Form::Chunk => "chunk",
            Form::Bytes => "bytes",
            Form::FeedHead => "feed_head",
            Form::Tag => "tag",
            Form::Addresses => "addresses",
            Form::Health => "health",
            Form::Stamps => "stamps",
            Form::Stamp => "stamp",
            Form::BzzFile => "bzz_file",
            Form::BzzTar => "bzz_tar",
            Form::BytesUp => "bytes_up",
            Form::ChunkUp => "chunk_up",
            Form::SocUp => "soc_up",
            Form::FeedManifest => "feed_manifest",
            Form::PssSend => "pss_send",
            Form::ActBytes => "act_bytes",
            Form::ActBzz => "act_bzz",
            Form::StorageConnect => "storage_connect",
        }
    }

    /// Its HTTP method.
    pub fn method(self) -> &'static str {
        match self {
            Form::Chunk
            | Form::Bytes
            | Form::FeedHead
            | Form::Tag
            | Form::Addresses
            | Form::Health
            | Form::Stamps
            | Form::Stamp
            | Form::ActBytes
            | Form::ActBzz => "GET",
            Form::BzzFile
            | Form::BzzTar
            | Form::BytesUp
            | Form::ChunkUp
            | Form::SocUp
            | Form::FeedManifest
            | Form::PssSend
            | Form::StorageConnect => "POST",
        }
    }

    /// Whether its reply streams (under `max_bytes`).
    pub fn streams(self) -> bool {
        matches!(self, Form::Bytes | Form::ActBytes | Form::ActBzz)
    }

    /// A whole reply's cap (none for a streamed one: its `max_bytes`).
    pub fn cap(self) -> usize {
        match self {
            Form::Chunk | Form::FeedHead => CHUNK_REPLY_CAP,
            Form::Bytes | Form::ActBytes | Form::ActBzz => 0,
            Form::Stamps => STAMPS_REPLY_CAP,
            _ => JSON_REPLY_CAP,
        }
    }

    /// Whether its whole reply is JSON, read by a typed reader.
    pub fn json(self) -> bool {
        !matches!(
            self,
            Form::Chunk | Form::FeedHead | Form::Bytes | Form::ActBytes | Form::ActBzz
        )
    }

    /// The typed reader's element cap `E` (design 0015, "JSON replies").
    pub fn elements(self) -> usize {
        match self {
            Form::Stamps => STAMPS_BATCH_CAP,
            _ if self.json() => 1,
            _ => 0,
        }
    }
}

/// `b64(m)`: 4⌈m / 3⌉.
pub fn b64(m: usize) -> usize {
    m.div_ceil(3).saturating_mul(4)
}

/// What a whole call reserves before it goes (design 0015, "The swarm
/// thread's memory"): `m + 2 × b64(m) + 16 KiB` for a binary body,
/// `4m + 2 × b64(m) + 16 KiB + E × 256 B` for JSON, `m` the form's cap,
/// and never less than [`CHARGE_FLOOR`].
pub fn whole_charge(form: Form) -> usize {
    let m = form.cap();
    let base = if form.json() {
        m.saturating_mul(4)
            .saturating_add(b64(m).saturating_mul(2))
            .saturating_add(ENVELOPE)
            .saturating_add(form.elements().saturating_mul(ELEMENT_BYTES))
    } else {
        m.saturating_add(b64(m).saturating_mul(2))
            .saturating_add(ENVELOPE)
    };
    base.max(CHARGE_FLOOR)
}

/// What a streamed read for a page reserves: `n + 2 × b64(n) + 16 KiB`,
/// `n` what the read may hold, and at least [`CHARGE_FLOOR`] for an error.
pub fn stream_charge(n: usize) -> usize {
    n.saturating_add(b64(n).saturating_mul(2))
        .saturating_add(ENVELOPE)
        .max(CHARGE_FLOOR)
}

/// What `readData`'s leaves' stream reserves (design 0015, "The swarm
/// thread's memory"): a streamed read's `n + 2 × b64(n) + 16 KiB`, and
/// beside it a `chunk` call's charge, the room for the one leaf's own
/// chunk its request may have out at a time ([`crate::machine::Cx::leaf_chunk`]).
/// An error reply, which comes in the bytes' place, takes that room too,
/// so the charge is never less than a streamed read's. The request keeps
/// it until its answer, and asks nothing more of the pool after it.
pub fn leaves_charge(n: usize) -> usize {
    n.saturating_add(b64(n).saturating_mul(2))
        .saturating_add(ENVELOPE)
        .saturating_add(whole_charge(Form::Chunk))
}

/// A feed update a `chunk` call asks for: main builds its address from
/// these and the row's topic.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FeedRef {
    pub owner: [u8; 20],
    pub index: u64,
}

/// The occurrence a `chunk` call under `readData` fetches: its logical
/// length and depth.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TreeRef {
    pub length: u64,
    pub depth: u8,
}

/// A request body: inline (at most 64 KiB), or a stream the core writes
/// through `swarm.body` (the Publish and write pieces).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Body {
    Base64(Vec<u8>),
    Stream { bytes: u64 },
}

/// The most bytes of an inline (`{ base64 }`) body.
pub const INLINE_BODY: usize = 64 * KIB;

/// The core's answer to main's `swarm.body`, one part at a time (design
/// 0015, "Streams"): the head with the body's length, data frames of 1 to
/// [`MAX_FRAME`] bytes within main's window, and one terminal.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BodyOut {
    Head { bytes: u64 },
    Data(Vec<u8>),
    End,
    Abort(BodyAbort),
}

/// How the core ends a body short (design 0015, "Streams"): main's call
/// went, a core failure, or a part it was copying failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BodyAbort {
    Cancelled,
    Internal,
    BodyStreamError,
}

/// What an ACT share's read names ([`NodeCall::act`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ActShare<'a> {
    /// The reference, lowercase hex (32 or 64 bytes).
    pub reference: &'a str,
    /// `Some` for a file in a manifest: its path, each segment encoded.
    pub path: Option<&'a str>,
    pub publisher: &'a [u8; 33],
    pub history: &'a [u8; 32],
    pub timestamp: Option<u64>,
}

/// One `shell.swarm_api` call: `{ for, form, method, path, query, headers,
/// body, max_bytes, stream, feed?, tree? }` without `for`, which is the
/// request's own. `headers` are the row's; main adds bee-js's `accept`
/// and `accept-encoding: identity`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NodeCall {
    pub form: Form,
    pub path: String,
    pub query: Vec<(String, String)>,
    pub headers: Vec<(String, String)>,
    pub body: Option<Body>,
    pub max_bytes: usize,
    pub feed: Option<FeedRef>,
    pub tree: Option<TreeRef>,
}

impl NodeCall {
    fn get(form: Form, path: String, max_bytes: usize) -> NodeCall {
        NodeCall {
            form,
            path,
            query: Vec::new(),
            headers: Vec::new(),
            body: None,
            max_bytes,
            feed: None,
            tree: None,
        }
    }

    /// `GET /chunks/<a>`.
    pub fn chunk(address: &[u8; 32]) -> NodeCall {
        NodeCall::get(
            Form::Chunk,
            format!("/chunks/{}", hex(address)),
            CHUNK_REPLY_CAP,
        )
    }

    /// The feed update this `chunk` call asks for.
    pub fn with_feed(mut self, owner: [u8; 20], index: u64) -> NodeCall {
        self.feed = Some(FeedRef { owner, index });
        self
    }

    /// The tree occurrence this `chunk` call fetches.
    pub fn with_tree(mut self, length: u64, depth: u8) -> NodeCall {
        self.tree = Some(TreeRef { length, depth });
        self
    }

    /// `GET /bytes/<a>`, streamed, held to `max_bytes`, with `range:
    /// bytes=<s>-<e>` or none.
    pub fn bytes(address: &[u8; 32], range: Option<(u64, u64)>, max_bytes: usize) -> NodeCall {
        let mut call = NodeCall::get(Form::Bytes, format!("/bytes/{}", hex(address)), max_bytes);
        if let Some((start, end)) = range {
            call.headers
                .push(("range".to_owned(), format!("bytes={start}-{end}")));
        }
        call
    }

    /// An ACT share's read (#1187's `openActShare`): `GET /bytes/<r>` for a
    /// blob, or `GET /bzz/<r>/<path>` for a file in a manifest, `path`'s
    /// segments each already encoded; the publisher's compressed key, the
    /// history's address and the timestamp, when given, as main's headers.
    pub fn act(share: &ActShare<'_>, max_bytes: usize) -> NodeCall {
        let (form, path) = match share.path {
            None => (Form::ActBytes, format!("/bytes/{}", share.reference)),
            Some(path) => (Form::ActBzz, format!("/bzz/{}/{path}", share.reference)),
        };
        let mut call = NodeCall::get(form, path, max_bytes);
        call.headers
            .push(("swarm-act-publisher".to_owned(), hex(share.publisher)));
        call.headers
            .push(("swarm-act-history-address".to_owned(), hex(share.history)));
        if let Some(timestamp) = share.timestamp {
            call.headers
                .push(("swarm-act-timestamp".to_owned(), timestamp.to_string()));
        }
        call
    }

    /// `GET /feeds/<o>/<t>` with `swarm-only-root-chunk: true`: the index
    /// lookup, whose headers alone the core reads.
    pub fn feed_head(owner: &[u8; 20], topic: &[u8; 32]) -> NodeCall {
        let mut call = NodeCall::get(
            Form::FeedHead,
            format!("/feeds/{}/{}", hex(owner), hex(topic)),
            CHUNK_REPLY_CAP,
        );
        call.headers
            .push(("swarm-only-root-chunk".to_owned(), "true".to_owned()));
        call
    }

    /// `GET /stamps`, whole, at most 1 MiB.
    pub fn stamps() -> NodeCall {
        NodeCall::get(Form::Stamps, "/stamps".to_owned(), STAMPS_REPLY_CAP)
    }

    /// `GET /stamps/<b>`, whole, at most 64 KiB.
    pub fn stamp(batch: &[u8; 32]) -> NodeCall {
        NodeCall::get(
            Form::Stamp,
            format!("/stamps/{}", hex(batch)),
            JSON_REPLY_CAP,
        )
    }

    /// `GET /addresses`, whole, at most 64 KiB.
    pub fn addresses() -> NodeCall {
        NodeCall::get(Form::Addresses, "/addresses".to_owned(), JSON_REPLY_CAP)
    }

    /// `GET /health`, whole, at most 64 KiB: Ant's own (#1416).
    pub fn health() -> NodeCall {
        NodeCall::get(Form::Health, "/health".to_owned(), JSON_REPLY_CAP)
    }

    /// `POST /v0/storage/connect` (#1416's `connectBatch`): Ant adopts
    /// `batch`, bound to `relay` when given; the body as main's
    /// `antRequest` sends it, `JSON.stringify({ batchId, relay? })`. Its
    /// answer is whole JSON of at most 64 KiB.
    pub fn storage_connect(batch: &[u8; 32], relay: Option<&str>) -> NodeCall {
        let mut members = vec![("batchId", crate::value::Value::str(&hex(batch)))];
        if let Some(relay) = relay {
            members.push(("relay", crate::value::Value::str(relay)));
        }
        let body = crate::value::Value::object(members)
            .stringify()
            .unwrap_or_default();
        NodeCall {
            form: Form::StorageConnect,
            path: "/v0/storage/connect".to_owned(),
            query: Vec::new(),
            headers: vec![("content-type".to_owned(), "application/json".to_owned())],
            body: Some(Body::Base64(body.into_bytes())),
            max_bytes: JSON_REPLY_CAP,
            feed: None,
            tree: None,
        }
    }

    /// `GET /tags/<uid>`, whole.
    pub fn tag(uid: u64) -> NodeCall {
        NodeCall::get(Form::Tag, format!("/tags/{uid}"), JSON_REPLY_CAP)
    }

    /// An upload, `POST <path>` with its form's headers and `body`; its
    /// result is whole JSON of at most 64 KiB.
    pub fn upload(
        form: Form,
        path: &str,
        query: Vec<(String, String)>,
        headers: Vec<(String, String)>,
        body: Body,
    ) -> NodeCall {
        NodeCall {
            form,
            path: path.to_owned(),
            query,
            headers,
            body: Some(body),
            max_bytes: JSON_REPLY_CAP,
            feed: None,
            tree: None,
        }
    }

    /// Its HTTP method.
    pub fn method(&self) -> &'static str {
        self.form.method()
    }

    /// Whether its reply streams.
    pub fn stream(&self) -> bool {
        self.form.streams()
    }
}

/// A whole reply: `{ status, status_text, headers, body_base64 }`, the
/// body decoded.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Reply {
    pub status: u16,
    pub status_text: String,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

/// A streamed reply's head: `{ status, status_text, headers }`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Head {
    pub status: u16,
    pub status_text: String,
    pub headers: Vec<(String, String)>,
}

/// `headers.get(name)`: a name's values joined with `, `, case-insensitive.
pub fn header<'h>(headers: &'h [(String, String)], name: &str) -> Option<HeaderValue<'h>> {
    let mut found = headers.iter().filter(|(n, _)| n.eq_ignore_ascii_case(name));
    let first = found.next()?;
    Some(HeaderValue {
        first: &first.1,
        rest: found.map(|(_, v)| v.as_str()).collect(),
    })
}

/// A header's value, as `Headers.get` joins it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HeaderValue<'h> {
    first: &'h str,
    rest: Vec<&'h str>,
}

impl HeaderValue<'_> {
    pub fn text(&self) -> String {
        let mut out = self.first.to_owned();
        for more in &self.rest {
            out.push_str(", ");
            out.push_str(more);
        }
        out
    }
}

impl Reply {
    pub fn ok(&self) -> bool {
        (200..300).contains(&self.status)
    }

    /// The node's error at a call site, from at most 8 KiB of the body
    /// (deviation `error-body-bound`); an error body nested past the
    /// readers' bound fails the call `error`.
    pub fn error(&self, site: Site) -> Result<NodeError, Failed> {
        errors::http_error(site, self.status, &self.status_text, &self.body).map_err(|e| match e {
            ReadError::TooDeep | ReadError::Syntax(_) => Failed::Error,
        })
    }

    pub fn header(&self, name: &str) -> Option<HeaderValue<'_>> {
        header(&self.headers, name)
    }
}

impl Head {
    pub fn header(&self, name: &str) -> Option<HeaderValue<'_>> {
        header(&self.headers, name)
    }
}

/// Why a call failed before any reply (`{ failed }`): 0009's closed set
/// plus `busy` and `stopped`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Failed {
    Unreachable,
    Error,
    Aborted,
    TooLarge,
    Busy,
    /// Main has no node to dial: the node stopped, or its URL went, after
    /// a readiness answer.
    Stopped,
}

/// A streamed reply's end before its last byte: main's abort codes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Abort {
    Cancelled,
    Stalled,
    BodyStreamError,
    /// Past `max_bytes`.
    TooLarge,
    /// `body_stream_error` with main's reason, on a `shell.swarm_part`
    /// stream only: reading the part's file failed with this error code
    /// (a picked file's `EIO`, `ENOENT`, `EACCES`). The reference's
    /// `describePickedPathError` names the file and the code.
    Unreadable(ErrorCode),
}

/// An error code's name as main gives it with a part's abort: an errno
/// name, `^[A-Z][A-Z0-9_]{0,31}$`.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct ErrorCode {
    len: u8,
    name: [u8; 32],
}

impl ErrorCode {
    /// The code, where `name` is one: `None` for anything else.
    pub fn new(name: &str) -> Option<ErrorCode> {
        let bytes = name.as_bytes();
        let first_ok = bytes.first().is_some_and(u8::is_ascii_uppercase);
        let rest_ok = bytes
            .iter()
            .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || *b == b'_');
        if !first_ok || !rest_ok || bytes.len() > 32 {
            return None;
        }
        let mut code = ErrorCode {
            len: u8::try_from(bytes.len()).ok()?,
            name: [0; 32],
        };
        code.name[..bytes.len()].copy_from_slice(bytes);
        Some(code)
    }

    pub fn as_str(&self) -> &str {
        // Only ASCII is ever stored.
        std::str::from_utf8(&self.name[..usize::from(self.len)]).unwrap_or_default()
    }
}

impl std::fmt::Debug for ErrorCode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "ErrorCode({})", self.as_str())
    }
}

/// The grammar's rule main refused a call by (`invalid_argument` with
/// `data: { rule }`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Rule {
    Form,
    Order,
    Count,
    Value,
    Header,
    Query,
    Body,
    Ended,
}

/// The text the reference gives a transport failure of each class
/// (deviation `transport-error-text`: one text a class, where undici's
/// message names its cause): `unreachable`, `error` and `aborted`; and
/// `stopped`'s, the reference's own for a node with no URL. Each call site
/// answers `too_large` and `busy` itself; here they read as `error`.
pub fn transport_text(failed: Failed) -> &'static str {
    match failed {
        Failed::Unreachable => UNREACHABLE_TEXT,
        Failed::Aborted => ABORTED_TEXT,
        Failed::Stopped => STOPPED_TEXT,
        Failed::Error | Failed::TooLarge | Failed::Busy => ERROR_TEXT,
    }
}

/// undici's text for a dial that found no node.
pub const UNREACHABLE_TEXT: &str = "fetch failed";
/// undici's text for a reply the node cut off, the reference's in every
/// such vector but one (`terminated`, a body that didn't decode).
pub const ERROR_TEXT: &str = "fetch failed: other side closed";
/// The `AbortError`'s.
pub const ABORTED_TEXT: &str = "This operation was aborted";
/// The reference's text when there is no node to call
/// (publish-service.js's `publishPageData`, swarm-service.js's `getBee`):
/// every method answers a `stopped` call -32603 with it.
pub const STOPPED_TEXT: &str = "Swarm node is not ready";

/// What strict reading refuses in a reply (a protocol error).
pub(crate) fn reply_in_bounds(
    status: u16,
    status_text: &str,
    headers: &[(String, String)],
) -> bool {
    (100..=599).contains(&status)
        && status_text.len() <= MAX_REASON
        && headers.len() <= MAX_REPLY_HEADERS
        && headers.iter().all(|(n, v)| {
            !n.is_empty() && n.len() <= MAX_HEADER_NAME && v.len() <= MAX_HEADER_VALUE
        })
}

/// The most of an error body main sends.
pub const ERROR_BODY: usize = ERROR_BODY_CAP;

#[cfg(test)]
mod tests {
    use super::*;

    /// `readData`'s leaves' charge: never less than a streamed read's, and
    /// a `chunk` call's charge above what the bytes and their answer take,
    /// for every size the walk streams (past one chunk, up to the larger
    /// read budget's `maxBytes`).
    #[test]
    fn the_leaves_charge_has_room_for_a_leafs_own_chunk() {
        let most = crate::budgets::CONNECTED.max_bytes as usize;
        for n in [4097, 8192, 64 * KIB, 139 * KIB, 140 * KIB, 1 << 20, most] {
            let charge = leaves_charge(n);
            assert!(charge >= stream_charge(n), "{n}");
            let answer = n + 2 * b64(n) + ENVELOPE;
            assert!(charge - answer >= whole_charge(Form::Chunk), "{n}");
        }
        // A chunk call's charge is the floor: an error body can come.
        assert_eq!(whole_charge(Form::Chunk), CHARGE_FLOOR);
    }
}
