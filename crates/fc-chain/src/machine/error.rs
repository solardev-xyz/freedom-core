//! Errors as the router throws them, and the machine's own failures
//! (design 0005, Errors and text).
//!
//! A [`Thrown`] is today's error: its constructor, its message and its own
//! enumerable properties in order, which is what main rebuilds and what
//! dApps see. Its text comes either from a node's error the core parsed out
//! of an answer ([`Origin::Node`]) or from the core's own texts
//! ([`Origin::Core`]); verifiers and transports never supply text.

use std::cell::RefCell;
use std::rc::Rc;

use super::budget::Charge;
use super::config::number_text;
use crate::js::JsString;
use crate::pattern::{JsPattern, MatchText};
use crate::text::safe_error_message;

/// An own property's value: JSON text, or `undefined`. The text is
/// shared: a copy of an error costs no copy of its data.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Prop {
    Undefined,
    Json(Rc<str>),
}

impl Prop {
    pub(crate) fn of(text: Option<&str>) -> Self {
        text.map_or(Self::Undefined, |t| Self::Json(t.into()))
    }

    pub(crate) fn string(text: &str) -> Self {
        Self::Json(JsString::from(text).to_json().into())
    }

    /// The JSON text, `None` for `undefined`.
    pub fn json(&self) -> Option<&str> {
        match self {
            Self::Undefined => None,
            Self::Json(text) => Some(text),
        }
    }
}

/// The error's constructor.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ErrorClass {
    Error,
    TypeError,
    SyntaxError,
    RangeError,
    /// `SourceUnavailableError`: the next source; never the last error.
    SourceUnavailable,
    /// `SourceDeadlineError`, a `SourceUnavailableError`.
    SourceDeadline,
    /// `TruncatedLogsError`: ends the request at once.
    TruncatedLogs,
}

impl ErrorClass {
    /// The constructor's name.
    pub fn constructor(self) -> &'static str {
        match self {
            Self::Error => "Error",
            Self::TypeError => "TypeError",
            Self::SyntaxError => "SyntaxError",
            Self::RangeError => "RangeError",
            Self::SourceUnavailable => "SourceUnavailableError",
            Self::SourceDeadline => "SourceDeadlineError",
            Self::TruncatedLogs => "TruncatedLogsError",
        }
    }

    /// `error.name`.
    pub fn name(self) -> &'static str {
        self.constructor()
    }

    pub(crate) fn from_name(name: &str) -> Self {
        match name {
            "TypeError" => Self::TypeError,
            "SyntaxError" => Self::SyntaxError,
            "RangeError" => Self::RangeError,
            _ => Self::Error,
        }
    }
}

/// Where an error's text came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Origin {
    /// A JSON-RPC error object the core parsed out of an answer.
    Node,
    /// The core's own texts.
    Core,
}

/// What a quorum round that failed leaves for Direct.
#[derive(Debug, Clone, PartialEq)]
pub(crate) struct QuorumMiss {
    /// `directUnansweredUrls`: the members that never answered.
    pub unanswered: Vec<String>,
    /// `directAttemptedUrls`: every member.
    pub attempted: Vec<String>,
    /// `directFallback`: the lowest-index member that answered.
    pub fallback: Option<Rc<Fallback>>,
    /// Why the last member in registry order that said so didn't run a call,
    /// when none gave a result (deviation `member-errors`). For the read to
    /// take.
    pub refusal: RefCell<Option<Thrown>>,
    /// `quorumServesSpan`: a quorum is known to serve this log scan's span,
    /// so Direct isn't asked to settle it.
    pub serves_span: bool,
}

/// A quorum member's answer Direct reuses without a new request.
#[derive(Debug, Clone, PartialEq)]
pub(crate) struct Fallback {
    pub url: String,
    /// Its result's JSON text, `None` for `undefined`.
    pub result: Option<Rc<super::text::Retained>>,
    pub agreed: Vec<String>,
    pub dissented: Vec<String>,
    pub queried: Vec<String>,
    /// `{ k, m, achieved: false }`.
    pub k: usize,
    pub m: f64,
}

/// An error as the router throws it.
#[derive(Debug, Clone)]
pub struct Thrown {
    pub class: ErrorClass,
    /// Shared, like the properties: the router keeps an error in several
    /// places (the last error, the kept one, the failures), and a node's
    /// can be as large as its answer.
    pub message: Rc<JsString>,
    /// Own enumerable properties, in order.
    pub props: Vec<(&'static str, Prop)>,
    pub origin: Origin,
    /// A failed quorum's evidence for Direct; never in a reply.
    pub(crate) quorum: Option<Rc<QuorumMiss>>,
    /// Main classed a Colibri failure, or a verified revert, as a capacity
    /// limit: the one bit of the adapter's text the adaptive bypass needs;
    /// never in a reply.
    pub(crate) capacity: bool,
    /// A node said that the contract reverted ([`reports_revert`]).
    pub(crate) reverted: bool,
    /// The quorum's answer: enough providers reported this contract error
    /// (deviation `revert-agreement`). No other source is asked.
    pub(crate) agreed: bool,
    /// A node error's charge against its request's budget, held while any
    /// copy of it lives (`memory-budgets`).
    pub(crate) charge: Option<Rc<Charge>>,
    /// An answer over a scan's result cap (main's #1650,
    /// [`Thrown::oversized`]), and what the core could read of it.
    pub(crate) over_cap: Option<OverCap>,
}

/// What the core could read of a scan's answer over its result cap
/// (deviation `oversized-quorum`). It reads a 2xx body to the bounds' 18 MiB
/// only for this: the answer is the endpoint's failure, as on main.
#[derive(Debug, Clone)]
pub(crate) enum OverCap {
    /// A list of logs: its blocks and how many logs each, sorted.
    Logs(Rc<Vec<(u64, u32)>>),
    /// Read, but not a list of logs: nothing it says counts.
    Junk,
    /// Past the bounds' cap, unread.
    Past,
}

/// What two endpoints' contract errors have to share to be the same one.
#[derive(Debug, Clone, Copy)]
pub(crate) struct ContractError<'e> {
    code: &'e str,
    /// The revert data's hex, without its `0x`; `None` where the node sent
    /// none.
    data: Option<&'e str>,
}

impl PartialEq for ContractError<'_> {
    fn eq(&self, other: &Self) -> bool {
        self.code == other.code
            && match (self.data, other.data) {
                (Some(a), Some(b)) => a.eq_ignore_ascii_case(b),
                (None, None) => true,
                _ => false,
            }
    }
}

/// Errors compare by what a reply carries.
impl PartialEq for Thrown {
    fn eq(&self, other: &Self) -> bool {
        self.class == other.class
            && self.message == other.message
            && self.props == other.props
            && self.origin == other.origin
    }
}

static CAPACITY_TEXT: JsPattern = JsPattern::new(
    r"out of gas|execution (?:gas|resource) limit|exceeds? (?:the )?(?:gas|execution) limit",
    "i",
);

/// `failureKind(error)`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum FailureKind {
    Capacity,
    Timeout,
}

impl Thrown {
    fn core(class: ErrorClass, message: impl Into<JsString>) -> Self {
        Self {
            class,
            message: Rc::new(message.into()),
            props: Vec::new(),
            origin: Origin::Core,
            quorum: None,
            capacity: false,
            reverted: false,
            agreed: false,
            charge: None,
            over_cap: None,
        }
    }

    /// `new OversizedResponseError(maxBytes)` (main's #1650): a scan's
    /// answer over its result cap, the endpoint's failure as on main, with
    /// what the core read of it. Coded and worded as a response-size limit:
    /// the Ant profile ranks it as the request's, so it ends the request,
    /// and learns no block-range cap or cooldown from it. Ant halves its
    /// window on it.
    pub(crate) fn oversized(max_bytes: usize, over: OverCap) -> Self {
        let mut error = Self::core(
            ErrorClass::Error,
            crate::ant::oversized_response_text(max_bytes).as_str(),
        );
        error.props = vec![
            ("name", Prop::string("OversizedResponseError")),
            (
                "code",
                Prop::Json(crate::ant::OVERSIZED_RESPONSE_CODE.to_string().into()),
            ),
        ];
        error.over_cap = Some(over);
        error
    }

    /// An answer over a scan's result cap ([`Thrown::oversized`]).
    pub(crate) fn is_oversized(&self) -> bool {
        self.over_cap.is_some()
    }

    /// `MissingLogsError` (deviation `oversized-quorum`): an answer, a
    /// quorum's included, left out a known match
    /// ([`crate::ant::MISSING_LOGS_TEXT`]). Ant retries the range later
    /// rather than narrowing it.
    pub(crate) fn missing_logs() -> Self {
        let mut error = Self::core(ErrorClass::Error, crate::ant::MISSING_LOGS_TEXT);
        error.props = vec![
            ("name", Prop::string("MissingLogsError")),
            (
                "code",
                Prop::Json(crate::ant::MISSING_LOGS_CODE.to_string().into()),
            ),
        ];
        error
    }

    /// The refusal Ant gets for an answer over `max_bytes`, built at the
    /// read's outcome: main's [`Thrown::oversized`], or for a one-block scan,
    /// which can't be narrowed, worded to match none of Ant's needles
    /// ([`crate::ant::oversized_block_text`]).
    pub(crate) fn result_refusal(max_bytes: usize, span: Option<u64>) -> Self {
        let mut error = Self::oversized(max_bytes, OverCap::Junk);
        error.over_cap = None;
        if span == Some(1) {
            error.message = Rc::new(JsString::from(
                crate::ant::oversized_block_text(max_bytes).as_str(),
            ));
        }
        error
    }

    /// A plain `Error` with the core's text.
    pub(crate) fn error(message: &str) -> Self {
        Self::core(ErrorClass::Error, message)
    }

    /// `new SourceUnavailableError(message, failureKind)`.
    pub(crate) fn unavailable_kind(message: impl Into<JsString>, kind: Option<&str>) -> Self {
        let mut error = Self::core(ErrorClass::SourceUnavailable, message);
        error.props = vec![
            ("name", Prop::string("SourceUnavailableError")),
            (
                "failureKind",
                kind.map_or(Prop::Json("null".into()), Prop::string),
            ),
        ];
        error
    }

    pub(crate) fn unavailable(message: impl Into<JsString>) -> Self {
        Self::unavailable_kind(message, None)
    }

    /// `new SourceDeadlineError(source, timeoutMs)`.
    pub(crate) fn source_deadline(source: &str, timeout: f64) -> Self {
        let message = format!(
            "{source} exceeded its {}ms interactive deadline",
            number_text(timeout)
        );
        let mut error = Self::unavailable_kind(message.as_str(), Some("timeout"));
        error.class = ErrorClass::SourceDeadline;
        error.props[0].1 = Prop::string("SourceDeadlineError");
        error
    }

    /// The router's own timeout of an exchange, or of a quorum's members
    /// cut at its deadline: `RPC query timeout after <n>ms`.
    pub(crate) fn rpc_timeout(timeout: f64) -> Self {
        let message = format!("RPC query timeout after {}ms", number_text(timeout));
        let mut error = Self::core(ErrorClass::Error, message.as_str());
        error.props = vec![("failureKind", Prop::string("timeout"))];
        error
    }

    /// A node's JSON-RPC error: `code` and `data` are always own
    /// properties, `undefined` when the node sent none.
    pub(crate) fn node(error: &crate::answer::NodeError<'_>) -> Self {
        Self {
            class: ErrorClass::Error,
            message: Rc::new(error.message.clone()),
            props: vec![
                ("code", Prop::of(error.code)),
                ("data", Prop::of(error.data)),
            ],
            origin: Origin::Node,
            quorum: None,
            capacity: false,
            reverted: reports_revert(error),
            agreed: false,
            charge: None,
            over_cap: None,
        }
    }

    /// An error of another constructor with the core's text.
    pub(crate) fn of_class(class: ErrorClass, message: impl Into<JsString>) -> Self {
        Self::core(class, message)
    }

    /// Holds `charge` for its text and data while any copy of it lives.
    pub(crate) fn charged(mut self, charge: Charge) -> Self {
        self.charge = Some(Rc::new(charge));
        self
    }

    /// Adds an own property.
    pub(crate) fn with(mut self, key: &'static str, value: Prop) -> Self {
        self.props.push((key, value));
        self
    }

    /// An own property's value.
    pub fn prop(&self, key: &str) -> Option<&Prop> {
        self.props.iter().find(|(k, _)| *k == key).map(|(_, v)| v)
    }

    /// `error.code`'s JSON text.
    pub fn code(&self) -> Option<&str> {
        self.prop("code").and_then(Prop::json)
    }

    /// What its text holds, as the budget counts it.
    pub(crate) fn bytes(&self) -> usize {
        self.message.len().saturating_mul(2).saturating_add(
            self.props
                .iter()
                .map(|(_, v)| v.json().map_or(0, str::len))
                .sum(),
        )
    }

    /// What it holds on the heap: its message's units and its
    /// properties' texts, with their shared headers.
    pub(crate) fn heap_bytes(&self) -> usize {
        const RC: usize = 2 * std::mem::size_of::<usize>();
        let props = self
            .props
            .capacity()
            .saturating_mul(std::mem::size_of::<(&'static str, Prop)>());
        RC + std::mem::size_of::<JsString>()
            + self.message.heap_bytes()
            + props
            + self
                .props
                .iter()
                .map(|(_, v)| v.json().map_or(0, |json| RC + json.len()))
                .sum::<usize>()
    }

    /// The length of its message's JSON and its properties' texts, measured
    /// without writing them.
    pub(crate) fn json_len(&self) -> usize {
        self.message.json_len()
            + self
                .props
                .iter()
                .map(|(k, v)| k.len() + v.json().map_or(0, str::len))
                .sum::<usize>()
    }

    /// `instanceof SourceUnavailableError`.
    pub(crate) fn is_unavailable(&self) -> bool {
        matches!(
            self.class,
            ErrorClass::SourceUnavailable | ErrorClass::SourceDeadline
        )
    }

    /// `err.code === 3`.
    pub(crate) fn is_revert(&self) -> bool {
        self.code() == Some("3")
    }

    /// A node's own reason, with its code, for not running a call: too little
    /// money, say. Nothing that anyone could take for what the contract did,
    /// since only enough providers' word counts for that: no data, and no
    /// word of a revert.
    pub(crate) fn is_node_refusal(&self) -> bool {
        let has_code = self
            .code()
            .is_some_and(|code| code != "3" && code.parse::<i64>().is_ok());
        let data = self.prop("data").and_then(Prop::json);
        self.origin == Origin::Node
            && has_code
            && data.is_none_or(|data| data == "null")
            && !self
                .message
                .to_string_lossy()
                .to_ascii_lowercase()
                .contains("revert")
    }

    /// What a node said the contract reverted with; `None` for any other
    /// error.
    pub(crate) fn contract_error(&self) -> Option<ContractError<'_>> {
        self.reverted.then(|| ContractError {
            code: self.code().unwrap_or_default(),
            data: self.prop("data").and_then(Prop::json).and_then(revert_hex),
        })
    }

    /// This contract error, reported by enough providers. Its text is theirs
    /// where they agree on that too (`same_text`): otherwise it would be one
    /// provider's word beside data that several gave.
    pub(crate) fn agreed(mut self, same_text: bool) -> Self {
        if !same_text {
            self.message = Rc::new("execution reverted".into());
            self.origin = Origin::Core;
        }
        self.agreed = true;
        self
    }

    /// `err.myotisRefusal`, truthy.
    pub(crate) fn is_myotis_refusal(&self) -> bool {
        self.prop("myotisRefusal")
            .and_then(Prop::json)
            .is_some_and(|v| v != "\"\"" && v != "null" && v != "false")
    }

    /// `safeErrorMessage(error)`.
    pub(crate) fn safe_message(&self) -> JsString {
        safe_error_message(self.class.name(), self.message.units())
    }

    /// `isCapacityFailure` and `failureKind`.
    pub(crate) fn failure_kind(&self) -> Option<FailureKind> {
        let kind = self.prop("failureKind").and_then(Prop::json);
        if self.capacity
            || kind == Some("\"capacity\"")
            || CAPACITY_TEXT.test(&MatchText::new(self.safe_message().units()))
        {
            return Some(FailureKind::Capacity);
        }
        (kind == Some("\"timeout\"")).then_some(FailureKind::Timeout)
    }

    /// `error.failureKind === 'timeout'`, the router's own timeouts.
    pub(crate) fn is_own_timeout(&self) -> bool {
        self.prop("failureKind").and_then(Prop::json) == Some("\"timeout\"")
    }
}

/// Whether a node's error says that the contract reverted, by what isn't free
/// text (deviation `revert-agreement`):
/// - code 3, Ethereum's own for it, with whole bytes of hex, or no data;
/// - −32000 and −32015, with ABI-encoded revert data (a selector and whole
///   words). These are other errors' codes too, so nothing less will do.
///
/// Any other error is the node's trouble, whatever it carries: several nodes
/// can share a rate limit or a gas cap, and another source still has the
/// answer.
fn reports_revert(error: &crate::answer::NodeError<'_>) -> bool {
    let data = error.data.filter(|json| *json != "null");
    let hex = data.and_then(revert_hex);
    error.json_rpc
        && match error.code {
            Some("3") => data.is_none() || hex.is_some(),
            Some("-32000" | "-32015") => {
                hex.is_some_and(|hex| hex.len() >= 8 && (hex.len() - 8).is_multiple_of(64))
            }
            _ => false,
        }
}

/// The hex in a revert's `data`, given as JSON: whole bytes after a `0x`,
/// with the `Reverted ` some nodes put before it.
fn revert_hex(json: &str) -> Option<&str> {
    let text = json.strip_prefix('"')?.strip_suffix('"')?;
    let text = text.strip_prefix("Reverted ").unwrap_or(text);
    let (prefix, hex) = text.split_at_checked(2)?;
    (prefix.eq_ignore_ascii_case("0x")
        && hex.len().is_multiple_of(2)
        && hex.bytes().all(|b| b.is_ascii_hexdigit()))
    .then_some(hex)
}

/// 0001's codes for what isn't today's error.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Protocol {
    /// Past the request's overall deadline (`overall-deadline`).
    Deadline,
    /// The caller's `cancel`.
    Cancelled,
    /// Over admission's limits, or the total memory budget (`admission`,
    /// `memory-budgets`).
    Busy,
    /// The request spent its memory budget (`memory-budgets`).
    Budget,
    /// The reply would be over the message cap.
    TooLarge,
    /// The chain's configuration changed; main sends reads and fee quotes
    /// again once (`config-change`).
    Reconfigured,
}

impl Protocol {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Deadline => "deadline",
            Self::Cancelled => "cancelled",
            Self::Busy => "busy",
            Self::Budget => "budget",
            Self::TooLarge => "too_large",
            Self::Reconfigured => "reconfigured",
        }
    }
}

/// A request's failure.
#[derive(Debug, Clone, PartialEq)]
pub enum ChainError {
    /// 0001's `chain_error`: today's thrown error.
    Thrown(Thrown),
    Protocol(Protocol),
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pattern::safe_source;

    #[test]
    fn contract_errors() {
        let message = JsString::from("execution reverted");
        let from = |json_rpc: bool, code: &str, data: Option<&str>| {
            Thrown::node(&crate::answer::NodeError {
                message: &message,
                code: Some(code),
                data,
                json_rpc,
            })
        };
        let node = |code: &str, data: Option<&str>| from(true, code, data);
        let same = |a: &Thrown, b: &Thrown| {
            let (a, b) = (a.contract_error(), b.contract_error());
            a.is_some() && a == b
        };
        let revert = node("3", Some(r#""0x08c379a0""#));
        assert!(same(&revert, &node("3", Some(r#""0X08C379A0""#))));
        assert!(same(&revert, &node("3", Some(r#""Reverted 0x08c379a0""#))));
        // Another code, other data, none where the other has some.
        assert!(!same(&revert, &node("-32000", Some(r#""0x08c379a0""#))));
        assert!(!same(&revert, &node("3", Some(r#""0x08c379a1""#))));
        assert!(!same(&revert, &node("3", None)));
        assert!(!same(&node("3", Some(r#""0x""#)), &node("3", None)));
        assert!(same(&node("3", None), &node("3", Some("null"))));
        // Revert data under a code of the node's own: Besu's, and
        // OpenEthereum's and Nethermind's.
        let panic = format!("4e487b71{:064x}", 0x11);
        for error in [
            node("-32000", Some(&format!("\"0x{panic}\""))),
            node("-32015", Some(&format!("\"Reverted 0x{panic}\""))),
        ] {
            assert!(same(&error, &error), "{error:?}");
        }
        // Not a revert: a node's own failure, no evidence, data that isn't
        // bytes or, under those codes, no revert's; a code that isn't 3; the
        // core's own error; JSON that isn't JSON-RPC's.
        for (code, data) in [
            ("-32603", Some(r#""0x08c379a0""#)),
            ("-32000", None),
            ("-32000", Some(r#""0x""#)),
            ("-32000", Some(r#""0x08c379a000""#)),
            ("-32015", None),
            ("-32015", Some(r#""revert""#)),
            ("-32015", Some(r#""Reverted 0x""#)),
            ("-32001", Some(r#""0x08c379a0""#)),
            ("-32005", Some(r#""0x""#)),
            ("-32602", Some(r#""0x""#)),
            ("-32005", Some(r#"{"see":"https://node.example"}"#)),
            ("3", Some(r#""0x08c379a""#)),
            ("3", Some(r#""0x08c379zz""#)),
            ("3", Some(r#""boom""#)),
            ("3", Some(r#""é""#)),
            ("3", Some("{}")),
            (r#""3""#, Some(r#""0x08c379a0""#)),
            ("3.0", Some(r#""0x08c379a0""#)),
        ] {
            assert_eq!(node(code, data).contract_error(), None, "{code} {data:?}");
        }
        let own = Thrown::error("execution reverted").with("code", Prop::Json("3".into()));
        assert_eq!(own.contract_error(), None);
        for data in [None, Some(r#""0x08c379a0""#)] {
            assert_eq!(from(false, "3", data).contract_error(), None);
        }
        // The text the endpoints don't share is no endpoint's.
        let boom = Thrown {
            message: Rc::new("execution reverted: BOOM".into()),
            ..revert.clone()
        };
        let agreed = boom.clone().agreed(true);
        assert!(agreed.agreed && agreed == boom);
        let agreed = boom.agreed(false);
        assert_eq!(agreed.message.to_string_lossy(), "execution reverted");
        assert_eq!(
            (agreed.origin, &agreed.props),
            (Origin::Core, &revert.props)
        );
    }

    #[test]
    fn capacity_pattern() {
        assert!(CAPACITY_TEXT.compiles());
        assert!(safe_source(CAPACITY_TEXT.source));
        let error = Thrown::error("prover execution failed: Out of gas");
        assert_eq!(error.failure_kind(), Some(FailureKind::Capacity));
        assert_eq!(
            Thrown::error("execution gas limit reached").failure_kind(),
            Some(FailureKind::Capacity)
        );
        // The pattern reads `safeErrorMessage`, not the raw text: runs of
        // whitespace collapse, long hex is elided, the text is cut at 500
        // units (`boundary-adaptive-capacity-*`).
        let of = |message: &str| Thrown::error(message).failure_kind();
        assert_eq!(of("out  of gas"), Some(FailureKind::Capacity));
        assert_eq!(of(&format!("{} out of gas", "x".repeat(510))), None);
        assert_eq!(
            of(&format!("0x{} out of gas", "ab".repeat(300))),
            Some(FailureKind::Capacity)
        );
        assert_eq!(
            Thrown::error("prover busy")
                .with("failureKind", Prop::string("capacity"))
                .failure_kind(),
            Some(FailureKind::Capacity)
        );
        assert_eq!(
            Thrown::rpc_timeout(5000.0).failure_kind(),
            Some(FailureKind::Timeout)
        );
        assert_eq!(Thrown::unavailable("x").failure_kind(), None);
        let deadline = Thrown::source_deadline("Colibri", 2000.0);
        assert_eq!(
            deadline.message.to_string_lossy(),
            "Colibri exceeded its 2000ms interactive deadline"
        );
        assert!(deadline.is_unavailable());
        assert_eq!(deadline.failure_kind(), Some(FailureKind::Timeout));
    }
}
