//! A chain read: the router's `request()`, the sources it tries
//! (`requestSource`: Myotis, Colibri, the quorum, Direct) and
//! the truncation check (design 0005, The router machine).

use std::cell::RefCell;
use std::rc::Rc;

use fc_json::index::{Index, KeyOrder, Kind};
use fc_naming::session::exec::{Either, race};

use super::budget::Charge;
use super::config::{Chain, ms};
use super::ctx::{Over, reserve, within};
use super::ctx::{Release, Req, reply, started};
use super::error::{ErrorClass, Fallback, Prop, Thrown};
use super::exchange::{ResultText, each_key_once, exchange, indexed, owned};
use super::io::{
    Answer, ColibriClass, ColibriReply, Delivered, MyotisClass, MyotisReply, Request, VerifiedOp,
};
use super::logs::{CapReader, Keeper, LogRange, Ranker};
use super::quorum::{QuorumOptions, range_refusal, request_quorum};
use super::route::{colibri_key, request_target, route_key, routing_origin};
use super::text::Retained;
use super::trust::{colibri_trust, direct_trust};
use crate::ant::{ANT_EXCLUDE_SOURCES, LOG_SCAN_MAX_RESPONSE, LOG_SCAN_QUORUM_TIMEOUT_MS};
use crate::js::{Element, JsString, element};
use crate::logs::{
    LOG_TRUNCATION_MIN_SPAN, LOG_TRUNCATION_TAIL_BLOCKS, block_number_value, log_block_counts,
    log_filter, log_query_span,
};
use crate::methods::{
    ColibriParams, LATEST_APPENDED, colibri_latest_appended, colibri_request_params,
    is_read_method, source_order, source_serves_method,
};
use crate::myotis::{
    MYOTIS_NOT_READY, MyotisFailure, myotis_answer, myotis_call_span, myotis_operation,
    myotis_trust,
};
use crate::normalize::normalize_params;
use crate::text::{SourceFailure, request_failure_text, unsupported_read_method_text};

/// `INTERACTIVE_SOURCE_DEADLINE_MS`.
pub(crate) const INTERACTIVE_SOURCE_DEADLINE_MS: f64 = 2000.0;

/// The core's text for a Myotis operation main reports as `error`,
/// `too_large` or `busy` (deviation `adapter-error-text`).
pub const MYOTIS_FAILED: &str = "Myotis operation failed";
/// The same for Colibri.
pub const COLIBRI_FAILED: &str = "Colibri request failed";

/// A read's routing options: the profile's, or a test's.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct ReadOptions {
    pub include_trust: bool,
    /// The routing context's origin: it makes the read interactive.
    pub origin: Option<String>,
    /// Never queue for Myotis.
    pub background: bool,
    pub exclude_sources: Vec<String>,
    /// Widens Direct's per-endpoint budget; never narrows it.
    pub direct_timeout_ms: Option<f64>,
    /// Widens the quorum's budget; never narrows it.
    pub quorum_timeout_ms: Option<f64>,
    pub ranker: Option<Ranker>,
    pub cap_reader: Option<CapReader>,
    /// Caps the read's result below the bounds' 18 MiB (main's #1650,
    /// `maxResponseBytes`): a larger one is refused at the outcome,
    /// [`Thrown::result_refusal`], after every source and check has counted
    /// it as before. Answers are still read to the bounds' cap, and one past
    /// it is an answer too large to read (deviation `oversized-quorum`).
    pub max_answer_bytes: Option<usize>,
}

impl ReadOptions {
    /// The Ant profile (`ant_scan`): the bridge's log-scan options, for its
    /// `eth_getLogs`.
    pub fn ant_scan() -> Self {
        Self {
            background: true,
            exclude_sources: ANT_EXCLUDE_SOURCES
                .iter()
                .map(|s| (*s).to_owned())
                .collect(),
            #[allow(clippy::cast_precision_loss)]
            quorum_timeout_ms: Some(LOG_SCAN_QUORUM_TIMEOUT_MS as f64),
            // Direct, for a span no quorum can verify: the same wait for a
            // full-history answer.
            #[allow(clippy::cast_precision_loss)]
            direct_timeout_ms: Some(LOG_SCAN_QUORUM_TIMEOUT_MS as f64),
            ranker: Some(Ranker::Ant),
            cap_reader: Some(CapReader::Ant),
            // A result past 4 MiB is refused: Ant halves its window (main's
            // #1650).
            max_answer_bytes: Some(LOG_SCAN_MAX_RESPONSE),
            ..Self::default()
        }
    }
}

/// What a source answered.
pub(crate) struct SourceResult {
    pub result: ResultText,
    /// Its trust label (JSON with endpoint references), when asked for.
    pub trust: Option<String>,
    /// The truncation check's quorum agreed that the blocks before hold
    /// logs: m members' non-empty lists or answers past the bounds' cap
    /// ([`SourceOptions::earlier_logs`]).
    pub earlier_logs: bool,
    /// The answer was past the bounds' cap, under a result cap: there is no
    /// result to read, and the read refuses it ([`Thrown::result_refusal`]).
    pub oversized: bool,
}

/// A read's result: `{ result, source, verified, trust? }`.
#[derive(Debug, Clone, PartialEq)]
pub(crate) struct ReadAnswer {
    pub result: ResultText,
    pub source: &'static str,
    pub verified: bool,
    pub trust: Option<String>,
}

/// `requestSource`'s options.
#[derive(Clone, Copy)]
pub(crate) struct SourceOptions<'a> {
    pub include_trust: bool,
    pub route_key: Option<&'a str>,
    pub fallback: Option<&'a Rc<Fallback>>,
    pub attempted: &'a [String],
    pub unanswered: &'a [String],
    pub keeper: &'a RefCell<Keeper>,
    pub allow_direct_fallback: bool,
    pub deadline: Option<f64>,
    pub background: bool,
    pub direct_timeout: Option<f64>,
    pub quorum_timeout: Option<f64>,
    pub log_range: Option<LogRange>,
    /// Set to the endpoint whose answer Direct returns.
    pub answered_by: Option<&'a RefCell<Option<String>>>,
    /// The truncation check's quorum (main's #1650): a member's answer past
    /// the bounds' cap, too large to read, is a vote, the same vote as any
    /// non-empty log list.
    pub earlier_logs: bool,
}

/// `sourceDeadlineMs`: an interactive read caps a source at 2 s when a
/// later source exists.
pub(crate) fn source_deadline(chain: &Chain, interactive: bool, fallback: bool) -> f64 {
    if interactive && fallback {
        chain.timeout.min(INTERACTIVE_SOURCE_DEADLINE_MS)
    } else {
        chain.timeout
    }
}

/// `directUrlTimeoutMs`.
pub(crate) fn direct_url_timeout(chain: &Chain, requested: Option<f64>) -> f64 {
    match requested {
        Some(requested) if requested.is_finite() => chain.timeout.max(requested),
        _ => chain.timeout,
    }
}

/// The sources whose `eth_getLogs` answers may be cut short.
fn may_truncate(source: &str) -> bool {
    matches!(source, "colibri" | "quorum" | "direct")
}

/// `TX_LOOKUP_METHODS`: Colibri proves a transaction in a block, never an
/// absent or pending one, so these ask the sources after it first (design
/// 0005, Colibri: transaction lookups; freedom-browser #752).
const TX_LOOKUP_METHODS: [&str; 2] = ["eth_getTransactionReceipt", "eth_getTransactionByHash"];

/// The field of a transaction lookup's answer that names its transaction
/// (`TX_LOOKUP_HASH_FIELD`).
fn tx_hash_field(method: &str) -> Option<&'static str> {
    match method {
        "eth_getTransactionReceipt" => Some("transactionHash"),
        "eth_getTransactionByHash" => Some("hash"),
        _ => None,
    }
}

/// `colibriTxLookupUnbound`: whether Colibri's answer to a transaction
/// lookup isn't the requested transaction's. Colibri 3.0.3's receipt lookup
/// in privacy mode takes the block and index from the prover's `tx_cache`,
/// which nothing authenticates, and proves the receipt there without
/// comparing its transaction's hash with the one asked for: a lying prover
/// could hand back another transaction's proven receipt, and a reverted
/// send would read as confirmed (main's #1060). The receipt's
/// `transactionHash` is the proven transaction's own, so comparing it binds
/// the answer to the request; the transaction lookup is held to the same.
/// Hex in any case is the same hash. `null` and `undefined` name none.
fn unbound(req: &Req, method: &str, params: &str, result: &ResultText) -> Result<bool, Over> {
    let Some(field) = tx_hash_field(method) else {
        return Ok(false);
    };
    let Some(text) = result else {
        return Ok(false);
    };
    let json = text.json();
    if json == "null" {
        return Ok(false);
    }
    let Some((asked, _asked)) = indexed(req, params)? else {
        return Ok(true);
    };
    let Some((answer, _answer)) = indexed(req, json)? else {
        return Ok(true);
    };
    let requested = match asked.root().kind() {
        Kind::Array => asked.root().children().next(),
        _ => None,
    };
    let answered = match answer.root().kind() {
        Kind::Object => answer.root().get(field),
        _ => None,
    };
    let lower = |unit: u16| match u8::try_from(unit) {
        Ok(byte) => u16::from(byte.to_ascii_lowercase()),
        Err(_) => unit,
    };
    Ok(!match (requested, answered) {
        (Some(a), Some(b)) if a.kind() == Kind::String && b.kind() == Kind::String => {
            a.units().map(lower).eq(b.units().map(lower))
        }
        _ => false,
    })
}

/// What a source's answer is to the read it was asked for.
enum Use {
    /// The read's answer.
    Final,
    /// A mined transaction, held for Colibri's proof.
    Held,
    /// Colibri's word that a transaction isn't mined, which it can't prove.
    Absent,
}

/// `txLookupNeedsProof`: whether a transaction lookup's answer is a mined
/// transaction for Colibri to prove. `null` and `undefined` aren't; nor is
/// a transaction without both a `blockNumber` and a `blockHash` other than
/// `null` (`!= null` on the parsed value: an own member's last value, and
/// nothing on a result that isn't an object). Any other receipt is.
fn needs_proof(req: &Req, method: &str, result: &ResultText) -> Result<bool, Over> {
    let Some(text) = result else {
        return Ok(false);
    };
    let json = text.json();
    if json == "null" {
        return Ok(false);
    }
    if method != "eth_getTransactionByHash" {
        return Ok(true);
    }
    if !json.starts_with('{') {
        return Ok(false);
    }
    let Some((index, _index)) = indexed(req, json)? else {
        return Ok(false);
    };
    let root = index.root();
    let set = |key: &str| {
        root.get(key)
            .is_some_and(|value| value.kind() != Kind::Null)
    };
    Ok(set("blockNumber") && set("blockHash"))
}

/// Why a source gave a read no answer.
enum Missed {
    Failed(Thrown),
    /// Bypassed for this app's workload.
    Bypassed,
    /// A quorum verifies the log span, so Direct isn't asked for it.
    NotAsked,
}

/// A source's answer, labelled as `request()` returns it.
fn answered(
    req: &Req,
    source: &'static str,
    answer: SourceResult,
    include_trust: bool,
) -> ReadAnswer {
    ReadAnswer {
        result: answer.result,
        source,
        verified: match source {
            "myotis" | "colibri" => true,
            // m = 1 is one endpoint's answer (deviation `singleton-quorum`).
            "quorum" => req.chain.quorum_verifies(),
            _ => false,
        },
        trust: if include_trust { answer.trust } else { None },
    }
}

/// `request()`: tries the sources in order.
pub(crate) async fn read(
    req: &Req,
    method: &str,
    raw_params: &str,
    options: &ReadOptions,
) -> Result<ReadAnswer, Thrown> {
    if !is_read_method(method) {
        return Err(Thrown::error(&unsupported_read_method_text(method)));
    }
    let chain = Rc::clone(&req.chain);
    let not_json = || Thrown::of_class(ErrorClass::SyntaxError, "The params are not valid JSON");
    // Normalization's index, its writer and its output, reserved first: the
    // output and its working copies are at most six times the input (a
    // number such as `1e20` becomes 19 bytes of hex; calldata is copied
    // into `data`).
    let Some((raw, mut room)) = within!(indexed(req, raw_params)) else {
        return Err(not_json());
    };
    // The writer's scratch; the normalized params have the same shape.
    let scratch = reserve!(req.ctx, raw.root().write_scratch(KeyOrder::Property) + 64);
    drop(raw);
    let mut copy = reserve!(req.ctx, raw_params.len().saturating_mul(6) + 64);
    let normalized = normalize_params(method, raw_params).map_err(|_| not_json())?;
    let params = normalized.params.as_str();
    // The normalized params live with the request. It keeps, for its whole
    // life, room for one index of them, its writer and twice their bytes:
    // the transient reads of the params (the route target's sorted list,
    // the log span, the filters, an operation's copy) each fit in it, one
    // at a time.
    within!(copy.settle(normalized.params.capacity()).map_err(|()| Over));
    within!(
        room.settle(Index::heap_needed(params).unwrap_or(0))
            .map_err(|()| Over)
    );
    let _standing = (
        copy,
        room,
        scratch,
        reserve!(req.ctx, params.len().saturating_mul(2) + 256),
    );
    let span = match (options.ranker, options.cap_reader) {
        (Some(_), Some(_)) => log_query_span(method, params),
        _ => None,
    };
    // Main's #1650: a log scan's result cap, and its filter for the known
    // matches.
    let cap = options.max_answer_bytes.filter(|_| method == "eth_getLogs");
    req.cap_result(cap, span, cap.and_then(|_| log_filter(params)));
    let log_range = span.and_then(|span| {
        Some(LogRange {
            span,
            cap: options.cap_reader?,
            ranker: options.ranker,
            learn: true,
        })
    });
    let exclude: Vec<&str> = options.exclude_sources.iter().map(String::as_str).collect();
    let order = source_order(&chain.read_order, &exclude, method);
    if order.order.is_empty() {
        return Err(Thrown::error(&crate::text::no_source_left_text(
            method,
            chain.chain_id,
            &chain.read_order,
            &order.dropped,
        )));
    }
    let origin = routing_origin(options.origin.as_deref());
    let interactive = origin.is_some();
    let target = request_target(method, params);
    let mut failures: Vec<(String, Missed)> = Vec::new();
    let mut last_rpc_error: Option<Thrown> = None;
    let mut fallback: Option<Rc<Fallback>> = None;
    let mut attempted: Vec<String> = Vec::new();
    let mut unanswered: Vec<String> = Vec::new();
    // The quorum failed a log span it is known to serve: Direct is not asked
    // to settle it.
    let mut quorum_keeps_span = false;
    let keeper = RefCell::new(Keeper::new(options.ranker));
    let limit = req.ctx.bounds.adaptive_routes;
    // A transaction lookup's Colibri, once moved to the end, and the
    // answer of a later source waiting for its proof (design 0005,
    // Colibri: transaction lookups).
    let tx_lookup = TX_LOOKUP_METHODS.contains(&method);
    let mut sources = order.order.clone();
    let mut deferred = false;
    let mut held: Option<ReadAnswer> = None;
    let mut i = 0;
    while i < sources.len() {
        let named = sources[i];
        // Every source left is one the router knows: the read order was
        // cleaned.
        let Some(source) = super::config::SOURCES.iter().copied().find(|s| *s == named) else {
            i += 1;
            continue;
        };
        if source == "direct" && quorum_keeps_span {
            failures.push((source.to_owned(), Missed::NotAsked));
            i += 1;
            continue;
        }
        let key = match (&origin, source) {
            (Some(origin), "myotis" | "colibri" | "quorum") => {
                Some(route_key(source, chain.chain_id, origin, method, &target))
            }
            _ => None,
        };
        if let Some(key) = &key
            && req.ctx.state.borrow().adaptive.unavailable(key, req.now())
        {
            failures.push((source.to_owned(), Missed::Bypassed));
            i += 1;
            continue;
        }
        if source == "colibri" && tx_lookup && !deferred && i + 1 < sources.len() {
            // The later sources first; Colibri last, its failure in this
            // request's report.
            deferred = true;
            sources.remove(i);
            sources.push("colibri");
            continue;
        }
        let answered_by = RefCell::new(None);
        // A deferred Colibri is no fallback for the sources before it; one
        // asked to prove an answer has that answer.
        let has_fallback = (if deferred && source != "colibri" {
            i + 2 < sources.len()
        } else {
            i + 1 < sources.len()
        }) || held.is_some();
        let deadline = source_deadline(&chain, interactive, has_fallback);
        let source_options = SourceOptions {
            include_trust: options.include_trust,
            route_key: key.as_deref(),
            fallback: if source == "direct" {
                fallback.as_ref()
            } else {
                None
            },
            attempted: if source == "direct" { &attempted } else { &[] },
            unanswered: if source == "direct" { &unanswered } else { &[] },
            keeper: &keeper,
            allow_direct_fallback: source == "quorum" && sources.get(i + 1) == Some(&"direct"),
            deadline: Some(deadline),
            background: options.background,
            direct_timeout: options.direct_timeout_ms,
            quorum_timeout: options.quorum_timeout_ms,
            log_range: if matches!(source, "quorum" | "direct") {
                log_range
            } else {
                None
            },
            answered_by: (source == "direct").then_some(&answered_by),
            earlier_logs: false,
        };
        let outcome = async {
            let mut answer =
                Box::pin(request_source(req, source, method, params, &source_options)).await?;
            answer.result = within!(each_key_once(req, answer.result));
            // Mined: held for Colibri's proof.
            if deferred && source != "colibri" && within!(needs_proof(req, method, &answer.result))
            {
                return Ok((answer, Use::Held));
            }
            if tx_lookup
                && source == "colibri"
                && !within!(needs_proof(req, method, &answer.result))
            {
                return Ok((answer, Use::Absent));
            }
            if may_truncate(source) && !answer.oversized {
                let direct_url = answered_by.borrow().clone();
                Box::pin(check_log_truncation(
                    req,
                    source,
                    method,
                    params,
                    &answer.result,
                    &CheckOptions {
                        background: options.background,
                        direct_timeout: options.direct_timeout_ms,
                        quorum_timeout: options.quorum_timeout_ms,
                        log_range,
                        direct_url: direct_url.as_deref(),
                        deadline,
                    },
                ))
                .await?;
            }
            Ok::<(SourceResult, Use), Thrown>((answer, Use::Final))
        }
        .await;
        match outcome {
            // Colibri reports the transaction unknown or pending, and nothing
            // proves an absence (it answers a hash its prover holds as
            // pending with success and no data; main's #1060). Asked to
            // prove a transaction another source reported as mined, that
            // source's answer stands, labelled as its own. With none in hand
            // Colibri's is served as the unproven word it is: unverified,
            // without its proof's trust. An answer, not a failure: neither
            // is recorded for the route.
            Ok((answer, Use::Absent)) => {
                return Ok(held.unwrap_or(ReadAnswer {
                    result: answer.result,
                    source,
                    verified: false,
                    trust: None,
                }));
            }
            Ok((answer, Use::Held)) => {
                if let Some(key) = &key {
                    req.ctx.state.borrow_mut().adaptive.success(key);
                }
                // Straight to Colibri, the last source.
                held = Some(answered(req, source, answer, options.include_trust));
                i = sources.len() - 1;
            }
            Ok((answer, Use::Final)) => {
                if let Some(key) = &key {
                    req.ctx.state.borrow_mut().adaptive.success(key);
                }
                // Main's #1650, at the outcome only: every source, check and
                // record above took the answer as it would have without the
                // cap (deviation `oversized-quorum`). A result over it is
                // refused, and teaches nothing.
                if let Some(cap) = req.result_cap()
                    && (answer.oversized
                        || answer
                            .result
                            .as_ref()
                            .is_some_and(|text| text.json().len() > cap))
                {
                    return Err(req.result_refusal());
                }
                let reply = answered(req, source, answer, options.include_trust);
                // Known matches (deviation `oversized-quorum`): an
                // unverified answer that leaves one out is refused; a
                // verified one clears those in its range.
                if within!(misses_known_matches(req, &reply)) {
                    return Err(Thrown::missing_logs());
                }
                return Ok(reply);
            }
            Err(error) if error.agreed => {
                // The contract's own answer, from as many providers as any
                // other: no source after this one is asked.
                if let Some(key) = &key {
                    req.ctx.state.borrow_mut().adaptive.success(key);
                }
                return Err(error);
            }
            Err(error) => {
                // A revert, a permanent refusal or an infeasible call is
                // Myotis's answer from verified state: served as it is.
                if source == "myotis" && (error.is_revert() || error.is_myotis_refusal()) {
                    return Err(error);
                }
                if source == "quorum"
                    && let Some(miss) = &error.quorum
                {
                    if let Some(refusal) = miss.refusal.take() {
                        last_rpc_error = Some(refusal);
                    }
                    if miss.serves_span {
                        quorum_keeps_span = true;
                    } else {
                        if let Some(found) = &miss.fallback {
                            fallback = Some(Rc::clone(found));
                        }
                        attempted.clone_from(&miss.attempted);
                        unanswered.clone_from(&miss.unanswered);
                    }
                }
                if let Some(key) = &key {
                    let now = req.now();
                    req.ctx.state.borrow_mut().adaptive.failure(
                        key,
                        error.failure_kind(),
                        now,
                        limit,
                    );
                }
                // A deferred Colibri keeps the precedence it had when it was
                // asked first: a later source's own error goes first.
                if !error.is_unavailable()
                    && !(source == "colibri" && deferred && last_rpc_error.is_some())
                {
                    last_rpc_error = Some(error.clone());
                }
                // The quorum and Direct report their endpoints' failures, and
                // their own range refusals, themselves.
                if source != "quorum" && source != "direct" {
                    keeper.borrow_mut().note(&error);
                }
                if error.class == ErrorClass::TruncatedLogs {
                    return Err(error);
                }
                failures.push((source.to_owned(), Missed::Failed(error)));
                let reuse = fallback.is_some() && sources.get(i + 1) == Some(&"direct");
                if keeper.borrow().is_final() && !reuse {
                    break;
                }
                i += 1;
            }
        }
    }
    // Colibri couldn't prove the mined transaction a later source reported.
    if let Some(held) = held {
        return Ok(held);
    }
    if let Some(error) = keeper.borrow().error() {
        return Err(error.clone());
    }
    if let Some(error) = last_rpc_error {
        return Err(error);
    }
    let parts: Vec<SourceFailure<'_>> = failures
        .iter()
        .map(|(source, error)| match error {
            Missed::Failed(error) => SourceFailure::Failed {
                source,
                name: error.class.name(),
                message: error.message.units(),
            },
            Missed::Bypassed => SourceFailure::Bypassed { source },
            Missed::NotAsked => SourceFailure::QuorumServes { source },
        })
        .collect();
    Err(Thrown::of_class(
        ErrorClass::Error,
        request_failure_text(method, &parts, &order.dropped),
    ))
}

/// `requestSource`.
pub(crate) async fn request_source(
    req: &Req,
    source: &str,
    method: &str,
    params: &str,
    options: &SourceOptions<'_>,
) -> Result<SourceResult, Thrown> {
    match source {
        "myotis" => {
            via_myotis(
                req,
                method,
                params,
                options.include_trust,
                options.deadline,
                options.background,
            )
            .await
        }
        "colibri" => {
            let result = colibri(req, method, params, options.route_key, options.deadline).await?;
            Ok(SourceResult {
                result,
                trust: options
                    .include_trust
                    .then(|| colibri_trust(req.chain.prover.as_ref())),
                earlier_logs: false,
                oversized: false,
            })
        }
        "quorum" => {
            request_quorum(
                req,
                method,
                params,
                &QuorumOptions {
                    include_trust: options.include_trust,
                    allow_direct_fallback: options.allow_direct_fallback,
                    deadline: options.deadline,
                    keeper: options.keeper,
                    quorum_timeout: options.quorum_timeout,
                    log_range: options.log_range,
                    earlier_logs: options.earlier_logs,
                },
            )
            .await
        }
        "direct" => request_direct(req, method, params, options).await,
        _ => Err(Thrown::unavailable(
            format!("Unknown chain source: {source}").as_str(),
        )),
    }
}

/// `requestViaMyotis`: one read at a time per chain, a background caller
/// only on an idle slot, one budget for the wait and the read.
async fn via_myotis(
    req: &Req,
    method: &str,
    params: &str,
    include_trust: bool,
    deadline: Option<f64>,
    background: bool,
) -> Result<SourceResult, Thrown> {
    let ctx = &req.ctx;
    let chain_id = req.chain.chain_id;
    let budget = deadline.filter(|d| *d != 0.0).unwrap_or(req.chain.timeout);
    // The claim gives the slot up on every way out before the operation
    // is dispatched, a dropped request's included.
    let mut claim = ctx.claim_myotis(chain_id, !background).map_err(|()| {
        Thrown::unavailable(if background {
            "Myotis is busy with interactive reads"
        } else {
            "Myotis has too many reads queued for this workload"
        })
    })?;
    let started_at = req.now();
    if claim.waiting() {
        let timer = started(ctx.rt.sleep(ms(budget)));
        if let Either::Right(()) = race(claim.granted(), timer).await {
            return Err(Thrown::source_deadline("Myotis", budget));
        }
    }
    #[allow(clippy::cast_precision_loss)]
    let elapsed = (req.now() - started_at) as f64;
    let remaining = (budget - elapsed).max(1.0);
    let timer = started(ctx.rt.sleep(ms(remaining)));
    // `requestMyotis`'s checks, then the operation, which keeps the slot
    // until main's terminal reply.
    if !ctx.ready(chain_id) {
        return Err(Thrown::unavailable(MYOTIS_NOT_READY));
    }
    // The operation's copy of the call (at most the params, which are
    // already JSON.stringify's), reserved before it is made.
    let mut made = reserve!(ctx, params.len() + 256);
    let operation = myotis_operation(method, params).map_err(myotis_failure)?;
    let request = Request::Verified(VerifiedOp::MyotisRead {
        chain_id,
        operation,
    });
    within!(made.settle(request.bytes()).map_err(|()| Over));
    ctx.pend(made);
    let cell = claim.dispatch(request);
    match race(reply(&cell), timer).await {
        Either::Left(delivered) => myotis_result(req, method, include_trust, delivered).await,
        Either::Right(()) => Err(Thrown::source_deadline("Myotis", remaining)),
    }
}

/// A Myotis read's outcome. An `eth_call` result is kept as its span of
/// the payload, no copy made; any other result, and a failure's texts, are
/// copies of the payload's values, reserved first: at most twice its bytes
/// in UTF-16, and its bytes again as JSON, twice while an error's data is
/// shared.
async fn myotis_result(
    req: &Req,
    method: &str,
    include_trust: bool,
    delivered: Delivered,
) -> Result<SourceResult, Thrown> {
    let Delivered { answer, charge, .. } = delivered;
    match answer {
        Answer::Myotis(MyotisReply::Read {
            payload,
            block_before,
            block_after,
        }) => {
            let trust = include_trust
                .then(|| myotis_trust(block_before.as_deref(), block_after.as_deref()));
            // The codec's own index of the payload.
            let _index = reserve!(req.ctx, Index::heap_needed(&payload).unwrap_or(0));
            let copies = reserve!(req.ctx, payload.len().saturating_mul(4) + 2048);
            if method == "eth_call" {
                return match myotis_call_span(&payload) {
                    Ok(span) => {
                        drop(copies);
                        Ok(SourceResult {
                            result: Some(Rc::new(Retained::new(payload, span, charge))),
                            trust,
                            earlier_logs: false,
                            oversized: false,
                        })
                    }
                    Err(failure) => Err(within!(charged(myotis_failure(failure), copies))),
                };
            }
            match myotis_answer(method, Some(&payload)) {
                Ok(json) => Ok(SourceResult {
                    result: within!(owned(json, copies)),
                    trust,
                    earlier_logs: false,
                    oversized: false,
                }),
                Err(failure) => Err(within!(charged(myotis_failure(failure), copies))),
            }
        }
        Answer::Myotis(MyotisReply::Failure(class)) => Err(myotis_adapter_error(req, class)),
        _ => Err(Thrown::error(MYOTIS_FAILED)),
    }
}

/// An error made from an answer's values, holding `reserved`, settled to
/// its size, while any copy of it lives (`memory-budgets`).
pub(crate) fn charged(error: Thrown, mut reserved: Charge) -> Result<Thrown, Over> {
    reserved.settle(error.bytes()).map_err(|()| Over)?;
    Ok(error.charged(reserved))
}

/// What the read loop makes of a Myotis payload's failure.
pub(crate) fn myotis_failure(failure: MyotisFailure) -> Thrown {
    match failure {
        MyotisFailure::Final(refusal) => {
            let error = Thrown::of_class(ErrorClass::Error, refusal.message.clone())
                .with("code", Prop::Json(refusal.code.to_string().into()));
            match (refusal.kind(), &refusal.data) {
                (Some(kind), _) => error.with("myotisRefusal", Prop::string(kind)),
                (None, Some(data)) => error.with("data", Prop::Json(data.to_json().into())),
                (None, None) => error,
            }
        }
        MyotisFailure::Unavailable(message) => Thrown::unavailable(message),
        MyotisFailure::Error(error) => {
            Thrown::of_class(ErrorClass::from_name(error.name), error.message)
        }
    }
}

/// The adapter's own errors, rebuilt with their fixed texts and codes
/// (design 0005, Myotis read outcomes); any other failure has the core's
/// text (deviation `adapter-error-text`).
pub(crate) fn myotis_adapter_error(req: &Req, class: MyotisClass) -> Thrown {
    let name = &req.chain.display_name;
    let unavailable =
        |message: &str| Thrown::error(message).with("code", Prop::string("MYOTIS_UNAVAILABLE"));
    match class {
        MyotisClass::NotRunning => Thrown::error(&format!("{name} Myotis client is not running")),
        MyotisClass::NotReady => {
            Thrown::error(&format!("{name} Myotis verified reader is not ready"))
        }
        MyotisClass::StateChanged => {
            unavailable("Myotis state changed while the request was running")
        }
        MyotisClass::QueueFull => unavailable("Myotis request queue is full"),
        MyotisClass::QueueDeadline => unavailable("Myotis queue deadline exceeded"),
        MyotisClass::CallerDeadline => unavailable("Myotis caller deadline exceeded"),
        MyotisClass::TooLarge | MyotisClass::Busy | MyotisClass::Error => {
            Thrown::error(MYOTIS_FAILED)
        }
    }
}

/// `requestColibri`: at most 8 in flight, 2 per route, each held until
/// main's terminal reply.
pub(crate) async fn colibri(
    req: &Req,
    method: &str,
    params: &str,
    route_key: Option<&str>,
    deadline: Option<f64>,
) -> Result<ResultText, Thrown> {
    if !source_serves_method("colibri", method) {
        return Err(Thrown::unavailable(
            format!("Colibri does not support {method}").as_str(),
        ));
    }
    // A read whose answer Colibri doesn't tie to the requested block: a tag
    // it would answer from a public RPC host, unproven (main's #1046), or a
    // block it proves without checking that it is the one asked for (main's
    // #1060). Refused before Colibri is asked. An account read without its
    // block parameter is asked at an appended `latest`.
    let appended = match colibri_request_params(method, params) {
        ColibriParams::AsSent => false,
        ColibriParams::LatestAppended => true,
        ColibriParams::Refused(reason) => {
            let mut message = JsString::from(format!("Colibri cannot prove {method} ").as_str());
            message.push_units(reason.units());
            return Err(Thrown::unavailable(message));
        }
    };
    let chain_id = req.chain.chain_id;
    if req
        .ctx
        .state
        .borrow()
        .colibri_faults
        .backed_off(chain_id, method, req.now())
    {
        return Err(Thrown::unavailable(
            format!("Colibri backed off for {method} after repeated verifier faults").as_str(),
        ));
    }
    if req.chain.prover.is_none() {
        return Err(Thrown::unavailable("No Colibri prover configured"));
    }
    let key = route_key.map_or_else(
        || colibri_key(chain_id, method, &request_target(method, params)),
        str::to_owned,
    );
    {
        let state = req.ctx.state.borrow();
        if state.colibri.in_flight >= super::ctx::COLIBRI_IN_FLIGHT
            || state.colibri.route(&key) >= super::ctx::COLIBRI_PER_ROUTE
        {
            return Err(Thrown::unavailable(
                "Colibri is already processing this workload",
            ));
        }
    }
    let budget = deadline.filter(|d| *d != 0.0).unwrap_or(req.chain.timeout);
    let timer = started(req.ctx.rt.sleep(ms(budget)));
    // The operation's copies of the method and params, reserved first.
    let made = reserve!(
        req.ctx,
        method.len() + params.len() + if appended { LATEST_APPENDED.len() } else { 0 }
    );
    let sent = if appended {
        colibri_latest_appended(params).unwrap_or_else(|| params.to_owned())
    } else {
        params.to_owned()
    };
    req.ctx.add_colibri(&key);
    let request = Request::Verified(VerifiedOp::Colibri {
        chain_id,
        method: method.to_owned(),
        params: sent,
        deadline_ms: ms(budget),
    });
    req.ctx.pend(made);
    let cell = req.ctx.hold(
        request,
        Release::Colibri {
            key,
            chain_id,
            method: method.to_owned(),
        },
    );
    match race(reply(&cell), timer).await {
        Either::Left(Delivered { answer, charge, .. }) => match answer {
            // The answer's own buffer is the result: no copy.
            Answer::Colibri(ColibriReply::Result(json)) => {
                let result = within!(owned(json, charge));
                if within!(unbound(req, method, params, &result)) {
                    return Err(Thrown::error(
                        format!(
                            "Colibri's proven {method} answer is not for the requested transaction"
                        )
                        .as_str(),
                    ));
                }
                Ok(result)
            }
            // `undefined`, as the adapter resolved it.
            Answer::Colibri(ColibriReply::Undefined) => Ok(None),
            // A revert the prover verified, rebuilt: `execution reverted`,
            // code 3, its data. Main sends only hex data, so its JSON is the
            // data quoted; the copies are reserved first, and the error holds
            // their charge while any copy of it lives. One that is also a
            // capacity failure is still the revert the read rejects with, and
            // blocks the app's Colibri route as the router's
            // `recordAdaptiveFailure` does.
            Answer::Colibri(ColibriReply::Revert { data, capacity, .. }) if is_hex_data(&data) => {
                let copies = reserve!(req.ctx, (data.len() + 2) * 2);
                drop(charge);
                let quoted: Rc<str> = Rc::from(format!("\"{data}\"").as_str());
                let mut error = Thrown::error("execution reverted")
                    .with("code", Prop::Json("3".into()))
                    .with("data", Prop::Json(quoted));
                error.capacity = capacity;
                Err(within!(charged(error, copies)))
            }
            Answer::Colibri(ColibriReply::Failure { class, .. }) => {
                let mut error = Thrown::error(COLIBRI_FAILED);
                if class == ColibriClass::Capacity {
                    error.capacity = true;
                }
                Err(error)
            }
            _ => Err(Thrown::error(COLIBRI_FAILED)),
        },
        Either::Right(()) => Err(Thrown::source_deadline("Colibri", budget)),
    }
}

/// `0x` and whole bytes of hex, as a verified revert's data is.
fn is_hex_data(data: &str) -> bool {
    data.strip_prefix("0x")
        .is_some_and(|d| d.len() % 2 == 0 && d.bytes().all(|b| b.is_ascii_hexdigit()))
}

/// `requestDirect`: the quorum's reusable answer, or the endpoints the
/// quorum didn't ask, one at a time; every error falls through. A
/// range-capped log scan asks only the endpoints whose learned cap covers
/// its span, and learns from each reply as the quorum does; when none
/// answers, the caller is told the widest span one can.
async fn request_direct(
    req: &Req,
    method: &str,
    params: &str,
    options: &SourceOptions<'_>,
) -> Result<SourceResult, Thrown> {
    let chain = &req.chain;
    let configured = chain.timeout;
    let timeout = direct_url_timeout(chain, options.direct_timeout);
    let urls = chain.urls();
    if urls.is_empty() {
        return Err(Thrown::unavailable("No RPC endpoint configured"));
    }
    let set = |url: &str| {
        if let Some(cell) = options.answered_by {
            *cell.borrow_mut() = Some(url.to_owned());
        }
    };
    if let Some(fallback) = options.fallback
        && urls.contains(&fallback.url)
    {
        set(&fallback.url);
        return Ok(SourceResult {
            result: fallback.result.clone(),
            trust: options.include_trust.then(|| {
                direct_trust(
                    chain.user_configured(&fallback.url),
                    &fallback.url,
                    Some(fallback),
                )
            }),
            earlier_logs: false,
            oversized: false,
        });
    }
    let retried: &[String] = if timeout > configured {
        options.unanswered
    } else {
        &[]
    };
    let untried = urls.iter().filter(|url| !options.attempted.contains(url));
    let retries = urls
        .iter()
        .filter(|url| options.attempted.contains(url) && retried.contains(url));
    let chain_id = chain.chain_id;
    let now = req.now();
    let asked: Vec<&String> = untried
        .chain(retries)
        .filter(|url| {
            #[allow(clippy::cast_precision_loss)]
            options.log_range.as_ref().is_none_or(|range| {
                let state = req.ctx.state.borrow();
                state.logs.servable(chain_id, url, now) >= range.span as f64
            })
        })
        .collect();
    let mut last: Option<Thrown> = None;
    for url in asked {
        let answer = match exchange(req, url, method, params, timeout).await {
            Ok(result) => Ok((result, false)),
            // Past the bounds' cap, under a result cap: an answer, with no
            // result to read (deviation `oversized-quorum`).
            Err(error) if error.is_oversized() => Ok((None, true)),
            Err(error) => Err(error),
        };
        match answer {
            Ok((result, oversized)) => {
                if let Some(text) = result.as_ref()
                    && req.result_cap().is_some_and(|cap| text.json().len() > cap)
                {
                    note_known_matches(req, text.json());
                }
                if let Some(range) = &options.log_range {
                    let mut state = req.ctx.state.borrow_mut();
                    if oversized {
                        state.logs.note_unread_answer(chain_id, url, range.span);
                    } else {
                        state.logs.note_answer(chain_id, url, range.span);
                    }
                }
                set(url);
                return Ok(SourceResult {
                    result,
                    trust: options
                        .include_trust
                        .then(|| direct_trust(chain.user_configured(url), url, None)),
                    earlier_logs: false,
                    oversized,
                });
            }
            Err(error) => {
                let endpoint_cap = options.log_range.as_ref().is_some_and(|range| {
                    let now = req.now();
                    let mut state = req.ctx.state.borrow_mut();
                    state
                        .logs
                        .note_failure(chain_id, url, range.span, &error, range, now)
                });
                options.keeper.borrow_mut().note_scan(&error, endpoint_cap);
                let keeper = options.keeper.borrow();
                if keeper.is_final()
                    && let Some(kept) = keeper.error()
                {
                    return Err(kept.clone());
                }
                last = Some(error);
            }
        }
    }
    if let Some(range) = &options.log_range {
        let widest = {
            let state = req.ctx.state.borrow();
            state.logs.widest(chain_id, &urls, req.now())
        };
        #[allow(clippy::cast_precision_loss)]
        if widest > 0.0 && widest < range.span as f64 {
            let refusal = range_refusal(widest);
            options.keeper.borrow_mut().note(&refusal);
            return Err(refusal);
        }
    }
    Err(last.unwrap_or_else(|| Thrown::unavailable("All RPC endpoints failed")))
}

/// Known matches (deviation `oversized-quorum`): a scan's readable answer
/// that the size rules denied (one over the result cap, refused for its
/// size, or one Direct may not reuse after it). The blocks of its logs in the
/// scan's range are matches no unverified answer for them may leave out. One
/// that isn't a list of logs, or can't be read within the memory budget,
/// adds none.
pub(crate) fn note_known_matches(req: &Req, text: &str) {
    let Some(filter) = req.result_filter() else {
        return;
    };
    let Ok(Some((index, _charge))) = indexed(req, text) else {
        return;
    };
    let Some(mut blocks) = log_block_counts(index.root()) else {
        return;
    };
    drop(index);
    blocks.retain(|(block, _)| (filter.from..=filter.to).contains(block));
    let now = req.now();
    let chain_id = req.chain.chain_id;
    req.ctx
        .state
        .borrow_mut()
        .logs
        .note_known_matches(chain_id, &filter.key, &blocks, now);
}

/// The blocks of an answer's logs with their counts, or none for one that
/// isn't a list of logs.
fn answer_counts(req: &Req, text: &str) -> Result<Vec<(u64, u32)>, Over> {
    Ok(indexed(req, text)?
        .and_then(|(index, _charge)| log_block_counts(index.root()))
        .unwrap_or_default())
}

/// Whether an unverified answer for the scan's range leaves out a known
/// match of its filter (deviation `oversized-quorum`).
fn leaves_out_known_matches(req: &Req, counts: &[(u64, u32)]) -> bool {
    let Some(filter) = req.result_filter() else {
        return false;
    };
    let now = req.now();
    req.ctx.state.borrow_mut().logs.misses_known_matches(
        req.chain.chain_id,
        &filter.key,
        filter.from,
        filter.to,
        counts,
        now,
    )
}

/// Whether a quorum member's answer may be Direct's fallback after an answer
/// over the result cap (deviation `oversized-quorum`): it holds logs, and
/// every known match in the scan's range. Fails closed past the memory
/// budget.
pub(crate) fn holds_known_matches(req: &Req, text: &str) -> bool {
    match answer_counts(req, text) {
        Ok(counts) => !counts.is_empty() && !leaves_out_known_matches(req, &counts),
        Err(Over) => false,
    }
}

/// Whether the reply leaves out a known match of the scan's filter: only an
/// unverified one can. A verified quorum answer clears the matches in its
/// range, whatever they were.
fn misses_known_matches(req: &Req, reply: &ReadAnswer) -> Result<bool, Over> {
    let Some(filter) = req.result_filter() else {
        return Ok(false);
    };
    if reply.verified {
        let now = req.now();
        req.ctx.state.borrow_mut().logs.clear_known_matches(
            req.chain.chain_id,
            &filter.key,
            filter.from,
            filter.to,
            now,
        );
        return Ok(false);
    }
    let counts = match reply.result.as_ref() {
        Some(text) => answer_counts(req, text.json())?,
        None => Vec::new(),
    };
    Ok(leaves_out_known_matches(req, &counts))
}

/// The options the truncation check passes on.
pub(crate) struct CheckOptions<'a> {
    pub background: bool,
    pub direct_timeout: Option<f64>,
    pub quorum_timeout: Option<f64>,
    pub log_range: Option<LogRange>,
    /// The endpoint whose answer Direct returned.
    pub direct_url: Option<&'a str>,
    pub deadline: f64,
}

/// `logTruncationProbe`: the query that checks a suspect answer.
pub(crate) struct Probe {
    pub params: String,
    pub span: u64,
    count: usize,
    oldest: u64,
    to: u64,
    full: u64,
}

impl Probe {
    /// `TruncatedLogsError`.
    pub(crate) fn error(&self) -> Thrown {
        let message = format!(
            "query matched too many logs: the RPC returned only the {} logs in the last {} blocks of the {}-block range asked, and earlier blocks match more; narrow the block range",
            self.count,
            self.to - self.oldest + 1,
            self.full
        );
        Thrown::of_class(ErrorClass::TruncatedLogs, message.as_str())
            .with("name", Prop::string("TruncatedLogsError"))
            .with("code", Prop::Json("-32005".into()))
    }
}

/// `logTruncationProbe(method, params, result)`: an answer is suspect when
/// every log falls in the last 1000 blocks of a numeric range at least
/// 2000 wide.
/// The answer's index is reserved before it is built (`Err` when the
/// request crosses its budget); the params' index and the probe's params
/// fit the request's standing room.
pub(crate) fn truncation_probe(
    req: &Req,
    method: &str,
    params: &str,
    result: &ResultText,
) -> Result<Option<Probe>, Over> {
    let Some(full) = log_query_span(method, params) else {
        return Ok(None);
    };
    if full < LOG_TRUNCATION_MIN_SPAN {
        return Ok(None);
    }
    let Some(text) = result.as_ref() else {
        return Ok(None);
    };
    let Some((index, _index)) = indexed(req, text.json())? else {
        return Ok(None);
    };
    Ok(probe_of(&index, params, full))
}

fn probe_of(index: &Index<'_>, params: &str, full: u64) -> Option<Probe> {
    let entries = index.root();
    if entries.kind() != Kind::Array || entries.children().next().is_none() {
        return None;
    }
    let params_index = Index::new(params).ok()?;
    let Some(Element::Value(filter)) = element(params_index.root(), 0) else {
        return None;
    };
    let to = block_number_value(filter.get("toBlock"))?;
    let from = block_number_value(filter.get("fromBlock"))?;
    let mut oldest = u64::MAX;
    let mut count = 0;
    for entry in entries.children() {
        count += 1;
        let block = if entry.kind() == Kind::Object {
            block_number_value(entry.get("blockNumber"))
        } else {
            None
        }?;
        if block > to {
            return None;
        }
        oldest = oldest.min(block);
    }
    if to - oldest >= LOG_TRUNCATION_TAIL_BLOCKS {
        return None;
    }
    let to_block = match oldest.checked_sub(1) {
        Some(block) => format!("\"0x{block:x}\""),
        None => "\"0x-1\"".to_owned(),
    };
    let out = with_member(params, "toBlock", &to_block)?;
    Some(Probe {
        params: out,
        span: oldest.saturating_sub(from),
        count,
        oldest,
        to,
        full,
    })
}

/// `[{ ...params[0], [key]: value }, ...params.slice(1)]`, as JSON: the
/// filter's properties in order, `key` replaced in its place or appended.
fn with_member(params: &str, key: &str, value: &str) -> Option<String> {
    let index = Index::new(params).ok()?;
    let Some(Element::Value(filter)) = element(index.root(), 0) else {
        return None;
    };
    if filter.kind() != Kind::Object {
        return None;
    }
    let mut first = String::from("{");
    let mut replaced = false;
    for (n, (name, item)) in filter.properties().into_iter().enumerate() {
        if n > 0 {
            first.push(',');
        }
        first.push_str(&name.stringify(KeyOrder::Property));
        first.push(':');
        if name.is_str(key) {
            first.push_str(value);
            replaced = true;
        } else {
            first.push_str(&item.stringify(KeyOrder::Property));
        }
    }
    if !replaced {
        if first.len() > 1 {
            first.push(',');
        }
        first.push_str(&super::config::quote(key));
        first.push(':');
        first.push_str(value);
    }
    first.push('}');
    let mut out = format!("[{first}");
    for item in index.root().children().skip(1) {
        out.push(',');
        out.push_str(&item.stringify(KeyOrder::Property));
    }
    out.push(']');
    Some(out)
}

/// `checkLogTruncation`: asks the same source for the blocks before a
/// suspect answer's oldest log. Logs there fail the request, and so does an
/// answer too large to read (main's #1650): through the quorum one is a
/// vote, the same as a non-empty list, which takes m members. An empty or
/// otherwise failed check accepts the answer.
async fn check_log_truncation(
    req: &Req,
    source: &str,
    method: &str,
    params: &str,
    result: &ResultText,
    options: &CheckOptions<'_>,
) -> Result<(), Thrown> {
    let Some(probe) = within!(truncation_probe(req, method, params, result)) else {
        return Ok(());
    };
    let keeper = RefCell::new(Keeper::new(None));
    let source_options = SourceOptions {
        include_trust: false,
        route_key: None,
        fallback: None,
        attempted: &[],
        unanswered: &[],
        keeper: &keeper,
        allow_direct_fallback: false,
        deadline: Some(options.deadline),
        background: options.background,
        direct_timeout: options.direct_timeout,
        quorum_timeout: options.quorum_timeout,
        log_range: match (options.log_range, source) {
            (Some(range), "quorum") => Some(LogRange {
                span: probe.span,
                learn: false,
                ..range
            }),
            _ => None,
        },
        answered_by: None,
        // A member's oversized answer is a vote that earlier logs exist.
        earlier_logs: source == "quorum",
    };
    let earlier = if source == "direct" {
        // One attempt's worth of time, and only the endpoint that answered.
        let bound = options.deadline.max(
            options
                .direct_timeout
                .filter(|t| t.is_finite())
                .unwrap_or(0.0),
        );
        let timer = started(req.ctx.rt.sleep(ms(bound)));
        let check = async {
            match options.direct_url {
                Some(url) => exchange(
                    req,
                    url,
                    method,
                    &probe.params,
                    direct_url_timeout(&req.chain, options.direct_timeout),
                )
                .await
                .map(|result| SourceResult {
                    result,
                    trust: None,
                    earlier_logs: false,
                    oversized: false,
                }),
                None => {
                    Box::pin(request_source(
                        req,
                        source,
                        method,
                        &probe.params,
                        &source_options,
                    ))
                    .await
                }
            }
        };
        match race(check, timer).await {
            Either::Left(earlier) => earlier,
            Either::Right(()) => Err(Thrown::error("This operation was aborted")),
        }
    } else {
        Box::pin(request_source(
            req,
            source,
            method,
            &probe.params,
            &source_options,
        ))
        .await
    };
    let earlier = match earlier {
        Ok(earlier) => earlier,
        // Too many earlier logs to read is still earlier logs (main's
        // #1650): the checked endpoint's answer past the bounds' cap.
        Err(error) if error.is_oversized() => return Err(probe.error()),
        // Any other failed check accepts the answer.
        Err(_) => return Ok(()),
    };
    // The quorum agreed there are: m members' lists or answers past the
    // bounds' cap; or Direct's answer is past it.
    if earlier.earlier_logs || earlier.oversized {
        return Err(probe.error());
    }
    let Some(text) = earlier.result.as_ref() else {
        return Ok(());
    };
    let Some((index, _index)) = within!(indexed(req, text.json())) else {
        return Ok(());
    };
    let root = index.root();
    if root.kind() == Kind::Array && root.children().next().is_some() {
        Err(probe.error())
    } else {
        Ok(())
    }
}
