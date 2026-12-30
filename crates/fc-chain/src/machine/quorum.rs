//! The quorum (design 0005, Quorum): `requestQuorumRound` and
//! `requestQuorum`.

use std::cell::RefCell;
use std::future::Future;
use std::pin::Pin;
use std::rc::Rc;
use std::task::Poll;

use super::config::{ms, number_text, slice_end};
use super::ctx::{Req, started};
use super::error::{FailureKind, Fallback, Prop, QuorumMiss, Thrown};
use super::exchange::{ResultText, digest, exchange, indexed};
use super::logs::{Keeper, LogRange};
use super::read::{SourceResult, holds_known_matches, note_known_matches};
use super::route::CALL_OBJECT_METHODS;
use super::trust::{direct_level, quorum_trust};
use crate::logs::{LOG_RANGE_REFUSAL_CODE, LOG_SCAN_QUORUM_BUDGETS, log_range_refusal_text};
use crate::stable::StableDigest;

/// The longest error of a member's that is kept for the caller. A longer one
/// would take the room that the next answers need.
const REFUSAL_BYTES: usize = 2048;

/// A round's options.
#[derive(Clone, Copy)]
pub(crate) struct QuorumOptions<'a> {
    pub include_trust: bool,
    /// Direct comes next: members run on to the configured timeout.
    pub allow_direct_fallback: bool,
    /// The source's deadline (`sourceDeadlineMs`), if any.
    pub deadline: Option<f64>,
    pub keeper: &'a RefCell<Keeper>,
    /// A background caller's wider budget; never narrower.
    pub quorum_timeout: Option<f64>,
    pub log_range: Option<LogRange>,
    /// The truncation check's votes (main's #1650, `oversizedVotes`): a
    /// member's answer past the bounds' cap is a vote that the blocks before
    /// hold logs, the same vote as any non-empty log list ([`vote_digest`]).
    pub earlier_logs: bool,
}

/// An answer a log scan's round got, for its next rounds: it counts as a
/// vote there, so an endpoint asked later can agree with one asked before.
pub(crate) struct Vote {
    url: String,
    digest: StableDigest,
    /// Kept only for the first vote of each digest.
    value: Option<ResultText>,
    /// [`Candidate::big`].
    big: bool,
}

/// What a log scan's earlier rounds left.
#[derive(Clone, Copy, Default)]
struct Prior<'a> {
    votes: &'a [Vote],
    /// Every endpoint they asked: the evidence names them.
    queried: &'a [String],
}

/// A failed round.
struct RoundMiss {
    error: Thrown,
    /// Every answer so far, the earlier rounds' first.
    votes: Vec<Vote>,
}

type Member<'a> = Pin<Box<dyn Future<Output = Result<ResultText, Thrown>> + 'a>>;

struct Group {
    digest: StableDigest,
    count: usize,
    /// The first-arrived answer, while the group can still reach m.
    value: Option<ResultText>,
    urls: Vec<String>,
    /// Its answer is over the request's result cap ([`Candidate::big`]).
    big: bool,
}

/// Members that reported the same contract error.
struct Reverts {
    count: usize,
    /// The first-arrived one.
    error: Thrown,
    /// They all gave its text, too.
    same_text: bool,
}

struct Candidate {
    /// Its place among the round's members; an earlier round's answer goes
    /// before them all.
    index: isize,
    url: String,
    digest: StableDigest,
    /// Kept only where it can still be used ([`retain`]).
    value: Option<ResultText>,
    /// An answer over the request's result cap, read or not: main's #1650
    /// counts it as a refusal that ends the request, so its round ends once
    /// the others can't reach m, and Direct gets no fallback after one
    /// (deviation `oversized-quorum`).
    big: bool,
}

/// `requestQuorumRound`: asks `urls` at once and settles on the first m
/// that agree, the earlier rounds' answers counted.
async fn round(
    req: &Req,
    method: &str,
    params: &str,
    urls: Vec<String>,
    options: &QuorumOptions<'_>,
    prior: Prior<'_>,
) -> Result<SourceResult, RoundMiss> {
    let chain = &req.chain;
    let m = chain.m;
    let configured = chain.timeout;
    let budget = match options.quorum_timeout {
        Some(widened) if widened.is_finite() => configured.max(widened),
        _ => configured,
    };
    let timeout = match options.deadline {
        Some(deadline) if deadline != 0.0 && deadline < configured => deadline,
        _ => budget,
    };
    // Members are cut at the configured timeout when Direct follows, so a
    // widened Direct can retry the ones that did not answer. A log scan keeps
    // the whole budget: Direct reuses a lone answer rather than asking again,
    // and leaves out an endpoint the quorum timed out.
    let scan = options.log_range.is_some();
    let endpoint_timeout = if options.allow_direct_fallback && !scan {
        configured
    } else {
        timeout
    };
    // The verification timer, then each member's own.
    let mut timer = Some(started(req.ctx.rt.sleep(ms(timeout))));
    let mut members: Vec<Option<Member<'_>>> = urls
        .iter()
        .map(|url| {
            Some(Box::pin(exchange(req, url, method, params, endpoint_timeout)) as Member<'_>)
        })
        .collect();
    let mut groups: Vec<Group> = Vec::new();
    // A contract that reverts is an answer of a call (deviation
    // `revert-agreement`). One endpoint's word settles none (m = 1): that
    // stays a failure, and the others are heard.
    let is_call = CALL_OBJECT_METHODS.contains(&method);
    let reverts_count = is_call && chain.quorum_verifies();
    let mut reverts: Vec<Reverts> = Vec::new();
    // What the caller is told where no member runs its call.
    let mut refusal: Option<(usize, Thrown)> = None;
    let mut fulfilled: Vec<String> = Vec::new();
    // Of them, those whose answer was too large to read.
    let mut unread: Vec<String> = Vec::new();
    let mut candidates: Vec<Candidate> = Vec::new();
    for (vote, index) in prior.votes.iter().rev().zip(1..) {
        candidates.push(Candidate {
            index: -index,
            url: vote.url.clone(),
            digest: vote.digest,
            value: vote.value.clone(),
            big: vote.big,
        });
    }
    candidates.reverse();
    for vote in prior.votes {
        match groups.iter_mut().find(|g| g.digest == vote.digest) {
            Some(group) => {
                group.count += 1;
                group.urls.push(vote.url.clone());
            }
            None => groups.push(Group {
                digest: vote.digest,
                count: 1,
                value: vote.value.clone(),
                urls: vec![vote.url.clone()],
                big: vote.big,
            }),
        }
    }
    // What the evidence names: every endpoint asked in the scan so far.
    let mut queried = prior.queried.to_vec();
    for url in &urls {
        if !queried.contains(url) {
            queried.push(url.clone());
        }
    }
    // Only their kinds: the failure's own kind comes from them.
    let mut errors: Vec<Option<FailureKind>> = Vec::new();
    let mut answered = vec![false; urls.len()];
    let mut pending = urls.len();
    let mut impossible = false;
    let chain_id = chain.chain_id;

    #[allow(clippy::cast_precision_loss)]
    let reaches = |count: usize| count as f64 >= m;

    enum End {
        Agreed(usize),
        Reverted(usize),
        Failed { deadline: bool },
    }

    let end = std::future::poll_fn(|cx| {
        for i in 0..members.len() {
            let Some(member) = members[i].as_mut() else {
                continue;
            };
            let Poll::Ready(settled) = member.as_mut().poll(cx) else {
                continue;
            };
            members[i] = None;
            pending -= 1;
            // An answer past the bounds' cap, under a result cap, is an
            // answer with no value of its own (deviation `oversized-quorum`):
            // it serves the span, votes, and stands among the candidates, as
            // it would have read; its own vote, or the truncation check's
            // earlier logs.
            let (settled, over_cap) = match settled {
                Err(error) if error.is_oversized() => (Ok(None), true),
                settled => (settled, false),
            };
            match settled {
                Ok(value) => {
                    answered[i] = true;
                    refusal = None;
                    fulfilled.push(urls[i].clone());
                    if over_cap && !options.earlier_logs {
                        unread.push(urls[i].clone());
                    }
                    // Over the result cap, read or not (main's #1650 counts
                    // it as a refusal): the request's refusal while no
                    // answer settles it, one Ant narrows on. It ends nothing
                    // here.
                    let big = !options.earlier_logs
                        && req.result_cap().is_some_and(|cap| {
                            over_cap || value.as_ref().is_some_and(|text| text.json().len() > cap)
                        });
                    if big {
                        options
                            .keeper
                            .borrow_mut()
                            .note_unending(&req.result_refusal());
                        if let Some(text) = value.as_ref() {
                            note_known_matches(req, text.json());
                        }
                    }
                    let digest = match vote_digest(req, &value, options.earlier_logs, over_cap) {
                        Ok(digest) => digest,
                        // Over the budget: the machine ends the request.
                        Err(_) => return Poll::Pending,
                    };
                    candidates.push(Candidate {
                        index: isize::try_from(i).unwrap_or(isize::MAX),
                        url: urls[i].clone(),
                        digest,
                        value: Some(value.clone()),
                        big,
                    });
                    let at = match groups.iter().position(|g| g.digest == digest) {
                        Some(at) => at,
                        None => {
                            groups.push(Group {
                                digest,
                                count: 0,
                                value: Some(value),
                                urls: Vec::new(),
                                big,
                            });
                            groups.len() - 1
                        }
                    };
                    groups[at].count += 1;
                    groups[at].urls.push(urls[i].clone());
                    if reaches(groups[at].count) {
                        return Poll::Ready(End::Agreed(at));
                    }
                    if impossible {
                        return Poll::Ready(End::Failed { deadline: false });
                    }
                }
                Err(error) => {
                    let endpoint_cap = options.log_range.as_ref().is_some_and(|range| {
                        let now = req.now();
                        req.ctx
                            .state
                            .borrow_mut()
                            .logs
                            .note_failure(chain_id, &urls[i], range.span, &error, range, now)
                    });
                    options.keeper.borrow_mut().note_scan(&error, endpoint_cap);
                    let kind = error.failure_kind();
                    if kind != Some(FailureKind::Timeout) {
                        answered[i] = true;
                    }
                    errors.push(kind);
                    if is_call
                        && fulfilled.is_empty()
                        && error.bytes() <= REFUSAL_BYTES
                        && error.is_node_refusal()
                        && refusal.as_ref().is_none_or(|(at, _)| *at < i)
                    {
                        refusal = Some((i, error.clone()));
                    }
                    // Past the verification timer nothing wins any more: only
                    // Direct still waits for these members.
                    if reverts_count
                        && !impossible
                        && let Some(at) = same_revert(&mut reverts, error)
                    {
                        reverts[at].count += 1;
                        if reaches(reverts[at].count) {
                            return Poll::Ready(End::Reverted(at));
                        }
                    }
                }
            }
            // `rejectIfImpossible`.
            let largest = groups
                .iter()
                .map(|g| g.count)
                .chain(reverts.iter().map(|r| r.count))
                .max()
                .unwrap_or(0);
            if !reaches(largest + pending) {
                impossible = true;
                if !options.allow_direct_fallback
                    || !candidates.is_empty()
                    || pending == 0
                    || options.keeper.borrow().is_final()
                {
                    return Poll::Ready(End::Failed { deadline: false });
                }
            }
            // Main's #1650 counts an answer over the cap as a refusal that
            // ends the request: once the other answers can't reach m, its
            // round ends, and the members still out are cut, not cooled
            // (deviation `oversized-quorum`).
            if groups.iter().any(|g| g.big) {
                let others = groups
                    .iter()
                    .filter(|g| !g.big)
                    .map(|g| g.count)
                    .chain(reverts.iter().map(|r| r.count))
                    .max()
                    .unwrap_or(0);
                if !reaches(others + pending) {
                    return Poll::Ready(End::Failed { deadline: false });
                }
            }
            retain(&mut candidates, &mut groups, pending, scan, &reaches);
            reverts.retain(|r| !impossible && reaches(r.count + pending));
        }
        if let Some(t) = timer.as_mut()
            && Pin::new(t).poll(cx).is_ready()
        {
            timer = None;
            impossible = true;
            reverts.clear();
            if !options.allow_direct_fallback || !candidates.is_empty() || pending == 0 {
                return Poll::Ready(End::Failed { deadline: true });
            }
        }
        Poll::Pending
    })
    .await;
    // `finish()`: the members still running are cancelled.
    drop(timer);
    let still: Vec<bool> = members.iter().map(Option::is_some).collect();
    drop(members);
    let note_answers = |fulfilled: &[String]| {
        if let Some(range) = &options.log_range {
            let mut state = req.ctx.state.borrow_mut();
            for url in fulfilled {
                if unread.contains(url) {
                    state.logs.note_unread_answer(chain_id, url, range.span);
                } else {
                    state.logs.note_answer(chain_id, url, range.span);
                }
            }
        }
    };
    match end {
        End::Agreed(at) => {
            note_answers(&fulfilled);
            // Agreed over the result cap, it is refused for its size: the
            // other answers read are known matches too.
            if groups[at].big {
                note_readable_matches(req, &candidates);
            }
            let group = &mut groups[at];
            let result = group.value.take().flatten();
            let trust = options.include_trust.then(|| {
                let dissented: Vec<String> = prior
                    .votes
                    .iter()
                    .map(|vote| &vote.url)
                    .chain(&fulfilled)
                    .filter(|url| !group.urls.contains(url))
                    .cloned()
                    .collect();
                // m = 1 is one endpoint's answer: Direct's level for it
                // (deviation `singleton-quorum`).
                let level = if chain.quorum_verifies() {
                    "verified"
                } else {
                    direct_level(group.urls.iter().any(|url| chain.user_configured(url)))
                };
                quorum_trust(level, &group.urls, &dissented, &queried, m)
            });
            Ok(SourceResult {
                result,
                trust,
                earlier_logs: options.earlier_logs && group.digest == StableDigest::earlier_logs(),
                oversized: group.digest == StableDigest::oversized(),
            })
        }
        End::Reverted(at) => {
            let Reverts {
                error, same_text, ..
            } = reverts.swap_remove(at);
            Err(RoundMiss {
                error: error.agreed(same_text),
                votes: Vec::new(),
            })
        }
        End::Failed { deadline } => {
            if deadline && still.iter().any(|s| *s) {
                let cut = Thrown::rpc_timeout(timeout);
                options.keeper.borrow_mut().note(&cut);
                if let Some(range) = &options.log_range {
                    let now = req.now();
                    let mut state = req.ctx.state.borrow_mut();
                    for (i, url) in urls.iter().enumerate() {
                        if !answered[i] {
                            state
                                .logs
                                .note_failure(chain_id, url, range.span, &cut, range, now);
                        }
                    }
                }
            }
            note_answers(&fulfilled);
            let capacity = errors
                .iter()
                .filter(|kind| **kind == Some(FailureKind::Capacity))
                .count();
            let timed_out = errors.contains(&Some(FailureKind::Timeout));
            let kind = if reaches(capacity) {
                Some("capacity")
            } else if timed_out {
                Some("timeout")
            } else {
                None
            };
            let message = format!(
                "RPC quorum did not reach {} matching responses",
                number_text(m)
            );
            let mut error = Thrown::unavailable_kind(message.as_str(), kind);
            let unanswered: Vec<String> = urls
                .iter()
                .enumerate()
                .filter(|(i, _)| !answered[*i])
                .map(|(_, url)| url.clone())
                .collect();
            candidates.sort_by_key(|c| c.index);
            retain(&mut candidates, &mut groups, 0, scan, &reaches);
            // After an answer over the result cap, read or not, Direct's
            // fallback is the first answer under it, as main's #1650 counts
            // the other a refusal, and only one that holds logs and every
            // known match (deviation `oversized-quorum`). The answer over the
            // cap says the range holds logs: a `[]` contradicts it, one that
            // holds every log the core could read doesn't. Otherwise Direct
            // gets none, and the request ends with its kept error, as main's
            // ends it.
            let big = candidates.iter().any(|c| c.big);
            let first = if big {
                candidates.iter().position(|c| !c.big)
            } else {
                (!candidates.is_empty()).then_some(0)
            };
            let barred = big
                && !first.is_some_and(|at| match &candidates[at].value {
                    Some(Some(text)) => holds_known_matches(req, text.json()),
                    _ => false,
                });
            if barred {
                options.keeper.borrow_mut().note(&req.result_refusal());
                note_readable_matches(req, &candidates);
            }
            let fallback = first.filter(|_| !barred).map(|at| {
                let first = &candidates[at];
                let (agreed, dissented): (Vec<&Candidate>, Vec<&Candidate>) =
                    candidates.iter().partition(|c| c.digest == first.digest);
                Rc::new(Fallback {
                    url: first.url.clone(),
                    result: first.value.clone().flatten(),
                    agreed: agreed.iter().map(|c| c.url.clone()).collect(),
                    dissented: dissented.iter().map(|c| c.url.clone()).collect(),
                    k: queried.len(),
                    queried,
                    m,
                })
            });
            error.quorum = Some(Rc::new(QuorumMiss {
                unanswered,
                attempted: urls,
                refusal: RefCell::new(refusal.map(|(_, error)| error)),
                fallback,
                serves_span: false,
            }));
            let votes = candidates
                .into_iter()
                .map(|c| Vote {
                    url: c.url,
                    digest: c.digest,
                    value: c.value,
                    big: c.big,
                })
                .collect();
            Err(RoundMiss { error, votes })
        }
    }
}

/// Known matches of the readable answers a round's size rules denied
/// (deviation `oversized-quorum`): those over the result cap were noted as
/// they came, the others are noted here.
fn note_readable_matches(req: &Req, candidates: &[Candidate]) {
    for candidate in candidates.iter().filter(|c| !c.big) {
        if let Some(Some(text)) = &candidate.value {
            note_known_matches(req, text.json());
        }
    }
}

/// A member's vote (`stableValue`, or for the truncation check
/// `earlierLogsVoteKey`, main's #1650): its answer's digest. An answer past
/// the bounds' cap (`oversized`) has its own, [`StableDigest::oversized`].
/// With `earlier_logs`, the one "the blocks before hold logs" vote for such
/// an answer or any non-empty log list, so members sending the same logs,
/// one just past the cap and one read, agree, and only an empty list says
/// there are none.
fn vote_digest(
    req: &Req,
    value: &ResultText,
    earlier_logs: bool,
    oversized: bool,
) -> Result<StableDigest, super::ctx::Over> {
    if oversized {
        return Ok(if earlier_logs {
            StableDigest::earlier_logs()
        } else {
            StableDigest::oversized()
        });
    }
    if earlier_logs
        && let Some(text) = value
        && let Some((index, _charge)) = indexed(req, text.json())?
    {
        let root = index.root();
        if root.kind() == fc_json::index::Kind::Array && root.children().next().is_some() {
            return Ok(StableDigest::earlier_logs());
        }
    }
    digest(req, value)
}

/// Which of the `reverts` a member's error is one more of, a new one
/// included; `None` for an error that is no contract's.
fn same_revert(reverts: &mut Vec<Reverts>, error: Thrown) -> Option<usize> {
    let key = error.contract_error()?;
    let known = reverts
        .iter()
        .position(|r| r.error.contract_error() == Some(key));
    if let Some(at) = known {
        reverts[at].same_text &= reverts[at].error.message == error.message;
        return Some(at);
    }
    reverts.push(Reverts {
        count: 0,
        error,
        same_text: true,
    });
    Some(reverts.len() - 1)
}

/// What a round keeps (design 0005, Answers): each group's first-arrived
/// text while the group can still reach m, and the lowest-index answer for
/// Direct; for a log scan the lowest-index one of each group, which a later
/// round may still agree with. Every other text is dropped.
fn retain(
    candidates: &mut [Candidate],
    groups: &mut [Group],
    pending: usize,
    scan: bool,
    reaches: &dyn Fn(usize) -> bool,
) {
    for at in 0..candidates.len() {
        let Candidate { index, digest, .. } = candidates[at];
        let lower = candidates
            .iter()
            .any(|c| c.index < index && (!scan || c.digest == digest));
        if lower {
            candidates[at].value = None;
        }
    }
    for group in groups.iter_mut() {
        if !reaches(group.count + pending) {
            group.value = None;
        }
    }
}

/// `requestQuorum`: one round over the first k endpoints, or, for a
/// range-capped log scan, rounds over the endpoints that can serve its
/// span ([`scan`]).
pub(crate) async fn request_quorum(
    req: &Req,
    method: &str,
    params: &str,
    options: &QuorumOptions<'_>,
) -> Result<SourceResult, Thrown> {
    let chain = &req.chain;
    let m = chain.m;
    // Each provider once (#1097): Direct, after it, keeps every endpoint.
    let endpoints = chain.quorum_urls();
    #[allow(clippy::cast_precision_loss)]
    if (endpoints.len() as f64) < m {
        return Err(Thrown::unavailable(
            format!("RPC quorum needs {} endpoints", number_text(m)).as_str(),
        ));
    }
    match options.log_range {
        None => round(
            req,
            method,
            params,
            chain.members(),
            options,
            Prior::default(),
        )
        .await
        .map_err(|miss| miss.error),
        Some(range) => scan(req, method, params, options, range, &endpoints).await,
    }
}

/// A range-capped log scan's quorum: the first k endpoints able to serve
/// its span. A round whose members failed has just taken them out (capped,
/// cooling, or failed in this scan); while another quorum with an endpoint
/// not asked yet can serve the span, it is asked straight away, within the
/// scan's budget ([`LOG_SCAN_QUORUM_BUDGETS`]). When none can:
/// - a span no quorum is known to serve ([`super::logs::LogState::quorum_serves`])
///   goes on to Direct if it comes next, with the first answer a member
///   gave;
/// - any other stays the quorum's, whatever comes next: when its members
///   disagree, or are down or hanging, one endpoint's word doesn't settle
///   it. The caller is told the widest span a quorum can still verify, so
///   it narrows to it, or that there is none.
async fn scan(
    req: &Req,
    method: &str,
    params: &str,
    options: &QuorumOptions<'_>,
    range: LogRange,
    endpoints: &[String],
) -> Result<SourceResult, Thrown> {
    let chain = &req.chain;
    let (chain_id, m, configured) = (chain.chain_id, chain.m, chain.timeout);
    let k = slice_end(chain.k);
    #[allow(clippy::cast_precision_loss)]
    let wide = range.span as f64;
    // The rounds share one deadline: a later round runs only on what is left
    // of it, and not at all once less than the configured timeout is left.
    let budget = match options.quorum_timeout {
        Some(widened) if widened.is_finite() => configured.max(widened),
        _ => configured,
    };
    #[allow(clippy::cast_precision_loss)]
    let ends_at = req.now() as f64 + f64::from(LOG_SCAN_QUORUM_BUDGETS) * budget;
    // Endpoints that answered an earlier round, with a result or an error:
    // not asked again in this scan. One cut at its deadline, or still
    // running when its round gave up, may be.
    let mut asked: Vec<String> = Vec::new();
    let mut queried: Vec<String> = Vec::new();
    let mut unanswered: Vec<String> = Vec::new();
    let mut votes: Vec<Vote> = Vec::new();
    let mut last: Option<Thrown> = None;
    for number in 0..endpoints.len() {
        let now = req.now();
        let urls: Vec<String> = {
            let state = req.ctx.state.borrow();
            endpoints
                .iter()
                .filter(|url| {
                    !asked.contains(url) && state.logs.servable(chain_id, url, now) >= wide
                })
                .take(k)
                .cloned()
                .collect()
        };
        // An answer over the result cap leads nothing: main's #1650 counts
        // it as a refusal, not a vote, and asks no round only it could
        // complete (deviation `oversized-quorum`).
        let leading = votes
            .iter()
            .filter(|vote| !vote.big)
            .map(|vote| votes.iter().filter(|v| v.digest == vote.digest).count())
            .max()
            .unwrap_or(0);
        #[allow(clippy::cast_precision_loss)]
        let reachable = (leading + urls.len()) as f64 >= m;
        if urls.is_empty() || !reachable {
            break;
        }
        let mut round_options = *options;
        if number > 0 {
            #[allow(clippy::cast_precision_loss)]
            let left = ends_at - now as f64;
            if left < configured {
                break;
            }
            round_options.quorum_timeout = Some(left);
        }
        let prior = Prior {
            votes: &votes,
            queried: &queried,
        };
        match round(req, method, params, urls.clone(), &round_options, prior).await {
            Ok(result) => return Ok(result),
            Err(miss) => {
                for url in urls {
                    let silent = miss
                        .error
                        .quorum
                        .as_ref()
                        .is_some_and(|quorum| quorum.unanswered.contains(&url));
                    if silent && !unanswered.contains(&url) {
                        unanswered.push(url.clone());
                    }
                    if !queried.contains(&url) {
                        queried.push(url.clone());
                    }
                    if !silent {
                        asked.push(url);
                    }
                }
                votes = miss.votes;
                last = Some(miss.error);
            }
        }
    }
    drop(votes);
    // `noQuorum`.
    let (servable, serves) = {
        let state = req.ctx.state.borrow();
        (
            state.logs.quorum_span(chain_id, endpoints, m, req.now()),
            state.logs.quorum_serves(chain_id, endpoints, m, range.span),
        )
    };
    let to_direct = options.allow_direct_fallback && !serves;
    let ended = |mut error: Thrown, fallback: Option<Rc<Fallback>>| {
        if options.allow_direct_fallback {
            // What every round together leaves for Direct, or that it isn't
            // asked.
            error.quorum = Some(Rc::new(QuorumMiss {
                unanswered,
                attempted: queried,
                fallback,
                refusal: RefCell::default(),
                serves_span: !to_direct,
            }));
        }
        Err(error)
    };
    // A round's fallback carries every answer so far: the last one's names
    // them all.
    let fallback = last
        .as_ref()
        .filter(|_| to_direct)
        .and_then(|error| error.quorum.as_ref())
        .and_then(|miss| miss.fallback.clone());
    if servable > 0.0 && servable < wide {
        if to_direct {
            let error = Thrown::unavailable(
                format!("No RPC quorum can verify {} blocks", range.span).as_str(),
            );
            return ended(error, fallback);
        }
        let refusal = range_refusal(servable);
        options.keeper.borrow_mut().note(&refusal);
        return ended(refusal, None);
    }
    let error = last.unwrap_or_else(|| {
        Thrown::unavailable(format!("No RPC quorum available for {method}").as_str())
    });
    ended(error, fallback)
}

/// `logRangeRefusal`: what a log scan gets when no source can serve its
/// span, naming the widest one can, so the caller narrows to it.
pub(crate) fn range_refusal(span: f64) -> Thrown {
    #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
    let text = log_range_refusal_text(span as u64);
    Thrown::error(&text).with(
        "code",
        Prop::Json(LOG_RANGE_REFUSAL_CODE.to_string().into()),
    )
}
