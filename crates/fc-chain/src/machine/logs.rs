//! What the router learns from log scans (design 0005, Logs), and the error
//! keeper a ranked caller's request uses.
//!
//! - **Range learning** (`logRangeState`): per endpoint, a block-range cap
//!   it refused, a span its upstream timed out on, a cooldown after a
//!   failure of its own, and the widest span it has answered.
//! - **The error keeper** (`createErrorKeeper`): a ranked request keeps its
//!   most useful failure.
//! - **Known matches** (deviation `oversized-quorum`): the blocks of the
//!   logs an answer over a scan's result cap held, which no unverified
//!   answer for those blocks may leave out.

use std::collections::{BTreeMap, VecDeque};

use super::error::{FailureKind, Thrown};
use super::io::Ms;
use crate::ant::{ErrorRank, ReceivedError, log_scan_range_cap, rank_log_scan_error};
use crate::logs::{
    LOG_FINALITY_DEPTH, LOG_KNOWN_MATCH_ANSWERS, LOG_KNOWN_MATCH_BLOCKS, LOG_KNOWN_MATCHES_TTL_MS,
    LOG_RANGE_CAP_TTL_MS, LOG_SCAN_COOLDOWN_MS,
};

/// How a ranked caller rates a failure (`rankError`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Ranker {
    /// Every failure ends the request (a test-only ranker of the replay).
    Request,
    /// The Ant profile's `rankLogScanError`.
    Ant,
}

/// How a ranked caller reads a range cap from a refusal (`rangeCapOf`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CapReader {
    /// The Ant profile's `logScanRangeCap`.
    Ant,
}

/// An error as the Ant profile's functions read it.
fn received(error: &Thrown) -> (Vec<u16>, &'static str, bool) {
    (
        error.message.units().to_vec(),
        error.class.name(),
        error.is_own_timeout(),
    )
}

impl Ranker {
    /// `Number(rankError(error))`.
    pub(crate) fn rank(self, error: &Thrown) -> f64 {
        match self {
            Self::Request => 3.0,
            Self::Ant => {
                let (message, name, timeout) = received(error);
                let rank = rank_log_scan_error(&ReceivedError {
                    name,
                    message: &message,
                    code: error.code(),
                    timeout,
                });
                f64::from(rank as u8)
            }
        }
    }
}

impl CapReader {
    /// `capOf(error, span)`.
    pub(crate) fn cap(self, error: &Thrown, span: u64) -> Option<u64> {
        match self {
            Self::Ant => {
                let (message, name, timeout) = received(error);
                log_scan_range_cap(
                    &ReceivedError {
                        name,
                        message: &message,
                        code: error.code(),
                        timeout,
                    },
                    Some(span),
                )
            }
        }
    }
}

const ENDPOINT: f64 = ErrorRank::Endpoint as u8 as f64;
const HINT: f64 = ErrorRank::Hint as u8 as f64;
const TIMEOUT: f64 = ErrorRank::Timeout as u8 as f64;
const REQUEST: f64 = ErrorRank::Request as u8 as f64;

/// `createErrorKeeper(rankError)`.
#[derive(Debug, Clone)]
pub(crate) struct Keeper {
    ranker: Option<Ranker>,
    kept: Option<Thrown>,
    rank: f64,
}

impl Keeper {
    pub(crate) fn new(ranker: Option<Ranker>) -> Self {
        Self {
            ranker,
            kept: None,
            rank: -1.0,
        }
    }

    /// Keeps `error` when it ranks higher than the kept one, or when both
    /// are timeouts (the later one ended the request).
    pub(crate) fn note(&mut self, error: &Thrown) {
        self.keep(error, false);
    }

    /// The same for an endpoint's failed log scan. `endpoint_cap`: it taught
    /// the endpoint's block-range cap ([`LogState::note_failure`]). That is
    /// the endpoint's limit, not the request's: another may serve the span,
    /// so it ranks at most a hint and ends nothing.
    pub(crate) fn note_scan(&mut self, error: &Thrown, endpoint_cap: bool) {
        self.keep(error, endpoint_cap);
    }

    fn keep(&mut self, error: &Thrown, endpoint_cap: bool) {
        let Some(ranker) = self.ranker else { return };
        let mut rank = ranker.rank(error);
        if !rank.is_finite() {
            rank = ENDPOINT;
        }
        if endpoint_cap {
            rank = rank.min(HINT);
        }
        if rank > self.rank || (rank == self.rank && rank == TIMEOUT) {
            self.kept = Some(error.clone());
            self.rank = rank;
        }
    }

    /// A request-ranked failure ends the request.
    pub(crate) fn is_final(&self) -> bool {
        self.rank >= REQUEST
    }

    /// Only a failure the caller can act on replaces the router's report.
    pub(crate) fn error(&self) -> Option<&Thrown> {
        if self.rank > ENDPOINT {
            self.kept.as_ref()
        } else {
            None
        }
    }
}

/// A range-capped log scan's options (`logRange`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct LogRange {
    pub span: u64,
    pub cap: CapReader,
    pub ranker: Option<Ranker>,
    /// False for the truncation check's own query: it learns nothing.
    pub learn: bool,
}

/// One endpoint's learned range state.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct RangeEntry {
    /// The smallest span it refused as a range limit.
    pub refused_from: Option<u64>,
    pub cap_until: Ms,
    /// The smallest span its upstream timed out on.
    pub slow_from: Option<u64>,
    pub slow_until: Ms,
    /// Left out of scans until then.
    pub cool_until: Ms,
    /// The widest span it has answered (0 while none), lowered when it
    /// names a smaller cap ([`LogState::quorum_serves`]).
    pub served_span: u64,
}

/// The router's log tables, in insertion order (JavaScript `Map`s).
#[derive(Debug, Default)]
pub(crate) struct LogState {
    pub range: Vec<(String, RangeEntry)>,
    /// Endpoints no longer configured whose state is kept, oldest first
    /// (deviation `state-retention`).
    pub retired: VecDeque<String>,
    /// Known matches, one entry per answer, oldest first.
    pub known: VecDeque<KnownMatches>,
    /// The blocks they hold together, at most [`LOG_KNOWN_MATCH_BLOCKS`].
    pub known_blocks: usize,
    /// Per chain, the highest numeric `toBlock` of the Ant scans the core
    /// has served: Ant's own head ([`LOG_FINALITY_DEPTH`]).
    pub heads: BTreeMap<u64, u64>,
}

/// [`KnownMatches::until`] of an entry whose blocks are all final: held,
/// with no time expiry, until a passing verified answer covers them.
const HELD: Ms = Ms::MAX;

/// Whether `block` is final on `chain_id`: at least [`LOG_FINALITY_DEPTH`]
/// blocks below the highest `toBlock` of the Ant scans the core has served
/// there, judged when the core checks.
fn final_block(heads: &BTreeMap<u64, u64>, chain_id: u64, block: u64) -> bool {
    heads
        .get(&chain_id)
        .is_some_and(|head| block.saturating_add(LOG_FINALITY_DEPTH) <= *head)
}

/// One answer's known matches (deviation `oversized-quorum`): the blocks of
/// the logs an answer over a scan's result cap, or one the checks refused,
/// held, and how many there. An answer for a range that holds fewer at one
/// of them is refused, a quorum's included; a verified quorum answer that
/// holds them all clears those in its range. 96 bytes, and its two lists.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KnownMatches {
    pub chain_id: u64,
    /// The SHA-256 of [`crate::logs::LogFilter::key`]: a filter's address
    /// and topics in a fixed 32 bytes, however long they are.
    pub filter: [u8; 32],
    /// Sorted, each once, never empty.
    pub blocks: Vec<u64>,
    /// The logs at each of `blocks`.
    pub counts: Vec<u32>,
    /// Its blocks near the head expire then, 5 minutes after the answer
    /// ([`LOG_KNOWN_MATCHES_TTL_MS`]); its final blocks are held from then
    /// on, and it is [`HELD`].
    pub until: Ms,
}

/// [`KnownMatches::filter`].
fn filter_digest(filter: &str) -> [u8; 32] {
    use sha2::{Digest, Sha256};
    Sha256::digest(filter.as_bytes()).into()
}

/// `logRangeKey`.
pub(crate) fn range_key(chain_id: u64, url: &str) -> String {
    format!("{chain_id} {url}")
}

impl LogState {
    fn entry(&self, key: &str) -> Option<&RangeEntry> {
        self.range.iter().find(|(k, _)| k == key).map(|(_, e)| e)
    }

    /// `servableLogSpan`: 0 while cooling down, infinite while no cap is
    /// known.
    pub(crate) fn servable(&self, chain_id: u64, url: &str, now: Ms) -> f64 {
        let Some(entry) = self.entry(&range_key(chain_id, url)) else {
            return f64::INFINITY;
        };
        if entry.cool_until > now {
            return 0.0;
        }
        let mut span = f64::INFINITY;
        if let Some(refused) = entry.refused_from
            && entry.cap_until > now
        {
            span = refused as f64 - 1.0;
        }
        if let Some(slow) = entry.slow_from
            && entry.slow_until > now
        {
            span = span.min(slow as f64 - 1.0);
        }
        span
    }

    /// `quorumLogSpan`: the widest span `m` endpoints can serve together.
    pub(crate) fn quorum_span(&self, chain_id: u64, urls: &[String], m: f64, now: Ms) -> f64 {
        let mut spans: Vec<f64> = urls
            .iter()
            .map(|url| self.servable(chain_id, url, now))
            .collect();
        spans.sort_by(|a, b| b.total_cmp(a));
        #[allow(clippy::cast_precision_loss)]
        let enough = spans.len() as f64 >= m;
        if !enough {
            return 0.0;
        }
        // `spans[m - 1]`: a fractional m reads nothing.
        if m.fract() != 0.0 {
            return f64::NAN;
        }
        #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
        spans.get((m - 1.0) as usize).copied().unwrap_or(f64::NAN)
    }

    /// `quorumServesLogSpan`: whether `m` endpoints have answered a span at
    /// least `span` wide, and named no smaller cap since: a span a quorum is
    /// known to verify. When its quorum fails anyway (members disagreeing,
    /// down or hanging), one endpoint's word never settles it. Every member
    /// that answered in the failed request counts, so two that disagree
    /// always make the span one a quorum serves.
    pub(crate) fn quorum_serves(&self, chain_id: u64, urls: &[String], m: f64, span: u64) -> bool {
        let served = urls
            .iter()
            .filter(|url| {
                self.entry(&range_key(chain_id, url))
                    .is_some_and(|entry| entry.served_span >= span)
            })
            .count();
        #[allow(clippy::cast_precision_loss)]
        let served = served as f64;
        served >= m
    }

    /// `widestLogSpan`: the widest span any one of `urls` can serve now,
    /// which Direct can still answer; 0 when every one cools down.
    pub(crate) fn widest(&self, chain_id: u64, urls: &[String], now: Ms) -> f64 {
        urls.iter()
            .map(|url| self.servable(chain_id, url, now))
            .fold(0.0, f64::max)
    }

    /// `noteLogRangeAnswer`: an answer ends a cooldown, an answer at or
    /// above a cap clears it, and the widest span answered is kept.
    pub(crate) fn note_answer(&mut self, chain_id: u64, url: &str, span: u64) {
        let key = range_key(chain_id, url);
        let mut entry = self.entry(&key).copied().unwrap_or_default();
        entry.cool_until = 0;
        if entry.refused_from.is_some_and(|refused| span >= refused) {
            entry.refused_from = None;
        }
        if entry.slow_from.is_some_and(|slow| span >= slow) {
            entry.slow_from = None;
        }
        entry.served_span = entry.served_span.max(span);
        self.set(key, entry);
    }

    fn set(&mut self, key: String, entry: RangeEntry) {
        match self.range.iter_mut().find(|(k, _)| *k == key) {
            Some(slot) => slot.1 = entry,
            None => self.range.push((key, entry)),
        }
    }

    /// `noteLogRangeFailure`: true when the reply taught the endpoint's
    /// block-range cap.
    pub(crate) fn note_failure(
        &mut self,
        chain_id: u64,
        url: &str,
        span: u64,
        error: &Thrown,
        range: &LogRange,
        now: Ms,
    ) -> bool {
        if !range.learn {
            return false;
        }
        let key = range_key(chain_id, url);
        let mut entry = self.entry(&key).copied().unwrap_or_default();
        let cap = range.cap.cap(error, span).filter(|cap| *cap > 0);
        let rank = range.ranker.map_or(f64::NAN, |ranker| ranker.rank(error));
        let client_timeout = error.failure_kind() == Some(FailureKind::Timeout);
        if let Some(cap) = cap {
            entry.refused_from = Some(match entry.refused_from {
                Some(refused) if entry.cap_until > now => refused.min(cap + 1),
                _ => cap + 1,
            });
            entry.cap_until = now + LOG_RANGE_CAP_TTL_MS;
            // A provider that lowered its limit no longer serves what it
            // once did.
            entry.served_span = entry.served_span.min(cap);
        } else if !client_timeout && rank == TIMEOUT {
            entry.slow_from = Some(match entry.slow_from {
                Some(slow) if entry.slow_until > now => slow.min(span),
                _ => span,
            });
            entry.slow_until = now + LOG_SCAN_COOLDOWN_MS;
        } else if client_timeout || rank <= ENDPOINT || rank.is_nan() {
            entry.cool_until = now + LOG_SCAN_COOLDOWN_MS;
        } else {
            return false;
        }
        self.set(key, entry);
        cap.is_some()
    }

    /// Ant's head on `chain_id`: the highest numeric `toBlock` of its scans
    /// the core has served, the current one included.
    pub(crate) fn note_scan_head(&mut self, chain_id: u64, to: u64) {
        let head = self.heads.entry(chain_id).or_insert(0);
        *head = (*head).max(to);
    }

    /// Keeps one answer's blocks and their logs' counts (sorted by block,
    /// each once) as matches of `filter`. Each answer's are kept apart, so
    /// the check holds an answer to the most any kept one saw at a block,
    /// and a fresh answer protects its logs again. Its blocks near the head
    /// expire 5 minutes after it; its final ones are held until a passing
    /// verified answer covers them ([`LogState::sweep_known_matches`]).
    /// Past the machine's bounds, answers are given up in this order:
    /// those near the head (none of whose blocks is final), oldest first;
    /// then the oldest held, a named limit.
    pub(crate) fn note_known_matches(
        &mut self,
        chain_id: u64,
        filter: &str,
        blocks: &[(u64, u32)],
        now: Ms,
    ) {
        self.sweep_known_matches(now);
        if blocks.is_empty() {
            return;
        }
        let blocks = &blocks[..blocks.len().min(LOG_KNOWN_MATCH_BLOCKS)];
        let filter = filter_digest(filter);
        while self.known_blocks + blocks.len() > LOG_KNOWN_MATCH_BLOCKS
            || self.known.len() >= LOG_KNOWN_MATCH_ANSWERS
        {
            let heads = &self.heads;
            let near_head = self.known.iter().position(|known| {
                known.until != HELD
                    && !known
                        .blocks
                        .first()
                        .is_some_and(|block| final_block(heads, known.chain_id, *block))
            });
            let Some(gone) = self.known.remove(near_head.unwrap_or(0)) else {
                break;
            };
            self.known_blocks -= gone.blocks.len();
        }
        self.known_blocks += blocks.len();
        let (mut blocks, mut counts): (Vec<u64>, Vec<u32>) = blocks.iter().copied().unzip();
        blocks.shrink_to_fit();
        counts.shrink_to_fit();
        // A fixed capacity, reserved once: the entries never outgrow it, so
        // it never grows, and it is never given back.
        if self.known.capacity() == 0 {
            self.known.reserve_exact(LOG_KNOWN_MATCH_ANSWERS);
        }
        self.known.push_back(KnownMatches {
            chain_id,
            filter,
            blocks,
            counts,
            until: now + LOG_KNOWN_MATCHES_TTL_MS,
        });
    }

    /// Releases what has expired: an answer's blocks near the head, 5
    /// minutes after it. Its final blocks are held from then on, and the
    /// answer goes once none is left. The head only grows, so a block once
    /// final stays so.
    fn sweep_known_matches(&mut self, now: Ms) {
        let heads = &self.heads;
        let mut freed = 0;
        for known in self.known.iter_mut().filter(|known| known.until <= now) {
            let before = known.blocks.len();
            let chain_id = known.chain_id;
            let (mut blocks, mut counts): (Vec<u64>, Vec<u32>) = known
                .blocks
                .iter()
                .zip(&known.counts)
                .filter(|(block, _)| final_block(heads, chain_id, **block))
                .unzip();
            blocks.shrink_to_fit();
            counts.shrink_to_fit();
            known.blocks = blocks;
            known.counts = counts;
            known.until = HELD;
            freed += before - known.blocks.len();
        }
        self.known_blocks -= freed;
        self.forget_known_matches(|known| known.blocks.is_empty());
    }

    fn forget_known_matches(&mut self, forget: impl Fn(&KnownMatches) -> bool) {
        let mut freed = 0;
        self.known.retain(|known| {
            let gone = forget(known);
            if gone {
                freed += known.blocks.len();
            }
            !gone
        });
        self.known_blocks -= freed;
    }

    /// A verified answer for `from..=to`: exactly the matches of `filter` in
    /// its range are cleared, their memory released, and an emptied
    /// answer's entry dropped. Expired ones are released first.
    pub(crate) fn clear_known_matches(
        &mut self,
        chain_id: u64,
        filter: &str,
        from: u64,
        to: u64,
        now: Ms,
    ) {
        self.sweep_known_matches(now);
        let filter = filter_digest(filter);
        let mut freed = 0;
        for known in self
            .known
            .iter_mut()
            .filter(|known| known.chain_id == chain_id && known.filter == filter)
        {
            let before = known.blocks.len();
            let (mut blocks, mut counts): (Vec<u64>, Vec<u32>) = known
                .blocks
                .iter()
                .zip(&known.counts)
                .filter(|(block, _)| **block < from || **block > to)
                .unzip();
            blocks.shrink_to_fit();
            counts.shrink_to_fit();
            known.blocks = blocks;
            known.counts = counts;
            freed += before - known.blocks.len();
        }
        self.known_blocks -= freed;
        self.forget_known_matches(|known| known.blocks.is_empty());
    }

    /// Whether an answer for `from..=to`, whose logs fall in
    /// `blocks` with their counts (sorted by block), leaves out a known
    /// match: a known block in its range it holds fewer logs at than a live
    /// answer did. It never refuses one that holds them all. Releases what
    /// has expired first.
    pub(crate) fn misses_known_matches(
        &mut self,
        chain_id: u64,
        filter: &str,
        from: u64,
        to: u64,
        blocks: &[(u64, u32)],
        now: Ms,
    ) -> bool {
        self.sweep_known_matches(now);
        let filter = filter_digest(filter);
        let held = |block: u64| {
            blocks
                .binary_search_by_key(&block, |(b, _)| *b)
                .map_or(0, |at| blocks[at].1)
        };
        self.known
            .iter()
            .filter(|known| known.chain_id == chain_id && known.filter == filter)
            .any(|known| {
                let first = known.blocks.partition_point(|block| *block < from);
                known.blocks[first..]
                    .iter()
                    .zip(&known.counts[first..])
                    .take_while(|(block, _)| **block <= to)
                    .any(|(block, count)| held(*block) < *count)
            })
    }

    /// Deviation `state-retention`: endpoints that left every chain's
    /// configuration join the retired list, re-added ones leave it, and
    /// past `bound` the oldest lose their state.
    pub(crate) fn retire(&mut self, old: &[(u64, String)], new: &[(u64, String)], bound: usize) {
        let tag = |(chain, url): &(u64, String)| format!("{chain} {url}");
        let current: Vec<String> = new.iter().map(tag).collect();
        for endpoint in old.iter().map(tag) {
            if !current.contains(&endpoint) && !self.retired.contains(&endpoint) {
                self.retired.push_back(endpoint);
            }
        }
        self.retired.retain(|endpoint| !current.contains(endpoint));
        while self.retired.len() > bound {
            let Some(dropped) = self.retired.pop_front() else {
                break;
            };
            self.range.retain(|(k, _)| *k != dropped);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::machine::error::Prop;

    fn node(code: i64, message: &str) -> Thrown {
        Thrown::error(message).with("code", Prop::Json(code.to_string().into()))
    }

    #[test]
    fn caps_slow_spans_and_cooldowns() {
        let mut state = LogState::default();
        let range = LogRange {
            span: 100_000,
            cap: CapReader::Ant,
            ranker: Some(Ranker::Ant),
            learn: true,
        };
        let cap = node(-32005, "query exceeds max block range 50000");
        state.note_failure(100, "a", 100_000, &cap, &range, 0);
        assert_eq!(state.servable(100, "a", 1), 50_000.0);
        // The cap lasts 30 minutes.
        assert_eq!(
            state.servable(100, "a", LOG_RANGE_CAP_TTL_MS),
            f64::INFINITY
        );
        state.note_failure(100, "b", 100_000, &Thrown::rpc_timeout(5000.0), &range, 0);
        assert_eq!(state.servable(100, "b", 29_999), 0.0);
        assert_eq!(state.servable(100, "b", 30_000), f64::INFINITY);
        let slow = node(-32000, "query timeout exceeded");
        state.note_failure(100, "c", 4000, &slow, &range, 0);
        assert_eq!(state.servable(100, "c", 0), 3999.0);
        state.note_answer(100, "c", 4000);
        assert_eq!(state.servable(100, "c", 0), f64::INFINITY);
        let urls = ["a".to_owned(), "b".to_owned(), "c".to_owned()];
        assert_eq!(state.widest(100, &urls[..2], 1), 50_000.0);
        assert_eq!(state.widest(100, &urls[1..2], 1), 0.0);
        // Only what endpoints have answered makes a quorum's span, and a cap
        // named since takes it back.
        assert!(state.quorum_serves(100, &urls, 1.0, 4000));
        assert!(!state.quorum_serves(100, &urls, 2.0, 4000));
        state.note_answer(100, "a", 5000);
        assert!(state.quorum_serves(100, &urls, 2.0, 4000));
        assert!(!state.quorum_serves(100, &urls, 2.0, 4001));
        let lower = node(-32005, "query exceeds max block range 1000");
        assert!(state.note_failure(100, "a", 5000, &lower, &range, 0));
        assert!(!state.quorum_serves(100, &urls, 2.0, 4000));
        assert!(state.quorum_serves(100, &urls, 2.0, 1000));
        state.note_answer(100, "a", 100_000);
        assert!(state.note_failure(100, "a", 100_000, &cap, &range, 0));
        assert_eq!(
            state.quorum_span(100, &["a".into(), "b".into(), "c".into()], 2.0, 1),
            50_000.0
        );
        // The truncation check's own query learns nothing.
        let quiet = LogRange {
            learn: false,
            ..range
        };
        state.note_failure(100, "d", 100_000, &cap, &quiet, 0);
        assert_eq!(state.servable(100, "d", 1), f64::INFINITY);
    }

    #[test]
    fn retired_state_is_bounded() {
        let mut state = LogState::default();
        let range = LogRange {
            span: 10,
            cap: CapReader::Ant,
            ranker: Some(Ranker::Ant),
            learn: true,
        };
        for url in ["a", "b", "c"] {
            state.note_failure(1, url, 10, &Thrown::rpc_timeout(1.0), &range, 0);
        }
        let all: Vec<(u64, String)> = ["a", "b", "c"]
            .iter()
            .map(|u| (1, (*u).to_owned()))
            .collect();
        state.retire(&all, &all[2..], 1);
        // a and b retired; with room for one, a's state goes.
        assert_eq!(state.retired, ["1 b"]);
        assert!(state.range.iter().all(|(k, _)| k != "1 a"));
        // Re-added, b is no longer retired and keeps its state.
        state.retire(&all[2..], &all[1..], 1);
        assert!(state.retired.is_empty());
        assert_eq!(state.servable(1, "b", 0), 0.0);
    }

    #[test]
    fn keeper_keeps_the_most_useful() {
        let mut keeper = Keeper::new(Some(Ranker::Ant));
        keeper.note(&node(-32601, "the method eth_getLogs does not exist"));
        assert!(keeper.error().is_none());
        keeper.note(&Thrown::rpc_timeout(5000.0));
        assert!(keeper.error().is_some() && !keeper.is_final());
        keeper.note(&node(-32005, "query exceeds max block range 50000"));
        assert!(keeper.is_final());
        keeper.note(&Thrown::rpc_timeout(5000.0));
        assert_eq!(keeper.error().and_then(Thrown::code), Some("-32005"));
        // One endpoint's cap is a hint: it ends nothing, and any timeout
        // replaces it.
        let mut capped = Keeper::new(Some(Ranker::Ant));
        capped.note_scan(&node(-32005, "query exceeds max block range 50000"), true);
        assert!(capped.error().is_some() && !capped.is_final());
        capped.note(&Thrown::rpc_timeout(5000.0));
        assert_eq!(capped.error().and_then(Thrown::code), None);
        let mut none = Keeper::new(None);
        none.note(&node(-32005, "query exceeds max block range 50000"));
        assert!(none.error().is_none() && !none.is_final());
    }

    /// One log at each block.
    fn ones(blocks: impl IntoIterator<Item = u64>) -> Vec<(u64, u32)> {
        blocks.into_iter().map(|block| (block, 1)).collect()
    }

    fn misses(logs: &mut LogState, from: u64, to: u64, blocks: &[(u64, u32)], now: Ms) -> bool {
        logs.misses_known_matches(1, "f", from, to, blocks, now)
    }

    /// Known matches (deviation `oversized-quorum`) are exact: an unverified
    /// answer must hold as many logs as were seen at each known block in its
    /// range, and one that does is never refused, however many there are.
    #[test]
    fn known_matches_are_exact() {
        let mut logs = LogState::default();
        let many = ones((0..5_000).map(|n| 3 * n));
        logs.note_known_matches(1, "f", &many, 0);
        // The halved span's complete answer passes; one log short doesn't.
        let half: Vec<(u64, u32)> = many.iter().copied().filter(|(b, _)| *b <= 7_500).collect();
        assert!(!misses(&mut logs, 0, 7_500, &half, 1));
        assert!(misses(&mut logs, 0, 7_500, &half[1..], 1));
        // Blocks between known ones bind nothing.
        assert!(!misses(&mut logs, 1, 2, &[], 1));
        // Other filters and chains aren't bound by them.
        assert!(!logs.misses_known_matches(1, "g", 0, 7_500, &[], 1));
        assert!(!logs.misses_known_matches(2, "f", 0, 7_500, &[], 1));
        // An entry is 96 bytes, and its two lists.
        assert_eq!(std::mem::size_of::<KnownMatches>(), 96);
    }

    /// Counts, not just blocks, and the most any live answer saw: a later
    /// answer with more logs at a known block raises it, whatever came
    /// first, and doesn't make the first one live longer.
    #[test]
    fn known_matches_keep_the_highest_count() {
        let mut logs = LogState::default();
        logs.note_known_matches(1, "f", &[(16, 1), (32, 1)], 0);
        logs.note_known_matches(1, "f", &[(16, 2)], 60_000);
        assert!(misses(&mut logs, 0, 40, &[(16, 1), (32, 1)], 60_001));
        assert!(!misses(&mut logs, 0, 40, &[(16, 2), (32, 1)], 60_001));
        assert!(!misses(&mut logs, 0, 40, &[(16, 3), (32, 1)], 60_001));
        // The first answer's 32 expires on its own clock; the second's 16
        // holds until its own.
        let first_gone = LOG_KNOWN_MATCHES_TTL_MS;
        assert!(!misses(&mut logs, 0, 40, &[(16, 2)], first_gone));
        assert!(misses(&mut logs, 0, 40, &[(16, 1)], first_gone));
    }

    /// Each answer's matches hold 5 minutes after it. A fresh answer that
    /// holds the same logs again protects them again, for 5 minutes after
    /// it; a disjoint answer touches no other's clock.
    #[test]
    fn fresh_evidence_protects_again() {
        let mut logs = LogState::default();
        logs.note_known_matches(1, "f", &[(10, 2)], 0);
        logs.note_known_matches(1, "f", &[(1_000, 1)], LOG_KNOWN_MATCHES_TTL_MS - 1);
        let after = LOG_KNOWN_MATCHES_TTL_MS;
        assert!(!misses(&mut logs, 0, 100, &[(10, 1)], after), "10 expired");
        assert!(misses(&mut logs, 900, 1_100, &[], after), "1,000 holds");
        logs.note_known_matches(1, "f", &[(10, 2)], after + 165_000);
        assert!(misses(&mut logs, 0, 100, &[(10, 1)], after + 165_001));
        assert!(!misses(&mut logs, 0, 100, &[(10, 2)], after + 165_001));
    }

    /// Every check, and every verified read, releases what has expired.
    #[test]
    fn checks_and_verified_reads_sweep_what_has_expired() {
        let mut logs = LogState::default();
        logs.note_known_matches(1, "f", &ones(0..100), 0);
        assert!(!misses(&mut logs, 200, 300, &[], LOG_KNOWN_MATCHES_TTL_MS));
        assert!(logs.known.is_empty());
        assert_eq!(logs.known_blocks, 0);
        logs.note_known_matches(1, "f", &ones(0..100), 0);
        logs.clear_known_matches(1, "g", 0, 1, LOG_KNOWN_MATCHES_TTL_MS);
        assert!(logs.known.is_empty());
        assert_eq!(logs.known_blocks, 0);
    }

    /// A verified answer clears exactly the matches in its range. Eight
    /// interior cuts, then an insertion: nothing cleared comes back, and
    /// emptied answers are dropped with their memory.
    #[test]
    fn clearing_is_exact_and_releases_memory() {
        let mut logs = LogState::default();
        logs.note_known_matches(1, "f", &ones(0..1_000), 0);
        for cut in 1..=8u64 {
            logs.clear_known_matches(1, "f", cut * 100, cut * 100 + 9, 1);
        }
        logs.note_known_matches(1, "f", &ones([95, 1_500]), 1);
        for cut in 1..=8u64 {
            let cleared = ones(cut * 100..=cut * 100 + 9);
            assert!(
                !misses(&mut logs, cut * 100, cut * 100 + 9, &[], 2),
                "{cut}"
            );
            assert!(misses(&mut logs, cut * 100 - 1, cut * 100 + 9, &cleared, 2));
        }
        assert!(misses(&mut logs, 1_500, 1_500, &[], 2));
        assert_eq!(logs.known_blocks, 1_000 - 80 + 2);
        assert!(logs.known[0].blocks.capacity() <= 920);
        assert!(logs.known[0].counts.capacity() <= 920);
        logs.clear_known_matches(1, "f", 0, 2_000, 2);
        assert!(logs.known.is_empty());
        assert_eq!(logs.known_blocks, 0);
    }

    /// The entries' deque has a fixed capacity: it never grows past so many
    /// answers, nor is given back.
    #[test]
    fn the_deque_has_a_fixed_capacity() {
        let mut logs = LogState::default();
        for n in 0..LOG_KNOWN_MATCH_ANSWERS + 500 {
            logs.note_known_matches(1, "f", &[(n as u64, 1)], 0);
            assert_eq!(logs.known.capacity(), LOG_KNOWN_MATCH_ANSWERS, "{n}");
        }
        logs.clear_known_matches(1, "f", 0, u64::MAX, 1);
        assert!(logs.known.is_empty());
        assert_eq!(logs.known.capacity(), LOG_KNOWN_MATCH_ANSWERS);
    }

    /// A match at a final block, at least 64 below Ant's head, has no time
    /// expiry: it holds, however long, until a passing verified answer
    /// covers it. One near the head expires 5 minutes after its answer.
    #[test]
    fn final_matches_are_held_and_near_head_ones_expire() {
        let mut logs = LogState::default();
        logs.note_scan_head(1, 1_000);
        logs.note_known_matches(1, "f", &[(16, 1), (990, 1)], 0);
        let later = 12 * LOG_KNOWN_MATCHES_TTL_MS;
        assert!(misses(&mut logs, 0, 100, &[], later), "16 is held");
        assert!(!misses(&mut logs, 900, 1_000, &[], later), "990 expired");
        assert_eq!(logs.known[0].blocks, [16]);
        assert_eq!(logs.known[0].until, HELD);
        assert_eq!(logs.known_blocks, 1);
        // A passing verified answer covering it clears it.
        logs.clear_known_matches(1, "f", 0, 100, later);
        assert!(logs.known.is_empty());
        // Tags don't move the head; a lower toBlock doesn't either.
        logs.note_scan_head(1, 10);
        assert_eq!(logs.heads[&1], 1_000);
    }

    /// Finality is judged when the core checks: a match recorded near the
    /// head is held once the head has moved 64 past it.
    #[test]
    fn a_near_head_match_is_held_once_the_head_moves_past_it() {
        let mut logs = LogState::default();
        logs.note_scan_head(1, 1_000);
        logs.note_known_matches(1, "f", &[(990, 1)], 0);
        logs.note_scan_head(1, 1_100);
        assert!(misses(
            &mut logs,
            900,
            1_100,
            &[],
            3 * LOG_KNOWN_MATCHES_TTL_MS
        ));
        // Without the head moving, it expires.
        let mut logs = LogState::default();
        logs.note_scan_head(1, 1_000);
        logs.note_known_matches(1, "f", &[(990, 1)], 0);
        assert!(!misses(
            &mut logs,
            900,
            1_000,
            &[],
            LOG_KNOWN_MATCHES_TTL_MS
        ));
        assert!(logs.known.is_empty());
    }

    /// At capacity, protection goes last: expired matches near the head
    /// first, then live answers near the head, oldest first, then the
    /// oldest held answer.
    #[test]
    fn eviction_drops_protection_last() {
        let mut logs = LogState::default();
        let head = 1_000_000;
        logs.note_scan_head(1, head);
        logs.note_known_matches(1, "expired near", &[(head - 10, 1)], 0);
        logs.note_known_matches(1, "held", &[(10, 1)], 0);
        let ttl = LOG_KNOWN_MATCHES_TTL_MS;
        logs.note_known_matches(1, "near", &[(head - 11, 1)], ttl);
        assert_eq!(logs.known.len(), 2, "the expired one near the head is gone");
        assert_eq!(logs.known[0].until, HELD);
        for n in 0..LOG_KNOWN_MATCH_ANSWERS - 2 {
            logs.note_known_matches(1, "final", &[(100 + n as u64, 1)], ttl);
        }
        assert_eq!(logs.known.len(), LOG_KNOWN_MATCH_ANSWERS);
        let filters = |logs: &LogState| -> Vec<[u8; 32]> {
            logs.known.iter().map(|known| known.filter).collect()
        };
        logs.note_known_matches(1, "final", &[(50, 1)], ttl);
        assert!(
            !filters(&logs).contains(&filter_digest("near")),
            "near the head goes first"
        );
        assert!(filters(&logs).contains(&filter_digest("held")));
        logs.note_known_matches(1, "final", &[(51, 1)], ttl);
        assert!(
            !filters(&logs).contains(&filter_digest("held")),
            "then the oldest held"
        );
        assert_eq!(logs.known.len(), LOG_KNOWN_MATCH_ANSWERS);
        assert_eq!(logs.known.capacity(), LOG_KNOWN_MATCH_ANSWERS);
        // Past the block bound too, the same order.
        let mut logs = LogState::default();
        logs.note_scan_head(1, head);
        let half = |from: u64| ones(from..from + (LOG_KNOWN_MATCH_BLOCKS / 2) as u64);
        logs.note_known_matches(1, "held", &half(0), 0);
        logs.note_known_matches(1, "near", &[(head - 5, 1)], 0);
        logs.note_known_matches(1, "more", &half(500_000), 0);
        assert!(!filters(&logs).contains(&filter_digest("near")));
        assert!(filters(&logs).contains(&filter_digest("held")));
        assert!(logs.known_blocks <= LOG_KNOWN_MATCH_BLOCKS);
    }
}
