//! Following held payments until they are final (`intent-tracker.js`; design
//! 0022, "Following a payment").
//!
//! A pass reads each held payment's label ([`crate::labels`]) and ends the
//! payment when it is paid, failed or taken. Between passes: 15 seconds
//! after the start, a minute after each handoff, then every 2 minutes, or
//! every 10 once the newest held payment has seen nothing for an hour and
//! none of them may be out. Nothing held, no pass.
//!
//! No I/O: the caller holds the records ([`Records`]), wakes the tracker
//! when it is due ([`Tracker::due`], [`Tracker::tick`]), makes the reads it
//! asks for ([`Tracker::asks`]) and brings their answers
//! ([`Tracker::answered`]).

use std::collections::{BTreeMap, VecDeque};

use crate::labels::{
    Answer, Bracket, End, Found, Hash, Headers, Label, Next, Read, Reading, Subject,
};
use crate::waiting::{Seen, Unconfirmed};

const SECOND: u64 = 1_000;
const MINUTE: u64 = 60 * SECOND;

/// The first pass: the engine starts with the app, and has other things to
/// do then.
pub const AFTER_START_MS: u64 = 15 * SECOND;
pub const AFTER_HANDOFF_MS: u64 = MINUTE;
pub const FAST_MS: u64 = 2 * MINUTE;
pub const SLOW_MS: u64 = 10 * MINUTE;
/// Since the newest held payment's last write.
pub const SLOW_AFTER_MS: u64 = 60 * MINUTE;
/// How long a payment's label goes unread before it is shown as one that
/// couldn't be confirmed.
pub const UNCONFIRMED_AFTER_MS: u64 = 24 * 60 * MINUTE;
/// Reads out at once.
pub const CONCURRENCY: usize = 4;

/// The time, in milliseconds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Now {
    /// What passes are scheduled by. It only goes forward.
    pub steady: u64,
    /// The records' own, `Date.now()`'s.
    pub wall: u64,
}

/// A held payment, as the records have it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Payment {
    pub id: String,
    pub chain_id: u64,
    pub of: Subject,
    /// When it was last handed to a node, if it was.
    pub handed_over_at: Option<u64>,
    /// A node may have it.
    pub possibly_sent: bool,
    /// Its last write.
    pub updated_at: u64,
    pub bracket: Option<Bracket>,
    /// Since when its label couldn't be read.
    pub unread_since: Option<u64>,
}

/// The records of held payments.
pub trait Records {
    /// Every held payment. None if they can't be read, which isn't
    /// "nothing held": what the tracker knows stays, and it looks again.
    fn held(&mut self) -> Option<Vec<Payment>>;

    /// A held payment. None for any other.
    fn get(&mut self, id: &str) -> Option<Payment>;

    /// Ends `payment` as `end` says, read at the finalized block `block`,
    /// unless it has other transactions by now than the ones `payment` has:
    /// then a replacement may be what was mined.
    fn settle(&mut self, payment: &Payment, end: End, block: u64);

    /// Keeps what a read leaves for the next one.
    fn keep(&mut self, id: &str, bracket: Option<Bracket>, unread_since: Option<u64>);
}

/// A read to make on a chain.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Ask {
    pub id: u64,
    pub chain_id: u64,
    pub read: Read,
}

/// The finalized block where a payment's nonce was seen used.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UsedAt {
    pub block: u64,
    pub hash: Hash,
}

/// A chain's part of a pass: its payments one after another, as they share
/// its verified headers.
struct Chain {
    left: VecDeque<Payment>,
    current: Option<(Payment, Reading)>,
    /// Reads the current payment waits for.
    pending: usize,
    /// The small answers its payments share: the finalized block, and a
    /// sender's nonces.
    shared: BTreeMap<Read, Answer>,
}

#[derive(Default)]
pub struct Tracker {
    due: Option<u64>,
    /// The chains the running pass isn't done with. None between passes.
    pass: Option<BTreeMap<u64, Chain>>,
    seen: BTreeMap<String, Seen>,
    /// Since the start: where a payment's nonce was seen used. It stays so,
    /// as the finalized chain does.
    used: BTreeMap<String, UsedAt>,
    /// What was last shown as unconfirmed.
    shown: BTreeMap<String, Unconfirmed>,
    headers: BTreeMap<u64, Headers>,
    waiting: VecDeque<(u64, Read)>,
    out: BTreeMap<u64, (u64, Read)>,
    asked: u64,
    changed: bool,
}

impl Tracker {
    /// A tracker whose first pass is shortly after `now`.
    pub fn new(now: Now) -> Self {
        Tracker {
            due: Some(now.steady.saturating_add(AFTER_START_MS)),
            ..Tracker::default()
        }
    }

    /// When to call [`Tracker::tick`], by the steady clock.
    pub fn due(&self) -> Option<u64> {
        self.due
    }

    /// Starts the pass that is due, if one is.
    pub fn tick(&mut self, now: Now, records: &mut impl Records) {
        if self.due.is_none_or(|due| due > now.steady) {
            return;
        }
        self.due = None;
        if self.pass.is_some() {
            return;
        }
        let Some(held) = records.held() else {
            self.schedule(now, FAST_MS);
            return;
        };
        let mut chains: BTreeMap<u64, Chain> = BTreeMap::new();
        for payment in held {
            chains
                .entry(payment.chain_id)
                .or_insert_with(|| Chain {
                    left: VecDeque::new(),
                    current: None,
                    pending: 0,
                    shared: BTreeMap::new(),
                })
                .left
                .push_back(payment);
        }
        let ids: Vec<u64> = chains.keys().copied().collect();
        self.pass = Some(chains);
        for id in ids {
            self.go_on(id, now, records);
        }
        self.end_pass(now, records);
    }

    /// The reads to make now.
    pub fn asks(&mut self) -> Vec<Ask> {
        let mut asks = Vec::new();
        while self.out.len() < CONCURRENCY
            && let Some((chain_id, read)) = self.waiting.pop_front()
        {
            self.asked += 1;
            self.out.insert(self.asked, (chain_id, read));
            asks.push(Ask {
                id: self.asked,
                chain_id,
                read,
            });
        }
        asks
    }

    /// A read's answer ([`Read::answer`]; a failed one's is
    /// [`Answer::Unusable`]).
    pub fn answered(&mut self, ask: u64, answer: Answer, now: Now, records: &mut impl Records) {
        let Some((chain_id, read)) = self.out.remove(&ask) else {
            return;
        };
        let Some(chain) = self.pass.as_mut().and_then(|pass| pass.get_mut(&chain_id)) else {
            return;
        };
        if matches!(read, Read::Finalized | Read::Count { .. }) {
            chain.shared.insert(read, answer.clone());
        }
        if let Some((_, reading)) = &mut chain.current {
            reading.answered(read, answer);
        }
        chain.pending = chain.pending.saturating_sub(1);
        if chain.pending == 0 {
            self.go_on(chain_id, now, records);
            self.end_pass(now, records);
        }
    }

    /// The payment `id` was written: committed, handed over, replaced or
    /// ended, but not by the tracker itself. One that comes while a pass
    /// runs is among the held ones at its end, which schedules the next.
    pub fn changed(&mut self, id: &str, now: Now, records: &mut impl Records) {
        let Some(payment) = records.get(id) else {
            if self.pass.is_none()
                && let Some(held) = records.held()
            {
                self.release(&held);
            }
            return;
        };
        let since = payment
            .handed_over_at
            .map(|at| now.wall.saturating_sub(at))
            .filter(|since| *since < AFTER_HANDOFF_MS);
        if let Some(since) = since {
            self.schedule(now, AFTER_HANDOFF_MS - since);
        } else if self.due.is_none() && self.pass.is_none() {
            self.schedule(now, FAST_MS);
        }
    }

    /// Whether a pass changed what is shown of a payment since this was last
    /// asked.
    pub fn take_changed(&mut self) -> bool {
        std::mem::take(&mut self.changed)
    }

    /// What the last pass saw of a held payment.
    pub fn seen(&self, id: &str) -> Option<Seen> {
        self.seen.get(id).copied()
    }

    /// Whether a held payment couldn't be confirmed for a day. It can be
    /// closed by hand once its nonce was seen used.
    pub fn unconfirmed(&self, payment: &Payment, now: Now) -> Option<Unconfirmed> {
        let since = payment.unread_since?;
        (now.wall.saturating_sub(since) >= UNCONFIRMED_AFTER_MS).then(|| Unconfirmed {
            closable: self.used.contains_key(&payment.id),
        })
    }

    /// What closing a held payment by hand rests on. None: it can't be.
    pub fn close_evidence(&self, payment: &Payment, now: Now) -> Option<UsedAt> {
        self.unconfirmed(payment, now)?;
        self.used.get(&payment.id).copied()
    }

    /// How many verified headers are kept of a chain.
    pub fn headers(&self, chain_id: u64) -> usize {
        self.headers.get(&chain_id).map_or(0, Headers::len)
    }

    /// A pass `wait` from now, unless one is due sooner.
    fn schedule(&mut self, now: Now, wait: u64) {
        let at = now.steady.saturating_add(wait);
        self.due = Some(self.due.map_or(at, |due| due.min(at)));
    }

    /// A chain's payments, until one has to wait for reads.
    fn go_on(&mut self, chain_id: u64, now: Now, records: &mut impl Records) {
        loop {
            let Some(chain) = self.pass.as_mut().and_then(|pass| pass.get_mut(&chain_id)) else {
                return;
            };
            let (payment, reading) = match &mut chain.current {
                Some((payment, reading)) => (payment, reading),
                None => {
                    let Some(payment) = chain.left.pop_front() else {
                        if let Some(pass) = &mut self.pass {
                            pass.remove(&chain_id);
                        }
                        return;
                    };
                    let reading = Reading::new(payment.of.clone(), payment.bracket);
                    let (payment, reading) = chain.current.insert((payment, reading));
                    (payment, reading)
                }
            };
            match reading.next(self.headers.entry(chain_id).or_default()) {
                Next::Read(reads) => {
                    for read in reads {
                        if let Some(answer) = chain.shared.get(&read) {
                            reading.answered(read, answer.clone());
                        } else {
                            chain.pending += 1;
                            self.waiting.push_back((chain_id, read));
                        }
                    }
                    if chain.pending > 0 {
                        return;
                    }
                }
                Next::Done(found) => {
                    let payment = payment.clone();
                    chain.current = None;
                    self.conclude(&payment, found, now, records);
                }
            }
        }
    }

    fn conclude(&mut self, payment: &Payment, found: Found, now: Now, records: &mut impl Records) {
        match found.label {
            Label::Held(seen) => {
                self.keep(payment, found, now, records);
                let before = self.seen.insert(payment.id.clone(), seen);
                self.changed |= before != Some(seen);
            }
            Label::Ended { end, block } => {
                records.settle(payment, end, block);
                self.changed = true;
            }
        }
    }

    /// What a read leaves for the next: the bracket, and since when the
    /// label couldn't be read. One whose nonce is verifiably unused isn't
    /// unread, it is unmined, however long that takes.
    fn keep(&mut self, payment: &Payment, found: Found, now: Now, records: &mut impl Records) {
        if let Some(nonce) = found.nonce.filter(|nonce| nonce.used) {
            self.used.entry(payment.id.clone()).or_insert(UsedAt {
                block: nonce.block,
                hash: nonce.hash,
            });
        }
        let unmined = found.nonce.is_some() && !self.used.contains_key(&payment.id);
        let unread_since = if unmined {
            None
        } else {
            payment.unread_since.or(Some(now.wall))
        };
        if found.bracket != payment.bracket || unread_since != payment.unread_since {
            records.keep(&payment.id, found.bracket, unread_since);
        }
    }

    /// Ends the pass, if every chain is done.
    fn end_pass(&mut self, now: Now, records: &mut impl Records) {
        if self.pass.as_ref().is_none_or(|pass| !pass.is_empty()) {
            return;
        }
        self.pass = None;
        let Some(held) = records.held() else {
            self.schedule(now, FAST_MS);
            return;
        };
        self.release(&held);
        let shown: BTreeMap<String, Unconfirmed> = held
            .iter()
            .filter_map(|payment| Some((payment.id.clone(), self.unconfirmed(payment, now)?)))
            .collect();
        self.changed |= shown != self.shown;
        self.shown = shown;

        if let Some(newest) = held.iter().map(|payment| payment.updated_at).max() {
            // One that may be out is read often, so that its bracket stays
            // within what nodes remember.
            let fast = held.iter().any(|payment| payment.possibly_sent)
                || now.wall.saturating_sub(newest) < SLOW_AFTER_MS;
            self.schedule(now, if fast { FAST_MS } else { SLOW_MS });
        }
    }

    /// Drops what is kept of payments that aren't held any more, and the
    /// headers of chains without a held one.
    fn release(&mut self, held: &[Payment]) {
        let is_held = |id: &String| held.iter().any(|payment| payment.id == *id);
        self.seen.retain(|id, _| is_held(id));
        self.used.retain(|id, _| is_held(id));
        self.headers
            .retain(|chain_id, _| held.iter().any(|payment| payment.chain_id == *chain_id));
    }
}
