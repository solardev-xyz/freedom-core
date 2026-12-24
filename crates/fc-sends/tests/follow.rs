//! Replays vectors/sends.json's `labels` and `tracker`, which the
//! reference's own modules answered over a scripted chain (design 0022,
//! SND-2): every read, in its order, and all that follows from it.

#![allow(clippy::unwrap_used, clippy::panic)]

mod chain;

use std::collections::{BTreeMap, VecDeque};
use std::path::PathBuf;

use chain::{Chain, SENDER, hex, listed, named, word};
use fc_evm::{parse_address, parse_bytes};
use fc_sends::labels::{
    Answer, Bracket, End, Hash, Headers, Label, MAX_DEPTH, Next, Read, Reading, Subject,
};
use fc_sends::tracker::{
    AFTER_HANDOFF_MS, AFTER_START_MS, Ask, CONCURRENCY, FAST_MS, Now, Payment, Records, Tracker,
};
use fc_sends::waiting::Seen;
use serde_json::{Map, Value, json};

/// `Date.now()` when a case starts, and a steady clock's time, which has
/// nothing to do with it.
const WALL: u64 = 1_791_892_800_000;
const STEADY: u64 = 5_000;

fn vectors() -> Value {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../vectors/sends.json");
    serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
}

fn hash(value: &Value) -> Hash {
    parse_bytes(value.as_str().unwrap(), "hash")
        .unwrap()
        .try_into()
        .unwrap()
}

fn bracket(value: &Value) -> Option<Bracket> {
    (!value.is_null()).then(|| Bracket {
        number: value["number"].as_u64().unwrap(),
        hash: hash(&value["hash"]),
    })
}

fn subject(value: &Value) -> Subject {
    Subject {
        sender: parse_address(SENDER).unwrap(),
        nonce: value["nonce"].as_u64().unwrap(),
        hashes: value["hashes"]
            .as_array()
            .unwrap()
            .iter()
            .map(hash)
            .collect(),
    }
}

fn seen(seen: Seen) -> &'static str {
    match seen {
        Seen::Included => "included",
        Seen::Absent => "absent",
        Seen::Unknown => "unknown",
        Seen::Unverifiable => "unverifiable",
    }
}

#[test]
fn a_label_rests_on_the_finalized_chain() {
    let vectors = vectors();
    let cases = vectors["labels"].as_array().unwrap();
    assert!(cases.len() > 90);
    for case in cases {
        let mut headers = Headers::default();
        for step in case["steps"].as_array().unwrap() {
            let what = format!("{}: {step}", case["id"]);
            let chain = Chain::new(&step["chain"]);
            let mut reading = Reading::new(subject(step), bracket(&step["bracket"]));
            let mut reads: Vec<Read> = Vec::new();
            let found = loop {
                match reading.next(&mut headers) {
                    Next::Done(found) => break found,
                    Next::Read(asked) => {
                        assert!(!asked.is_empty(), "{what}");
                        for read in asked {
                            reads.push(read);
                            reading.answered(read, chain.answer(&vectors["sources"], &read, 0));
                        }
                    }
                }
            };
            assert_eq!(listed(&reads), step["reads"], "{what}");
            let mut label = match found.label {
                Label::Held(of) => json!({ "label": "held", "seen": seen(of) }),
                Label::Ended { end, block } => {
                    let (label, hash) = match end {
                        End::Paid(hash) => ("paid", json!(hex(&hash))),
                        End::Failed(hash) => ("failed", json!(hex(&hash))),
                        End::Taken => ("taken", Value::Null),
                    };
                    json!({ "label": label, "hash": hash, "block": block })
                }
            };
            label["nonce"] = found.nonce.map_or(Value::Null, |nonce| {
                json!({ "block": nonce.block, "hash": hex(&nonce.hash), "used": nonce.used })
            });
            label["bracket"] = found.bracket.map_or(
                Value::Null,
                |bracket| json!({ "number": bracket.number, "hash": hex(&bracket.hash) }),
            );
            assert_eq!(label, step["found"], "{what}");
            assert_eq!(headers.len(), step["headers"], "{what}");
            assert!(headers.len() as u64 <= MAX_DEPTH + 1, "{what}");
        }
    }
}

/// One transaction uses a nonce. A block that names two, or one without a
/// hash, doesn't say which, and ends nothing.
#[test]
fn a_block_that_contradicts_itself_ends_nothing() {
    let sources = vectors()["sources"].clone();
    let tx = |hash: Value| json!({ "hash": hash, "from": SENDER, "nonce": "0x7" });
    let (own, other) = (json!(word("aa", 1)), json!(word("dd", 1)));
    let label = |transactions: Vec<Value>| {
        let chain = Chain::new(&json!({
            "txs": [{ "hash": other, "nonce": 7, "block": 90 }],
            "patches": { "block": { "set": { "transactions": transactions } } },
        }));
        let of = subject(&json!({ "nonce": 7, "hashes": [own] }));
        let (mut reading, mut headers) = (Reading::new(of, None), Headers::default());
        loop {
            match reading.next(&mut headers) {
                Next::Done(found) => return found.label,
                Next::Read(asked) => {
                    for read in asked {
                        reading.answered(read, chain.answer(&sources, &read, 0));
                    }
                }
            }
        }
    };
    let taken = Label::Ended {
        end: End::Taken,
        block: 100,
    };
    assert_eq!(label(vec![tx(other.clone())]), taken);
    assert_eq!(label(vec![tx(own.clone())]), Label::Held(Seen::Included));
    let unknown = Label::Held(Seen::Unknown);
    for two in [
        [tx(Value::Null), tx(other.clone())],
        [tx(other.clone()), tx(Value::Null)],
        [tx(own.clone()), tx(other.clone())],
        [tx(other.clone()), tx(own.clone())],
        [tx(other.clone()), tx(json!(word("ee", 1)))],
    ] {
        assert_eq!(label(two.to_vec()), unknown, "{two:?}");
    }
    assert_eq!(label(vec![tx(Value::Null)]), unknown);
}

/// The records, as a case has them, and what the tracker writes.
#[derive(Default)]
struct Held {
    payments: BTreeMap<String, Payment>,
    keeps: Vec<String>,
    ends: Vec<String>,
    unreadable: bool,
}

impl Held {
    fn all(&self) -> Vec<Payment> {
        let mut held: Vec<Payment> = self.payments.values().cloned().collect();
        held.sort_by_key(|payment| (payment.chain_id, payment.of.nonce));
        held
    }
}

impl Records for Held {
    fn held(&mut self) -> Option<Vec<Payment>> {
        (!self.unreadable).then(|| self.all())
    }

    fn get(&mut self, id: &str) -> Option<Payment> {
        self.payments.get(id).cloned()
    }

    fn settle(&mut self, payment: &Payment, end: End, block: u64) {
        let id = &payment.id;
        let Some(current) = self.payments.get(id) else {
            return;
        };
        if current.of.hashes != payment.of.hashes {
            self.ends.push(format!("{id} refused"));
            return;
        }
        let how = match end {
            End::Paid(hash) => format!("paid {}", named(&hex(&hash))),
            End::Failed(hash) => format!("failed {}", named(&hex(&hash))),
            End::Taken => "taken".to_owned(),
        };
        self.ends.push(format!("{id} {how} at {block}"));
        self.payments.remove(id);
    }

    fn keep(&mut self, id: &str, bracket: Option<Bracket>, unread_since: Option<u64>) {
        let Some(payment) = self.payments.get_mut(id) else {
            return;
        };
        payment.bracket = bracket;
        payment.unread_since = unread_since;
        let at = bracket.map_or("none".to_owned(), |bracket| named(&hex(&bracket.hash)));
        let since = unread_since.map_or(String::new(), |since| {
            format!(
                ", unread since {}",
                since.cast_signed().wrapping_sub_unsigned(WALL) / 1000
            )
        });
        self.keeps.push(format!("{id}: {at}{since}"));
    }
}

fn payment(value: &Value) -> Payment {
    // From the start, and perhaps before it.
    let time = |member: &str| {
        let at = value[member].as_i64()?;
        Some(WALL.checked_add_signed(at).unwrap())
    };
    Payment {
        id: value["id"].as_str().unwrap().to_owned(),
        chain_id: value["chain_id"].as_u64().unwrap(),
        of: subject(value),
        handed_over_at: time("handed_over_at"),
        possibly_sent: value["possibly_sent"].as_bool().unwrap(),
        updated_at: time("updated_at").unwrap(),
        bracket: bracket(&value["bracket"]),
        unread_since: time("unread_since"),
    }
}

/// A case under way.
struct Days<'a> {
    sources: &'a Value,
    chains: Map<String, Value>,
    held: Held,
    tracker: Tracker,
    during: Vec<&'a Value>,
    clock: u64,
    /// The most reads out at once.
    most: usize,
    reads: BTreeMap<u64, Vec<Read>>,
    /// An event wrote a record, which is a change by itself.
    written: bool,
}

impl Days<'_> {
    fn now(&self) -> Now {
        Now {
            steady: STEADY + self.clock,
            wall: WALL + self.clock,
        }
    }

    fn happens(&mut self, event: &Value) {
        for (chain, spec) in event["chain"].as_object().into_iter().flatten() {
            let of = self.chains[chain].as_object_mut().unwrap();
            of.extend(spec.as_object().unwrap().clone());
        }
        if let Some(id) = event["end"].as_str() {
            self.held.payments.remove(id);
            self.wrote(id);
        }
        if let Some(put) = event.get("put").map(payment) {
            let id = put.id.clone();
            self.held.payments.insert(id.clone(), put);
            self.wrote(&id);
        }
    }

    fn wrote(&mut self, id: &str) {
        self.written = true;
        let now = self.now();
        self.tracker.changed(id, now, &mut self.held);
    }

    /// The pass that is due, its reads answered in the order they were asked.
    fn pass(&mut self) {
        let now = self.now();
        self.tracker.tick(now, &mut self.held);
        let mut out: VecDeque<Ask> = VecDeque::new();
        loop {
            out.extend(self.tracker.asks());
            self.most = self.most.max(out.len());
            let Some(ask) = out.pop_front() else {
                return;
            };
            self.reads.entry(ask.chain_id).or_default().push(ask.read);
            let text = listed(&[ask.read]);
            if let Some(at) = self
                .during
                .iter()
                .position(|event| event["during"] == *text)
            {
                let event = self.during.remove(at);
                self.happens(event);
            }
            let spec = &self.chains[&ask.chain_id.to_string()];
            let answer = Chain::new(spec).answer(self.sources, &ask.read, self.clock);
            self.tracker.answered(ask.id, answer, now, &mut self.held);
        }
    }

    /// What there is to see now, as the reference's list has it.
    fn note(&mut self) -> Value {
        let now = self.now();
        let mut note = Map::new();
        let mut add = |member: &str, value: Value| {
            let empty = value.as_object().is_some_and(Map::is_empty)
                || value.as_array().is_some_and(Vec::is_empty)
                || value == false;
            if !empty {
                note.insert(member.to_owned(), value);
            }
        };
        add("at", json!(self.clock / 1000));
        let reads = std::mem::take(&mut self.reads);
        add(
            "reads",
            reads
                .iter()
                .map(|(chain, reads)| (chain.to_string(), json!(listed(reads))))
                .collect(),
        );
        add("keeps", json!(std::mem::take(&mut self.held.keeps)));
        add("ends", json!(std::mem::take(&mut self.held.ends)));
        let held = self.held.all();
        add(
            "seen",
            held.iter()
                .filter_map(|p| Some((p.id.clone(), json!(seen(self.tracker.seen(&p.id)?)))))
                .collect(),
        );
        let unconfirmed = held.iter().filter_map(|payment| {
            let state = self.tracker.unconfirmed(payment, now)?;
            let evidence = self.tracker.close_evidence(payment, now);
            assert_eq!(evidence.is_some(), state.closable);
            if let Some(used) = evidence {
                // The block a user is shown is one where the nonce is used.
                let chain = Chain::new(&self.chains[&payment.chain_id.to_string()]);
                let block = word("c0", i64::try_from(used.block).unwrap());
                assert_eq!(hex(&used.hash), block, "{}", payment.id);
                let at = json!([SENDER, { "blockHash": block, "requireCanonical": true }]);
                let count = match chain.result("eth_getTransactionCount", &at, self.clock) {
                    Some(Some(count)) => count.as_str().unwrap().to_owned(),
                    // Deeper than the nodes' memory by now.
                    _ => format!("{:#x}", payment.of.nonce + 1),
                };
                let count = u64::from_str_radix(&count[2..], 16).unwrap();
                assert!(count > payment.of.nonce, "{}", payment.id);
            }
            let text = if state.closable {
                "closable"
            } else {
                "not closable"
            };
            Some((payment.id.clone(), json!(text)))
        });
        add("unconfirmed", unconfirmed.collect());
        let headers = self.chains.keys().map(|chain| {
            let count = self.tracker.headers(chain.parse().unwrap());
            (chain.clone(), json!(count))
        });
        add(
            "headers",
            headers.filter(|(_, count)| *count != 0).collect(),
        );
        let changed = self.tracker.take_changed() | std::mem::take(&mut self.written);
        add("changed", json!(changed));
        let next = self.tracker.due().map(|due| (due - STEADY) / 1000);
        add("next", json!(next));
        Value::Object(note)
    }
}

#[test]
fn held_payments_are_followed_for_days() {
    let vectors = vectors();
    let cases = vectors["tracker"].as_array().unwrap();
    assert!(cases.len() >= 15);
    let mut most = 0;
    for case in cases {
        let events = case["events"].as_array().unwrap();
        let (during, timed): (Vec<&Value>, Vec<&Value>) =
            events.iter().partition(|event| event["during"].is_string());
        let mut timed: VecDeque<&Value> = timed.into();
        let mut days = Days {
            sources: &vectors["sources"],
            chains: case["chains"].as_object().unwrap().clone(),
            held: Held::default(),
            tracker: Tracker::new(Now {
                steady: STEADY,
                wall: WALL,
            }),
            during,
            clock: 0,
            most: 0,
            reads: BTreeMap::new(),
            written: false,
        };
        for value in case["payments"].as_array().unwrap() {
            let payment = payment(value);
            days.held.payments.insert(payment.id.clone(), payment);
        }
        let mut log = case["log"].as_array().unwrap().iter();
        let mut check = |days: &mut Days<'_>| {
            assert_eq!(days.note(), *log.next().unwrap(), "{}", case["id"]);
        };
        check(&mut days);
        loop {
            let event = timed.front().map(|event| event["at"].as_u64().unwrap());
            let due = days.tracker.due().map(|due| due - STEADY);
            let Some(next) = event.into_iter().chain(due).min() else {
                break;
            };
            if next > case["until"].as_u64().unwrap() {
                break;
            }
            days.clock = next;
            if event == Some(next) {
                days.happens(timed.pop_front().unwrap());
            } else {
                days.pass();
            }
            check(&mut days);
        }
        assert!(log.next().is_none(), "{}", case["id"]);
        assert!(days.during.is_empty() && timed.is_empty(), "{}", case["id"]);
        most = most.max(days.most);
    }
    assert_eq!(most, CONCURRENCY);
}

/// One payment, handed over at `at`, and its tracker's first pass begun.
fn begun(at: u64) -> (Held, Tracker, Vec<Ask>, Now) {
    let mut held = Held::default();
    let one = json!({ "id": "a", "chain_id": 100, "nonce": 7, "hashes": [chain::word("aa", 1)],
        "handed_over_at": null, "possibly_sent": true, "updated_at": 0, "bracket": null, "unread_since": null });
    let mut one = payment(&one);
    one.handed_over_at = Some(at);
    held.payments.insert("a".to_owned(), one);
    let start = Now {
        steady: STEADY,
        wall: WALL,
    };
    let mut tracker = Tracker::new(start);
    let now = Now {
        steady: STEADY + AFTER_START_MS,
        wall: WALL + AFTER_START_MS,
    };
    tracker.tick(now, &mut held);
    let asks = tracker.asks();
    assert_eq!(asks.len(), 1);
    (held, tracker, asks, now)
}

/// A pass whose reads take their time isn't joined by a second one.
#[test]
fn one_pass_at_a_time() {
    let (mut held, mut tracker, asks, now) = begun(WALL);
    tracker.changed("a", now, &mut held);
    let later = Now {
        steady: STEADY + AFTER_HANDOFF_MS,
        wall: WALL + AFTER_HANDOFF_MS,
    };
    assert_eq!(tracker.due(), Some(later.steady));
    tracker.tick(later, &mut held);
    assert!(tracker.asks().is_empty());
    assert_eq!(tracker.due(), None);
    // Its end schedules the next, from when it ended.
    tracker.answered(asks[0].id, Answer::Unusable, later, &mut held);
    assert_eq!(tracker.due(), Some(later.steady + FAST_MS));
    assert_eq!(tracker.seen("a"), Some(Seen::Unknown));
    // An answer to nothing changes nothing.
    tracker.answered(asks[0].id, Answer::Count(1), later, &mut held);
    assert_eq!(tracker.due(), Some(later.steady + FAST_MS));
}

/// Records that can't be read for a while aren't records without a payment
/// (the reference's #697).
#[test]
fn an_unreadable_list_is_looked_at_again() {
    let (mut held, mut tracker, asks, now) = begun(WALL);
    held.unreadable = true;
    tracker.answered(asks[0].id, Answer::Unusable, now, &mut held);
    assert_eq!(tracker.seen("a"), Some(Seen::Unknown));
    assert_eq!(tracker.due(), Some(now.steady + FAST_MS));
    let later = Now {
        steady: now.steady + FAST_MS,
        wall: now.wall + FAST_MS,
    };
    tracker.tick(later, &mut held);
    assert!(tracker.asks().is_empty());
    assert_eq!(tracker.due(), Some(later.steady + FAST_MS));
    held.unreadable = false;
    let later = Now {
        steady: later.steady + FAST_MS,
        wall: later.wall + FAST_MS,
    };
    tracker.tick(later, &mut held);
    assert_eq!(tracker.asks().len(), 1);
}

/// A phone's clock may be set back. The passes go on.
#[test]
fn a_clock_set_back_stops_nothing() {
    const DAY_MS: u64 = 86_400_000;
    let (mut held, mut tracker, asks, now) = begun(WALL + 2 * DAY_MS);
    tracker.changed("a", now, &mut held);
    assert_eq!(tracker.due(), Some(now.steady + AFTER_HANDOFF_MS));
    tracker.answered(asks[0].id, Answer::Unusable, now, &mut held);
    let mut payment = held.get("a").unwrap();
    payment.unread_since = Some(WALL + 2 * DAY_MS);
    assert_eq!(tracker.unconfirmed(&payment, now), None);
}
