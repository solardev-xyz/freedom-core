//! Replays `vectors/naming-replay.json` through the session machine
//! (design 0004, Replay): the driver plays main, answering each request
//! with the answer the reference's matching exchange got.

use std::collections::BTreeMap;

use fc_naming::jsjson::{self, JsValue};
use fc_naming::session::bounds::Bounds;
use fc_naming::session::ens::{Answer, Config, Direct, Request, Verified, VerifiedOp};
use fc_naming::session::exec::{Effect, Fired};
use fc_naming::session::machine::{Emitted, Machine, Reply};
use fc_naming::session::random::Mulberry32;
use fc_naming::session::rpc::Transport;

fn vectors() -> JsValue {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../vectors/naming-replay.json"
    );
    let text = std::fs::read_to_string(path).unwrap_or_default();
    jsjson::parse(&text).unwrap_or(JsValue::Null)
}

fn host_of(url: &str) -> String {
    url::Url::parse(url).map_or_else(
        |_| url.to_owned(),
        |u| match u.port() {
            Some(port) => format!("{}:{port}", u.host_str().unwrap_or("")),
            None => u.host_str().unwrap_or("").to_owned(),
        },
    )
}

fn num(value: Option<&JsValue>) -> u64 {
    match value {
        #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
        Some(JsValue::Number(n)) => *n as u64,
        _ => 0,
    }
}

fn str_of(value: Option<&JsValue>) -> &str {
    value.and_then(JsValue::as_str).unwrap_or("")
}

/// `resolutionPolicy(network)`, as main computes the order it sends (design
/// 0004, Configuration): the known methods once each, in order, or with none,
/// the legacy one from `primary`. Colibri is no name-resolution method (main's
/// #1076): an order skips it, and a Colibri primary takes Myotis, then the
/// quorum.
fn resolution_policy(verification: &JsValue) -> (Vec<String>, bool) {
    const METHODS: [&str; 3] = ["myotis", "quorum", "direct"];
    let mut order: Vec<String> = Vec::new();
    for method in verification
        .get("order")
        .and_then(JsValue::as_array)
        .unwrap_or(&[])
        .iter()
        .filter_map(JsValue::as_str)
    {
        if METHODS.contains(&method) && !order.iter().any(|m| m == method) {
            order.push(method.to_owned());
        }
    }
    if !order.is_empty() {
        let prefer = verification.get("preferVerified") == Some(&JsValue::Bool(true));
        return (order, prefer);
    }
    let primary = match verification.get("primary").and_then(JsValue::as_str) {
        Some("direct") => "direct",
        _ => "quorum",
    };
    let mut legacy = vec!["myotis".to_owned(), primary.to_owned()];
    if primary != "quorum" {
        legacy.push("quorum".to_owned());
    }
    (legacy, false)
}

/// The configuration main would send for a scenario's world.
fn config(world: &JsValue, system: &str) -> Config {
    let endpoints: Vec<String> = world
        .get("endpoints")
        .and_then(JsValue::as_array)
        .unwrap_or(&[])
        .iter()
        .filter_map(|e| e.as_str().map(str::to_owned))
        .collect();
    let network = world.get("network").cloned().unwrap_or(JsValue::Null);
    let verification = network
        .get("verification")
        .cloned()
        .unwrap_or(JsValue::Null);
    let (order, prefer_verified) = resolution_policy(&verification);
    // `getDirectRpcCandidate(1)`.
    let direct = endpoints.first().map(|url| {
        let sources = world
            .get("sources")
            .and_then(JsValue::as_array)
            .unwrap_or(&[]);
        let source = sources.iter().find(|src| {
            !src.get("keyed").is_some_and(JsValue::truthy)
                && src
                    .get("coverage")
                    .and_then(|c| c.get("1"))
                    .and_then(JsValue::as_str)
                    == Some(url)
        });
        let meta = source.and_then(|src| {
            let id = src.get("id");
            world
                .get("sourceList")
                .and_then(JsValue::as_array)
                .unwrap_or(&[])
                .iter()
                .find(|m| m.get("id") == id)
        });
        let user_configured = meta.is_some_and(|m| {
            !m.get("builtin").is_some_and(JsValue::truthy)
                && !m.get("removed").is_some_and(JsValue::truthy)
                && !m.get("keyed").is_some_and(JsValue::truthy)
        });
        Direct {
            endpoint: url.clone(),
            user_configured,
        }
    });
    let colibri = world.get("colibri").cloned().unwrap_or(JsValue::Null);
    let prover = colibri.get("prover").and_then(JsValue::as_str).map(|url| {
        (
            url.to_owned(),
            network.get("zkProof") != Some(&JsValue::Bool(false)),
        )
    });
    let (rpc, tezos) = if system == "tezos" {
        (Vec::new(), endpoints)
    } else {
        (endpoints, Vec::new())
    };
    Config {
        rpc,
        // The naming vectors list each provider once.
        providers: Default::default(),
        tezos,
        direct,
        order,
        prefer_verified,
        quorum: network.get("quorum").cloned().unwrap_or(JsValue::Null),
        myotis_enabled: world.get("myotis").and_then(|m| m.get("enabled"))
            == Some(&JsValue::Bool(true)),
        myotis_timeout_ms: None,
        prover,
        bounds: bounds(world),
    }
}

/// Design 0004's bounds, with the ones a deviation vector lowers
/// (`world.bounds`).
fn bounds(world: &JsValue) -> Bounds {
    let mut bounds = Bounds::default();
    let lowered = world.get("bounds");
    let get = |key: &str| {
        lowered
            .and_then(|b| b.get(key))
            .map(|v| usize::try_from(num(Some(v))).unwrap_or(usize::MAX))
    };
    if let Some(n) = get("ccipUrls") {
        bounds.ccip_urls = n;
    }
    if let Some(n) = get("answerBytes") {
        bounds.answer_bytes = n;
    }
    if let Some(n) = get("replyHex") {
        bounds.reply_hex = n;
    }
    if let Some(n) = get("prefetches") {
        bounds.prefetches = n;
    }
    if let Some(n) = get("messageBytes") {
        bounds.message_bytes = n;
    }
    if let Some(n) = get("replyBytes") {
        bounds.reply_bytes = n;
    }
    if let Some(n) = get("cacheBytes") {
        bounds.cache_bytes = n;
    }
    if let Some(n) = get("decodeBytes") {
        bounds.decode_bytes = n;
    }
    if let Some(n) = get("answerChargeBytes") {
        bounds.answer_charge_bytes = n;
    }
    if let Some(n) = get("sessions") {
        bounds.sessions = n;
    }
    if let Some(n) = get("callers") {
        bounds.callers = n;
    }
    if let Some(n) = get("callersPerSession") {
        bounds.callers_per_session = n;
    }
    if let Some(n) = get("retiredEndpoints") {
        bounds.retired_endpoints = n;
    }
    if let Some(n) = get("deadlineMs") {
        bounds.deadline_ms = n as u64;
    }
    if let Some(n) = get("sessionBytes") {
        bounds.session_bytes = n;
    }
    bounds
}

/// Endpoint references back to what main publishes: Tezos' `trust.agreed`
/// as URLs, everything else as hosts; `undefined` as the vectors' marker.
fn publish(value: &JsValue, system: &str) -> JsValue {
    let marked = substitute(value);
    if system != "tezos" {
        return marked;
    }
    let agreed = value.get("trust").and_then(|t| t.get("agreed")).cloned();
    let JsValue::Object(members) = &marked else {
        return marked;
    };
    let urls = |refs: &[JsValue]| {
        JsValue::Array(
            refs.iter()
                .map(|r| r.get("ref").cloned().unwrap_or(JsValue::Null))
                .collect(),
        )
    };
    JsValue::Object(
        members
            .iter()
            .map(|(k, v)| match (k.as_str(), v, &agreed) {
                ("trust", JsValue::Object(trust), Some(JsValue::Array(refs))) => (
                    k.clone(),
                    JsValue::Object(
                        trust
                            .iter()
                            .map(|(tk, tv)| {
                                if tk == "agreed" {
                                    (tk.clone(), urls(refs))
                                } else {
                                    (tk.clone(), tv.clone())
                                }
                            })
                            .collect(),
                    ),
                ),
                _ => (k.clone(), v.clone()),
            })
            .collect(),
    )
}

/// Endpoint references back to hosts, as main substitutes them.
fn substitute(value: &JsValue) -> JsValue {
    match value {
        JsValue::Object(members) => {
            if let [(key, JsValue::String(url))] = members.as_slice()
                && key == "ref"
            {
                return JsValue::string(host_of(url));
            }
            JsValue::Object(
                members
                    .iter()
                    .map(|(k, v)| (k.clone(), substitute(v)))
                    .collect(),
            )
        }
        JsValue::Array(items) => JsValue::Array(items.iter().map(substitute).collect()),
        JsValue::Undefined => JsValue::Object(vec![("$undefined".into(), JsValue::Bool(true))]),
        other => other.clone(),
    }
}

/// Deviation `error-text`: where the reference's value is an ethers
/// composed message (it ends in ethers' version marker), the core's text is
/// its own; the field must still be present. Every other value must match.
fn same(got: &JsValue, want: &JsValue) -> bool {
    match (got, want) {
        (JsValue::Object(g), JsValue::Object(w)) => {
            g.len() == w.len()
                && g.iter().zip(w).all(|((gk, gv), (wk, wv))| {
                    gk == wk
                        // Deviation `error-text`: where the reference shows an
                        // ethers composed message, the core shows its short
                        // message, sanitized.
                        && (if gk == "error"
                            && let Some(text) = wv.as_str().filter(|t| t.contains("version=6."))
                        {
                            gv.as_str() == Some(
                                fc_naming::ethers::sanitize(fc_naming::ethers::short_of(text)).as_str(),
                            )
                        } else {
                            same(gv, wv)
                        })
                })
        }
        (JsValue::Array(g), JsValue::Array(w)) => {
            g.len() == w.len() && g.iter().zip(w).all(|(a, b)| same(a, b))
        }
        _ => got == want,
    }
}

struct Exchange {
    entry: JsValue,
    used: bool,
    /// The core's request this exchange answers.
    request: Option<u64>,
    /// When the core cancelled it, before its answer.
    cancelled: Option<u64>,
    /// Whether its answer reached the core.
    delivered: bool,
}

const STALL_MS: u64 = 10;

/// What a driver token stands for when it fires.
enum Token {
    /// ethers' stall is over: the world sees request `id` (exchange index).
    Stall(u64, usize),
    /// The world answers request `id`.
    Deliver(u64, Answer),
    /// A scripted Myotis availability transition.
    Availability(bool),
}

/// The driver: main, played from the recorded exchanges.
struct Driver {
    exchanges: Vec<Exchange>,
    tokens: BTreeMap<u64, Token>,
    next_token: u64,
    mismatches: Vec<String>,
}

impl Driver {
    fn token(&mut self, machine: &Machine, at: u64, token: Token) {
        let id = self.next_token;
        self.next_token += 1;
        self.tokens.insert(id, token);
        machine.schedule(at, id);
    }

    /// Runs the machine until `until`, or until every caller in `waiting`
    /// has replied.
    fn drive(
        &mut self,
        machine: &mut Machine,
        until: u64,
        mut waiting: Option<(&[u64], &mut Vec<Reply>)>,
    ) {
        loop {
            machine.poll();
            let replies = machine.take_replies();
            if let Some((_, collected)) = waiting.as_mut() {
                collected.extend(replies);
            }
            for Emitted { effect, .. } in machine.take_effects() {
                if let Effect::Cancel { id, at } = effect {
                    if let Some(exchange) =
                        self.exchanges.iter_mut().find(|e| e.request == Some(id))
                        && !exchange.delivered
                    {
                        exchange.cancelled = Some(at);
                    }
                    continue;
                }
                if let Effect::Request {
                    id, at, request, ..
                } = effect
                {
                    let Some(index) = self.match_exchange(&request, at) else {
                        self.mismatches
                            .push(format!("unmatched request at {at}: {request:?}"));
                        continue;
                    };
                    self.exchanges[index].used = true;
                    self.exchanges[index].request = Some(id);
                    if matches!(request, Request::Rpc { .. }) {
                        // ethers' stall: the world sees the request 10 ms later.
                        self.token(machine, at + STALL_MS, Token::Stall(id, index));
                    } else {
                        self.schedule_answer(machine, index, id);
                    }
                }
            }
            if let Some((callers, collected)) = waiting.as_ref()
                && callers
                    .iter()
                    .all(|c| collected.iter().any(|r| r.caller == *c))
            {
                return;
            }
            match machine.fire_next(until) {
                None => return,
                Some(Fired::Timer) => {}
                Some(Fired::External(token)) => match self.tokens.remove(&token) {
                    Some(Token::Stall(id, index)) => self.schedule_answer(machine, index, id),
                    Some(Token::Deliver(id, answer)) => {
                        if let Some(exchange) =
                            self.exchanges.iter_mut().find(|e| e.request == Some(id))
                            && exchange.cancelled.is_none()
                        {
                            exchange.delivered = true;
                        }
                        machine.complete(id, answer);
                    }
                    Some(Token::Availability(ready)) => machine.availability(ready),
                    None => {}
                },
            }
        }
    }

    /// Main's `FetchRequest` loop (design 0004, Replay): one `shell.rpc`
    /// consumes its exchange's redirects (301, 302, 307, 308: to the
    /// location's host, at once) and 429 retries (to the same host, after
    /// the back-off), and its answer is the last one's.
    fn final_exchange(&mut self, index: usize) -> usize {
        let mut current = index;
        loop {
            let e = self.exchanges[current].entry.clone();
            if str_of(e.get("kind")) != "rpc" {
                return current;
            }
            let answer = e.get("answer");
            let status = num(answer.and_then(|a| a.get("status")));
            let host = match status {
                301 | 302 | 307 | 308 => host_of(str_of(answer.and_then(|a| a.get("location")))),
                429 => str_of(e.get("host")).to_owned(),
                _ => return current,
            };
            let end = num(e.get("end"));
            // Only this FetchRequest's own exchanges: chains can meet at one
            // host (vectors record each chain's identity).
            let next = self.exchanges.iter().position(|x| {
                let n = &x.entry;
                !x.used
                    && str_of(n.get("kind")) == "rpc"
                    && n.get("chain") == e.get("chain")
                    && str_of(n.get("host")) == host
                    && n.get("method") == e.get("method")
                    && n.get("params") == e.get("params")
                    && num(n.get("t")) >= end
            });
            match next {
                Some(next) => {
                    self.exchanges[next].used = true;
                    current = next;
                }
                // ethers' last attempt: its answer stands.
                None => return current,
            }
        }
    }

    fn schedule_answer(&mut self, machine: &Machine, index: usize, id: u64) {
        let index = self.final_exchange(index);
        let entry = self.exchanges[index].entry.clone();
        let Some(answer) = entry.get("answer") else {
            return;
        };
        let status = u16::try_from(num(answer.get("status"))).unwrap_or(0);
        let body = str_of(answer.get("body")).as_bytes().to_vec();
        let answer = match str_of(entry.get("kind")) {
            "rpc" => Answer::Rpc { status, body },
            "gateway" if answer.get("redirect").is_some() => Answer::Failed(Transport::Refused),
            "gateway" => Answer::Gateway { status, body },
            "tezos" => Answer::Tezos { status, body },
            // Main's `{}`: the prefetch ended (finished, failed or timed out).
            "prefetch" => Answer::Done,
            "verified-op" => Answer::Verified(if let Some(result) = answer.get("result") {
                Verified::Result(result.clone())
            } else if let Some(revert) = answer.get("revert") {
                proven_revert(revert)
            } else {
                Verified::Failure(str_of(answer.get("failure")).to_owned())
            }),
            // One call of a record operation, as main answers it now: its
            // result, the revert it proves (`invalid_argument` where that
            // has no byte form), or a failure.
            "verified" => Answer::Verified(if let Some(data) = answer.get("data") {
                Verified::Result(JsValue::Object(vec![("resultHex".into(), data.clone())]))
            } else if let Some(revert) = answer.get("revert") {
                proven_revert(revert)
            } else {
                Verified::Failure("error".into())
            }),
            _ => return,
        };
        self.token(machine, num(entry.get("end")), Token::Deliver(id, answer));
    }

    fn match_exchange(&self, request: &Request, at: u64) -> Option<usize> {
        // Inside a record operation, one after the other.
        let next = |exchange: &Exchange| {
            let within = exchange.entry.get("within");
            within.is_none()
                || self
                    .exchanges
                    .iter()
                    .find(|e| !e.used && e.entry.get("within") == within)
                    .is_some_and(|first| std::ptr::eq(first, exchange))
        };
        self.exchanges.iter().position(|exchange| {
            if exchange.used || !next(exchange) {
                return false;
            }
            let e = &exchange.entry;
            let kind = str_of(e.get("kind"));
            match request {
                Request::Rpc { endpoint, body } => {
                    let Ok(sent) = jsjson::parse(body) else {
                        return false;
                    };
                    kind == "rpc"
                        && str_of(e.get("host")) == host_of(endpoint)
                        && num(e.get("t")) == at + STALL_MS
                        && e.get("method") == sent.get("method")
                        && e.get("params") == sent.get("params")
                }
                // The method follows the body: a template without {data}
                // POSTs { sender, data }.
                Request::Gateway { url, body } => {
                    kind == "gateway"
                        && str_of(e.get("url")) == url
                        && str_of(e.get("method")) == if body.is_some() { "POST" } else { "GET" }
                        && e.get("body").and_then(JsValue::as_str) == body.as_deref()
                        && num(e.get("t")) == at
                }
                Request::Prefetch { uri } => {
                    kind == "prefetch" && str_of(e.get("uri")) == uri && num(e.get("t")) == at
                }
                Request::Verified(op) => num(e.get("t")) == at && verified_matches(op, e),
                Request::Tezos {
                    endpoint,
                    post,
                    path,
                    body,
                } => {
                    kind == "tezos"
                        && str_of(e.get("host")) == host_of(endpoint)
                        && str_of(e.get("method")) == if *post { "POST" } else { "GET" }
                        && str_of(e.get("path")) == path
                        && e.get("body").and_then(JsValue::as_str) == body.as_deref()
                        && num(e.get("t")) == at
                }
            }
        })
    }
}

/// A revert as main sends it: its bytes, or `invalid_argument` where it has
/// no byte form.
fn proven_revert(revert: &JsValue) -> Verified {
    match fc_naming::session::rpc::hex_string(str_of(Some(revert))) {
        Some(revert) => Verified::Revert(revert),
        None => Verified::Failure("invalid_argument".into()),
    }
}

/// A Myotis call against a recorded one: an operation of its own (a
/// NameNFT call), or one of the calls inside a record operation.
fn verified_matches(op: &VerifiedOp, e: &JsValue) -> bool {
    let VerifiedOp::MyotisCall { to, data } = op;
    let params = e.get("params");
    let call = match str_of(e.get("kind")) {
        "verified-op" if str_of(e.get("op")) == "call" => params,
        "verified" => match params.and_then(JsValue::as_array) {
            Some([call, block])
                if block.as_str() == Some("latest") && str_of(e.get("method")) == "eth_call" =>
            {
                Some(call)
            }
            _ => None,
        },
        _ => None,
    };
    let is = |key: &str, bytes: &[u8]| {
        call.and_then(|c| c.get(key))
            .and_then(JsValue::as_str)
            .is_some_and(|v| v.eq_ignore_ascii_case(&fc_naming::session::rpc::hex(bytes)))
    };
    str_of(e.get("host")) == "myotis" && is("to", to) && is("data", data)
}

/// What main sees of a recorded run. The reference ran an ENS lookup
/// through Myotis as one operation, which the vectors keep beside what
/// happened inside it: its calls and its gateway requests. The core makes
/// those itself (design 0004, Verified operations), so they stand in for the
/// operation. A NameNFT call was one call in the reference too. The
/// reference's main reported its revert as a failure; the revert is in the
/// call inside it.
fn main_sees(io: &[JsValue]) -> Vec<JsValue> {
    let record =
        |e: &JsValue| str_of(e.get("kind")) == "verified-op" && str_of(e.get("op")) == "record";
    let records: Vec<u64> = io
        .iter()
        .filter(|e| record(e))
        .map(|e| num(e.get("id")))
        .collect();
    io.iter()
        .filter(|e| match e.get("within") {
            Some(within) => records.contains(&num(Some(within))),
            None => !record(e),
        })
        .filter(|e| {
            matches!(
                str_of(e.get("kind")),
                "rpc" | "gateway" | "prefetch" | "verified-op" | "verified" | "tezos"
            )
        })
        .map(|e| match str_of(e.get("kind")) {
            "verified-op" => with_its_revert(e, io),
            _ => e.clone(),
        })
        .collect()
}

/// A NameNFT call, answered with the revert its one raw call recorded. One
/// that crossed a change of Myotis' availability stays `lifecycle`: the
/// manager checks that before it looks at the answer.
#[allow(clippy::panic, clippy::unwrap_used)]
fn with_its_revert(op: &JsValue, io: &[JsValue]) -> JsValue {
    let inside: Vec<&JsValue> = io
        .iter()
        .filter(|e| e.get("within").is_some() && e.get("within") == op.get("id"))
        .collect();
    let [raw] = inside.as_slice() else {
        panic!("a NameNFT call is one raw call: {}", op.stringify());
    };
    for key in ["host", "t", "end", "outcome"] {
        assert_eq!(raw.get(key), op.get(key), "{key} of {}", op.stringify());
    }
    let call = raw.get("params").and_then(JsValue::as_array).unwrap();
    assert_eq!(call.first(), op.get("params"), "{}", op.stringify());
    let Some(revert) = raw.get("answer").and_then(|a| a.get("revert")) else {
        return op.clone();
    };
    let failure = op.get("answer").and_then(|a| a.get("failure"));
    match failure.and_then(JsValue::as_str) {
        Some("error") => {}
        Some("lifecycle") => return op.clone(),
        other => panic!("a revert that is {other:?}: {}", op.stringify()),
    }
    let JsValue::Object(members) = op else {
        panic!("not an entry: {}", op.stringify());
    };
    let with = members.iter().map(|(key, value)| {
        let revert = || JsValue::Object(vec![("revert".into(), revert.clone())]);
        let value = if key == "answer" {
            revert()
        } else {
            value.clone()
        };
        (key.clone(), value)
    });
    JsValue::Object(with.collect())
}

#[test]
fn a_namenft_call_is_answered_with_its_revert() {
    let io = |failure: &str| {
        let text = format!(
            r#"[{{"id":0,"t":0,"kind":"verified-op","host":"myotis","op":"call","params":{{"to":"0x01","data":"0x02"}},"end":10,"outcome":"answered","answer":{{"failure":"{failure}"}}}},
                {{"id":1,"t":0,"kind":"verified","host":"myotis","method":"eth_call","params":[{{"to":"0x01","data":"0x02"}},"latest"],"within":0,"end":10,"outcome":"answered","answer":{{"revert":"0x12"}}}}]"#
        );
        jsjson::parse(&text).unwrap()
    };
    for (failure, want) in [
        ("error", r#"{"revert":"0x12"}"#),
        ("lifecycle", r#"{"failure":"lifecycle"}"#),
    ] {
        let seen = main_sees(io(failure).as_array().unwrap());
        assert_eq!(seen.len(), 1);
        assert_eq!(seen[0].get("answer").unwrap().stringify(), want);
    }
}

fn replay(scenario: &JsValue) -> Result<Vec<String>, String> {
    let id = str_of(scenario.get("id"));
    let mut world = scenario.get("world").cloned().unwrap_or(JsValue::Null);
    #[allow(clippy::cast_possible_truncation)]
    let seed = num(scenario.get("seed")) as u32;
    let system = str_of(scenario.get("system"));
    let mut machine = Machine::new(0, config(&world, system), Box::new(Mulberry32::new(seed)));
    // The harness's epoch: Date.now() at virtual time 0.
    machine.set_wall_clock(1_760_000_000_000.0);
    machine.set_myotis_ready(
        world.get("myotis").and_then(|m| m.get("ready")) == Some(&JsValue::Bool(true)),
    );
    let io = scenario
        .get("io")
        .and_then(JsValue::as_array)
        .unwrap_or(&[]);
    let exchanges = main_sees(io)
        .into_iter()
        .map(|entry| Exchange {
            entry,
            used: false,
            request: None,
            cancelled: None,
            delivered: false,
        })
        .collect();
    let mut driver = Driver {
        exchanges,
        tokens: BTreeMap::new(),
        next_token: 1,
        mismatches: Vec::new(),
    };

    for (index, step) in scenario
        .get("steps")
        .and_then(JsValue::as_array)
        .unwrap_or(&[])
        .iter()
        .enumerate()
    {
        // Time passes before the step, with everything due on the way.
        let until = machine.now() + num(step.get("after"));
        driver.drive(&mut machine, until, None);
        // A changed world is main's new configuration snapshot, sent before
        // the step's lookups (`Object.assign` of its top-level keys).
        if let (Some(JsValue::Object(changes)), JsValue::Object(members)) =
            (step.get("world"), &world)
        {
            let mut members = members.clone();
            for (key, value) in changes {
                match members.iter_mut().find(|(k, _)| k == key) {
                    Some(member) => member.1 = value.clone(),
                    None => members.push((key.clone(), value.clone())),
                }
            }
            world = JsValue::Object(members);
            machine.configure(config(&world, system), false);
        }
        let start = machine.now();
        for event in step
            .get("events")
            .and_then(JsValue::as_array)
            .unwrap_or(&[])
        {
            let ready =
                event.get("myotis").and_then(|m| m.get("ready")) == Some(&JsValue::Bool(true));
            driver.token(
                &machine,
                start + num(event.get("at")),
                Token::Availability(ready),
            );
        }
        let calls: Vec<JsValue> = match step.get("calls").and_then(JsValue::as_array) {
            Some(calls) => calls.to_vec(),
            None => vec![step.get("call").cloned().unwrap_or(JsValue::Null)],
        };
        // Calls start at their `at` into the step (in that order), the
        // clock running to each with every reply kept.
        let mut order: Vec<usize> = (0..calls.len()).collect();
        order.sort_by_key(|&i| num(calls[i].get("at")));
        let mut callers = vec![u64::MAX - 1; calls.len()];
        let mut immediate = Vec::new();
        for i in order {
            let call = &calls[i];
            let at = start + num(call.get("at"));
            if at > machine.now() {
                let started: Vec<u64> = callers
                    .iter()
                    .copied()
                    .filter(|c| *c < u64::MAX - 1)
                    .collect();
                driver.drive(&mut machine, at, Some((&started, &mut immediate)));
                driver.drive(&mut machine, at, None);
            }
            let callers = &mut callers[i..=i];
            let args = call.get("args").and_then(JsValue::as_array).unwrap_or(&[]);
            let chain = match args.get(1) {
                Some(JsValue::Number(n)) => *n,
                _ => 1.0,
            };
            match str_of(call.get("fn")) {
                "resolveEnsContent" => callers[0] = machine.resolve_content(str_of(args.first())),
                "resolveEnsAddress" => {
                    callers[0] = machine.resolve_address(str_of(args.first()), chain)
                }
                "resolveEnsReverse" => {
                    callers[0] = machine.resolve_reverse(str_of(args.first()), chain)
                }
                "resolveTezosDomain" => callers[0] = machine.resolve_tezos(str_of(args.first())),
                "invalidateCachedProvider" => {
                    machine.invalidate_providers();
                    callers[0] = u64::MAX;
                    immediate.push(Reply {
                        caller: u64::MAX,
                        outcome: Ok(JsValue::Object(vec![(
                            "$undefined".into(),
                            JsValue::Bool(true),
                        )])),
                        settled: machine.now(),
                        generations: machine.generations(),
                        attempts: 0,
                    });
                }
                other => return Err(format!("{id}: `{other}` isn't supported yet")),
            }
        }
        let mut replies = immediate;
        let horizon = machine.now() + 600_000;
        driver.drive(&mut machine, horizon, Some((&callers, &mut replies)));
        let expected = step
            .get("results")
            .and_then(JsValue::as_array)
            .unwrap_or(&[]);
        for (i, caller) in callers.iter().enumerate() {
            let Some(reply) = replies.iter().find(|r| r.caller == *caller) else {
                driver
                    .mismatches
                    .push(format!("{id} step {index}: call {i} never settled"));
                continue;
            };
            let want = &expected[i];
            if num(want.get("settled")) != reply.settled {
                driver.mismatches.push(format!(
                    "{id} step {index}: settled at {} instead of {}",
                    reply.settled,
                    num(want.get("settled"))
                ));
            }
            match (&reply.outcome, want.get("value"), want.get("thrown")) {
                // A protocol error (`busy`, `deadline`), not a resolution.
                (Err(thrown), _, _) if want.get("protocol").is_some() || thrown.code.is_some() => {
                    let expected = want.get("protocol").and_then(JsValue::as_str);
                    if thrown.code != expected {
                        driver.mismatches.push(format!(
                            "{id} step {index}: protocol {:?} instead of {expected:?}",
                            thrown.code
                        ));
                    }
                }
                (Ok(value), Some(expected), _) => {
                    let got = publish(value, system);
                    if !same(&got, expected) {
                        driver.mismatches.push(format!(
                            "{id} step {index}: result\n   got {}\n  want {}",
                            got.stringify(),
                            expected.stringify()
                        ));
                    }
                }
                (Err(thrown), _, Some(expected)) => {
                    if thrown.message != str_of(Some(expected)) {
                        driver.mismatches.push(format!(
                            "{id} step {index}: thrown {:?} instead of {:?}",
                            thrown.message,
                            str_of(Some(expected))
                        ));
                    }
                }
                (outcome, _, _) => driver.mismatches.push(format!(
                    "{id} step {index}: {outcome:?} instead of {}",
                    want.stringify()
                )),
            }
        }
    }
    let horizon = machine.now() + 600_000;
    driver.drive(&mut machine, horizon, None);
    let unused: Vec<String> = driver
        .exchanges
        .iter()
        .filter(|e| !e.used)
        .map(|e| {
            format!(
                "{id}: the reference's request was never made: {}",
                e.entry.stringify().chars().take(220).collect::<String>()
            )
        })
        .collect();
    driver.mismatches.extend(unused);
    // Cancellations (design 0004, Replay). A prefetch is cancelled exactly
    // where the reference cancelled it. Any other exchange the reference
    // cancelled, the core cancels by then: earlier only where it stopped
    // waiting first, as when a Promise.all rejection abandons a sibling the
    // reference left to its own timer (`abandoned-exchanges`). Exchanges the
    // reference let finish may be cancelled for the same reason.
    for exchange in driver.exchanges.iter().filter(|e| e.used) {
        let e = &exchange.entry;
        let reference = (str_of(e.get("outcome")) == "cancelled").then(|| num(e.get("end")));
        let prefetch = str_of(e.get("kind")) == "prefetch";
        let ok = if prefetch {
            reference == exchange.cancelled
        } else {
            match (reference, exchange.cancelled) {
                (Some(by), Some(at)) => at <= by,
                (Some(_), None) => false,
                (None, _) => true,
            }
        };
        if !ok {
            driver.mismatches.push(format!(
                "{id}: cancelled at {:?} instead of {reference:?}: {}",
                exchange.cancelled,
                e.stringify().chars().take(200).collect::<String>()
            ));
        }
    }
    Ok(driver.mismatches)
}

/// Scenarios a declared deviation changes (design 0004, Deviations). They
/// must differ from the reference until their deviation vectors land.
const DEVIATIONS: &[(&str, &str)] = &[
    ("node-errors-agree", "node-failures"),
    ("node-errors-agree-rate-limit-underscore", "node-failures"),
    ("node-errors-agree-rate-limit-tab", "node-failures"),
    ("node-errors-agree-rate-limit-colon", "node-failures"),
];

#[test]
fn replays_match_the_reference() {
    let vectors = vectors();
    let scenarios = vectors
        .get("scenarios")
        .and_then(JsValue::as_array)
        .unwrap_or(&[]);
    assert!(!scenarios.is_empty(), "no replay vectors");
    let mut report = Vec::new();
    for scenario in scenarios {
        // Every recorded scenario replays.
        let id = str_of(scenario.get("id"));
        let deviation = DEVIATIONS
            .iter()
            .find(|(d, _)| *d == id)
            .map(|(_, why)| *why);
        match (replay(scenario), deviation) {
            (Ok(mismatches), None) if mismatches.is_empty() => {}
            (Ok(mismatches), Some(_)) if !mismatches.is_empty() => {}
            (Ok(_), Some(why)) => report.push(format!(
                "== {id}: matches the reference despite deviation `{why}`"
            )),
            (Ok(mismatches), None) => report.push(format!("== {id}\n{}", mismatches.join("\n"))),
            (Err(error), _) => report.push(format!("== {id}: {error}")),
        }
    }
    assert!(report.is_empty(), "{}", report.join("\n"));
}

/// The decode budget is for decodes that can alias (an OffchainLookup's
/// URL array); a decode that reads each field once is bounded by its input,
/// so even a budget of 0 leaves `quorum-agree` as the reference has it.
#[test]
fn the_decode_budget_is_for_aliasing_decodes() {
    let vectors = vectors();
    let scenario = vectors
        .get("scenarios")
        .and_then(JsValue::as_array)
        .unwrap_or(&[])
        .iter()
        .find(|s| str_of(s.get("id")) == "quorum-agree")
        .cloned()
        .unwrap_or(JsValue::Null);
    let JsValue::Object(members) = &scenario else {
        panic!("no quorum-agree");
    };
    let mut members = members.clone();
    for (key, value) in &mut members {
        if key == "world"
            && let JsValue::Object(world) = value
        {
            world.push((
                "bounds".into(),
                JsValue::Object(vec![("decodeBytes".into(), JsValue::Number(0.0))]),
            ));
        }
    }
    assert!(
        replay(&JsValue::Object(members))
            .unwrap_or_default()
            .is_empty()
    );
}
