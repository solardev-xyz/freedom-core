//! The chain machine's deviations, bounds and broadcast outcomes, each
//! tested directly (design 0005, Deviations and Bounds). The replay
//! (`tests/replay.rs`) holds the machine to the reference; these tests hold
//! it to what the design changes.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use fc_chain::FeeQuote;
use fc_chain::machine::{
    Answer, Bounds, BroadcastOutcome, Call, ChainConfig, ChainError, ColibriReply, Effect, Emitted,
    FeeReference, Header, Machine, MyotisClass, MyotisRejection, MyotisReply, Origin, Prop,
    Protocol, Prover, QuorumConfig, ReadOptions, Reply, Request, RpcEndpoint, Success, Transport,
    VerifiedOp,
};

/// A test world: the machine and everything it emitted.
struct World {
    machine: Machine,
    /// Every request the machine made: `(io id, at, request, generation)`.
    requests: Vec<(u64, u64, Request, Option<u64>)>,
    /// Every cancel: `(io id, at)`.
    cancels: Vec<(u64, u64)>,
    replies: Vec<Reply>,
}

impl World {
    fn new(bounds: Bounds, chains: &[ChainConfig]) -> Self {
        let mut machine = Machine::new(0, bounds);
        machine.configure(chains);
        Self {
            machine,
            requests: Vec::new(),
            cancels: Vec::new(),
            replies: Vec::new(),
        }
    }

    fn collect(&mut self) {
        self.machine.poll();
        for Emitted {
            effect, generation, ..
        } in self.machine.take_effects()
        {
            match effect {
                Effect::Request {
                    id, at, request, ..
                } => self.requests.push((id, at, request, generation)),
                Effect::Cancel { id, at } => self.cancels.push((id, at)),
            }
        }
        self.replies.extend(self.machine.take_replies());
    }

    /// Runs the machine to `until`, firing every timer on the way.
    fn run(&mut self, until: u64) {
        loop {
            self.collect();
            if self.machine.fire_next(until).is_none() {
                break;
            }
        }
        self.collect();
    }

    fn submit(&mut self, call: Call, deadline: Option<u64>) -> u64 {
        let id = self.machine.submit(call, deadline);
        self.collect();
        id
    }

    fn answer(&mut self, io: u64, answer: Answer) -> bool {
        let taken = self.machine.complete(io, answer);
        self.collect();
        taken
    }

    fn reply(&self, id: u64) -> &Reply {
        self.replies
            .iter()
            .find(|r| r.id == id)
            .unwrap_or_else(|| panic!("no reply for {id}"))
    }

    fn replied(&self, id: u64) -> bool {
        self.replies.iter().any(|r| r.id == id)
    }

    /// The RPC requests made, as `(io id, at, endpoint, method)`.
    fn rpcs(&self) -> Vec<(u64, u64, String, String)> {
        self.requests
            .iter()
            .filter_map(|(id, at, request, _)| match request {
                Request::Rpc { endpoint, body, .. } => {
                    let method = body
                        .split("\"method\":\"")
                        .nth(1)
                        .and_then(|rest| rest.split('"').next())
                        .unwrap_or("")
                        .to_owned();
                    Some((*id, *at, endpoint.clone(), method))
                }
                _ => None,
            })
            .collect()
    }

    fn cancelled(&self, io: u64) -> Option<u64> {
        self.cancels
            .iter()
            .find(|(id, _)| *id == io)
            .map(|(_, at)| *at)
    }
}

fn chain(id: u64, read: &[&str], rpc: &[&str], quorum: (&str, &str, &str)) -> ChainConfig {
    ChainConfig {
        chain_id: id,
        display_name: "Ethereum".into(),
        read_order: read.iter().map(|s| (*s).to_owned()).collect(),
        broadcast_order: vec!["myotis".into(), "direct".into()],
        quorum: QuorumConfig {
            k: Some(quorum.0.into()),
            m: Some(quorum.1.into()),
            timeout_ms: Some(quorum.2.into()),
        },
        rpc: rpc
            .iter()
            .map(|e| RpcEndpoint {
                endpoint: (*e).to_owned(),
                user_configured: false,
                provider: None,
            })
            .collect(),
        prover: None,
        myotis: true,
    }
}

fn read(chain_id: u64, method: &str, params: &str) -> Call {
    Call::Read {
        chain_id,
        method: method.into(),
        params: params.into(),
        options: ReadOptions::default(),
    }
}

/// A body held at exactly its length: the budget counts what a buffer
/// holds, so the bounds below read in answer sizes.
fn exact(text: String) -> Vec<u8> {
    text.into_bytes().into_boxed_slice().into_vec()
}

fn ok(result: &str) -> Answer {
    Answer::Rpc {
        status: 200,
        body: exact(format!(r#"{{"jsonrpc":"2.0","id":1,"result":{result}}}"#)),
    }
}

fn node_error(code: i64, message: &str) -> Answer {
    Answer::Rpc {
        status: 200,
        body: exact(format!(
            r#"{{"jsonrpc":"2.0","id":1,"error":{{"code":{code},"message":"{message}"}}}}"#
        )),
    }
}

fn protocol(reply: &Reply) -> Option<Protocol> {
    match &reply.result {
        Err(ChainError::Protocol(code)) => Some(*code),
        _ => None,
    }
}

fn result(reply: &Reply) -> Option<&str> {
    match &reply.result {
        Ok(Success::Read { result, .. }) => result.as_deref(),
        _ => None,
    }
}

const CALL: &str = r#"[{"to":"0xabc"},"latest"]"#;
// What drives Colibri in these tests: an account read at `latest`. Colibri
// serves no call (main's #1046), and the router handles its answers and
// errors alike whatever the method.
const BALANCE: &str = r#"["0xabc","latest"]"#;

// ---------------------------------------------------------------------------
// overall-deadline

#[test]
fn a_read_ends_at_its_overall_deadline_and_asks_nothing_more() {
    // Direct with a 60 s budget per endpoint, two endpoints: today ~120 s.
    let bounds = Bounds {
        deadline_ms: 90_000,
        ..Bounds::default()
    };
    let mut world = World::new(
        bounds,
        &[chain(1, &["direct"], &["a", "b"], ("3", "2", "60000"))],
    );
    let id = world.submit(read(1, "eth_call", CALL), None);
    world.run(89_999);
    // a timed out at 60 s, b was asked then.
    let rpcs = world.rpcs();
    assert_eq!(rpcs.len(), 2);
    assert_eq!((rpcs[1].1, rpcs[1].2.as_str()), (60_000, "b"));
    assert!(!world.replied(id));
    world.run(90_000);
    let reply = world.reply(id);
    assert_eq!(
        (protocol(reply), reply.settled),
        (Some(Protocol::Deadline), 90_000)
    );
    // Its exchange is cancelled at the deadline, and nothing more is asked.
    assert_eq!(world.cancelled(rpcs[1].0), Some(90_000));
    world.run(500_000);
    assert_eq!(world.rpcs().len(), 2);
}

#[test]
fn the_callers_deadline_applies_when_lower() {
    let mut world = World::new(
        Bounds::default(),
        &[chain(1, &["direct"], &["a", "b"], ("3", "2", "60000"))],
    );
    let id = world.submit(read(1, "eth_call", CALL), Some(4_000));
    world.run(10_000);
    let reply = world.reply(id);
    assert_eq!(
        (protocol(reply), reply.settled),
        (Some(Protocol::Deadline), 4_000)
    );
    // A caller can't extend the bound: 120 s, though b's attempt would end
    // at that very instant.
    let id = world.submit(read(1, "eth_call", CALL), Some(500_000));
    world.run(200_000);
    let reply = world.reply(id);
    assert_eq!(
        (protocol(reply), reply.settled),
        (Some(Protocol::Deadline), 10_000 + 120_000)
    );
    let fee = world.submit(Call::FeeQuote { chain_id: 1 }, Some(1_000));
    world.run(200_000 + 1_000);
    assert_eq!(protocol(world.reply(fee)), Some(Protocol::Deadline));
}

// ---------------------------------------------------------------------------
// admission

#[test]
fn admission_bounds_running_and_waiting_requests() {
    let bounds = Bounds {
        running: 2,
        waiting: 1,
        ..Bounds::default()
    };
    let mut world = World::new(
        bounds,
        &[chain(1, &["direct"], &["a"], ("3", "2", "60000"))],
    );
    let first = world.submit(read(1, "eth_call", CALL), None);
    let second = world.submit(read(1, "eth_call", CALL), None);
    let third = world.submit(read(1, "eth_call", CALL), Some(10_000));
    let fourth = world.submit(read(1, "eth_call", CALL), None);
    // Two run, one waits, the fourth is busy at once.
    assert_eq!((world.machine.running(), world.machine.waiting()), (2, 1));
    assert_eq!(protocol(world.reply(fourth)), Some(Protocol::Busy));
    assert_eq!(world.reply(fourth).settled, 0);
    // Under the chain's current generation, like every reply: main's fence
    // must not take it for an overtaken one.
    assert_eq!(world.reply(fourth).generation, 1);
    assert_eq!(world.rpcs().len(), 2);
    // The first finishes at 1 s: the waiting one starts then.
    world.run(1_000);
    let (io, ..) = world.rpcs()[0].clone();
    world.answer(io, ok("\"0x1\""));
    assert_eq!(result(world.reply(first)), Some("\"0x1\""));
    assert_eq!(world.rpcs().len(), 3);
    assert_eq!(world.rpcs()[2].1, 1_000);
    // Its deadline counted from its arrival.
    world.run(10_000);
    assert_eq!(protocol(world.reply(third)), Some(Protocol::Deadline));
    assert_eq!(world.reply(third).settled, 10_000);
    assert!(!world.replied(second));
}

#[test]
fn replies_made_at_once_carry_the_current_generation() {
    let config = chain(1, &["direct"], &["a"], ("3", "2", "5000"));
    let mut world = World::new(Bounds::default(), std::slice::from_ref(&config));
    let mut changed = config;
    changed.rpc.clear();
    world.machine.configure(&[changed]);
    // An unsupported method and a call with no time left, under generation
    // 2; a chain not configured has none.
    let refused = world.submit(read(1, "eth_sign", "[]"), None);
    let expired = world.submit(read(1, "eth_call", CALL), Some(0));
    let unknown = world.submit(read(5, "eth_call", CALL), None);
    assert_eq!(world.reply(refused).generation, 2);
    assert_eq!(
        (
            protocol(world.reply(expired)),
            world.reply(expired).generation
        ),
        (Some(Protocol::Deadline), 2)
    );
    assert_eq!(world.reply(unknown).generation, 0);
    assert!(world.requests.is_empty());
}

#[test]
fn a_waiting_request_can_expire_before_it_starts() {
    let bounds = Bounds {
        running: 1,
        waiting: 4,
        ..Bounds::default()
    };
    let mut world = World::new(
        bounds,
        &[chain(1, &["direct"], &["a"], ("3", "2", "60000"))],
    );
    world.submit(read(1, "eth_call", CALL), None);
    let waiting = world.submit(read(1, "eth_call", CALL), Some(2_000));
    world.run(2_000);
    let reply = world.reply(waiting);
    assert_eq!(
        (protocol(reply), reply.settled),
        (Some(Protocol::Deadline), 2_000)
    );
    assert_eq!(world.rpcs().len(), 1);
    // A cancel of a waiting request answers it at once.
    let cancelled = world.submit(read(1, "eth_call", CALL), None);
    assert!(world.machine.cancel(cancelled));
    world.collect();
    assert_eq!(protocol(world.reply(cancelled)), Some(Protocol::Cancelled));
}

// ---------------------------------------------------------------------------
// abandoned-exchanges, and cancellation

#[test]
fn a_cancel_cancels_the_quorums_members() {
    let mut world = World::new(
        Bounds::default(),
        &[chain(
            1,
            &["quorum", "direct"],
            &["a", "b", "c"],
            ("3", "2", "5000"),
        )],
    );
    let id = world.submit(read(1, "eth_call", CALL), None);
    assert_eq!(world.rpcs().len(), 3);
    world.run(1_200);
    assert!(world.machine.cancel(id));
    world.collect();
    let reply = world.reply(id);
    assert_eq!(
        (protocol(reply), reply.settled),
        (Some(Protocol::Cancelled), 1_200)
    );
    // Today the members run on to their timeout; the core cancels them.
    for (io, ..) in world.rpcs() {
        assert_eq!(world.cancelled(io), Some(1_200));
    }
    // A late answer is dropped.
    assert!(!world.answer(world.rpcs()[0].0, ok("\"0x1\"")));
    world.run(60_000);
    assert_eq!(world.rpcs().len(), 3);
    assert!(!world.machine.cancel(id));
}

#[test]
fn verifier_work_keeps_its_slot_after_a_cancel() {
    let mut world = World::new(
        Bounds::default(),
        &[chain(1, &["myotis", "direct"], &["a"], ("3", "2", "5000"))],
    );
    world.machine.availability(1, true);
    let first = world.submit(read(1, "eth_call", CALL), None);
    let ops: Vec<u64> = world
        .requests
        .iter()
        .filter(|(_, _, r, _)| matches!(r, Request::Verified(_)))
        .map(|(id, ..)| *id)
        .collect();
    assert_eq!(ops.len(), 1);
    world.machine.cancel(first);
    world.collect();
    // The operation is never cancelled: main can't abort an adapter's work.
    assert!(world.cancels.is_empty());
    assert_eq!(world.machine.state_tables().myotis_slots, [(1, 1, 0)]);
    // A second read waits for the slot until main's terminal reply.
    let second = world.submit(read(1, "eth_call", CALL), None);
    assert_eq!(world.machine.state_tables().myotis_slots, [(1, 1, 1)]);
    world.run(1_000);
    world.answer(
        ops[0],
        Answer::Myotis(MyotisReply::Read {
            payload: r#"{"result_hex":"0x1"}"#.into(),
            block_before: None,
            block_after: None,
        }),
    );
    // The slot passes to the waiter, whose own operation is now made.
    let ops: Vec<u64> = world
        .requests
        .iter()
        .filter(|(_, at, r, _)| matches!(r, Request::Verified(_)) && *at == 1_000)
        .map(|(id, ..)| *id)
        .collect();
    assert_eq!(ops.len(), 1);
    world.answer(
        ops[0],
        Answer::Myotis(MyotisReply::Read {
            payload: r#"{"result_hex":"0x2"}"#.into(),
            block_before: None,
            block_after: None,
        }),
    );
    assert_eq!(result(world.reply(second)), Some("\"0x2\""));
    assert!(world.machine.state_tables().myotis_slots.is_empty());
}

// ---------------------------------------------------------------------------
// order-validation and quorum-clamps

#[test]
fn a_duplicate_source_is_tried_once() {
    let mut world = World::new(
        Bounds::default(),
        &[chain(
            1,
            &["direct", "nope", "direct"],
            &["a"],
            ("3", "2", "5000"),
        )],
    );
    let id = world.submit(read(1, "eth_call", CALL), None);
    let (io, ..) = world.rpcs()[0].clone();
    world.answer(io, node_error(-32000, "boom"));
    // Today Direct runs twice and `nope` fails late.
    assert_eq!(world.rpcs().len(), 1);
    match &world.reply(id).result {
        Err(ChainError::Thrown(thrown)) => assert_eq!(thrown.message.to_string_lossy(), "boom"),
        other => panic!("{other:?}"),
    }
}

#[test]
fn the_cores_quorum_bounds() {
    let endpoints: Vec<String> = (0..12).map(|i| format!("e{i}")).collect();
    let refs: Vec<&str> = endpoints.iter().map(String::as_str).collect();
    let mut world = World::new(
        Bounds::default(),
        &[chain(1, &["quorum", "direct"], &refs, ("50", "40", "1e9"))],
    );
    let id = world.submit(read(1, "eth_call", CALL), None);
    // k is at most 9 (and m at most k), and the timeout at most 60 s.
    assert_eq!(world.rpcs().len(), 9);
    world.run(59_999);
    assert!(!world.replied(id));
    world.run(60_000);
    let rpcs = world.rpcs();
    for (io, ..) in &rpcs[..9] {
        assert_eq!(world.cancelled(*io), Some(60_000));
    }
    // Direct asks the first endpoint the quorum didn't.
    assert_eq!((rpcs[9].1, rpcs[9].2.as_str()), (60_000, "e9"));
}

#[test]
fn at_most_64_endpoints_are_configured() {
    let endpoints: Vec<String> = (0..80).map(|i| format!("e{i}")).collect();
    let refs: Vec<&str> = endpoints.iter().map(String::as_str).collect();
    let mut world = World::new(
        Bounds::default(),
        &[chain(1, &["direct"], &refs, ("3", "2", "500"))],
    );
    let id = world.submit(read(1, "eth_call", CALL), None);
    world.run(100_000);
    // Direct walks every endpoint, 500 ms each: the first 64 only.
    let asked: Vec<String> = world.rpcs().into_iter().map(|(_, _, e, _)| e).collect();
    assert_eq!(asked, endpoints[..64]);
    assert_eq!(world.reply(id).settled, 64 * 500);
}

// ---------------------------------------------------------------------------
// config-change and generations

#[test]
fn a_configuration_change_ends_the_chains_requests() {
    let a = chain(
        1,
        &["quorum", "direct"],
        &["a", "b", "c"],
        ("3", "2", "5000"),
    );
    let other = chain(100, &["direct"], &["x"], ("3", "2", "5000"));
    let mut world = World::new(Bounds::default(), &[a.clone(), other.clone()]);
    let on_one = world.submit(read(1, "eth_call", CALL), None);
    let on_hundred = world.submit(read(100, "eth_call", CALL), None);
    assert!(world.requests.iter().all(|(.., g)| *g == Some(1)));
    world.run(1_000);
    let changed = ChainConfig {
        rpc: vec![RpcEndpoint {
            endpoint: "e".into(),
            user_configured: true,
            provider: None,
        }],
        ..a.clone()
    };
    let generations = world.machine.configure(&[changed, other.clone()]);
    world.collect();
    assert_eq!(generations.get(&1), Some(&2));
    assert_eq!(generations.get(&100), Some(&1));
    // The read on the changed chain ends at once under its old generation,
    // its members cancelled; the other chain's runs on.
    let reply = world.reply(on_one);
    assert_eq!(
        (protocol(reply), reply.settled, reply.generation),
        (Some(Protocol::Reconfigured), 1_000, 1)
    );
    for (io, _, endpoint, _) in world.rpcs() {
        if endpoint != "x" {
            assert_eq!(world.cancelled(io), Some(1_000));
        }
    }
    assert!(!world.replied(on_hundred));
    // A new request runs under the new generation.
    world.submit(read(1, "eth_call", CALL), None);
    let (.., generation) = world.requests.last().unwrap();
    assert_eq!(*generation, Some(2));
    // The same snapshot again changes nothing.
    let same = world.machine.configure(&[
        ChainConfig {
            rpc: vec![RpcEndpoint {
                endpoint: "e".into(),
                user_configured: true,
                provider: None,
            }],
            ..a
        },
        other,
    ]);
    assert_eq!(same.get(&1), Some(&2));
}

#[test]
fn a_broadcast_ended_by_a_change_is_uncertain_once_sent() {
    let mut config = chain(1, &["direct"], &["a"], ("3", "2", "5000"));
    config.broadcast_order = vec!["direct".into()];
    let mut world = World::new(Bounds::default(), std::slice::from_ref(&config));
    let raw = "0x02f86f";
    let id = world.submit(
        Call::Broadcast {
            chain_id: 1,
            raw: raw.into(),
            exclude_sources: Vec::new(),
        },
        None,
    );
    world.run(10);
    world.machine.configure(&[ChainConfig {
        rpc: vec![RpcEndpoint {
            endpoint: "b".into(),
            user_configured: false,
            provider: None,
        }],
        ..config
    }]);
    world.collect();
    match &world.reply(id).result {
        Ok(Success::Broadcast { outcome, .. }) => assert_eq!(*outcome, BroadcastOutcome::Uncertain),
        other => panic!("{other:?}"),
    }
}

// ---------------------------------------------------------------------------
// memory-budgets

#[test]
fn an_answer_over_the_requests_budget_ends_it() {
    let bounds = Bounds {
        request_bytes: 1_000,
        ..Bounds::default()
    };
    let mut world = World::new(bounds, &[chain(1, &["direct"], &["a"], ("3", "2", "5000"))]);
    let id = world.submit(read(1, "eth_call", CALL), None);
    let (io, ..) = world.rpcs()[0].clone();
    let big = format!("\"0x{}\"", "ab".repeat(600));
    assert!(!world.answer(io, ok(&big)));
    assert_eq!(protocol(world.reply(id)), Some(Protocol::Budget));
    // What it held is free again.
    world.machine.set_output_backlog(0);
    world.collect();
    assert_eq!(world.machine.held(), 0);
    // An answer within the budget is fine.
    let id = world.submit(read(1, "eth_call", CALL), None);
    let (io, ..) = world.rpcs()[1].clone();
    assert!(world.answer(io, ok("\"0x1\"")));
    assert_eq!(result(world.reply(id)), Some("\"0x1\""));
}

#[test]
fn a_driver_reserves_before_it_reads_a_reply() {
    let bounds = Bounds {
        request_bytes: 10_000,
        ..Bounds::default()
    };
    let mut world = World::new(bounds, &[chain(1, &["direct"], &["a"], ("3", "2", "5000"))]);
    let id = world.submit(read(1, "eth_call", CALL), None);
    let (io, ..) = world.rpcs()[0].clone();
    assert!(world.machine.wants(io));
    // What reading main's message takes, reserved first; the answer's
    // charge is the reservation, settled to what the answer holds.
    let before = world.machine.held();
    let mut reading = world.machine.reserve_reply(io, 6_000).unwrap();
    assert_eq!(world.machine.held(), before + 6_000);
    reading.settle(3_000).unwrap();
    assert_eq!(world.machine.held(), before + 3_000);
    let answer = ok("\"0x1\"");
    let bytes = answer.bytes();
    let decoded = world.machine.reserve_reply(io, bytes).unwrap();
    drop(reading);
    assert!(world.machine.complete_reserved(io, answer, decoded));
    world.collect();
    assert_eq!(result(world.reply(id)), Some("\"0x1\""));
    // A reservation over the request's bound ends it with `budget`, unread.
    let id = world.submit(read(1, "eth_call", CALL), None);
    let (io, ..) = world.rpcs()[1].clone();
    assert_eq!(
        world.machine.reserve_reply(io, 20_000).err(),
        Some(fc_chain::machine::OverBudget)
    );
    world.machine.complete_unread(io);
    world.collect();
    assert_eq!(protocol(world.reply(id)), Some(Protocol::Budget));
    // Its I/O is wanted no more, and a reservation for it charges nothing.
    assert!(!world.machine.wants(io));
    let nothing = world.machine.reserve_reply(io, usize::MAX).unwrap();
    assert_eq!(nothing.bytes(), 0);
    world.machine.set_output_backlog(0);
    world.collect();
    assert_eq!(world.machine.held(), 0);
}

#[test]
fn a_broadcast_keeps_its_floor_when_reading_its_reply_crosses_the_budget() {
    let bounds = Bounds {
        request_bytes: 4_000,
        ..Bounds::default()
    };
    let mut world = World::new(bounds, &[broadcaster(&["direct"], &["a", "b"])]);
    let id = world.submit(send(), None);
    let (io, ..) = world.rpcs()[0].clone();
    // The attempt went to main; reading its reply would cross the budget.
    assert!(world.machine.reserve_reply(io, 1 << 20).is_err());
    world.machine.complete_unread(io);
    world.collect();
    // Possibly sent: uncertain, never not sent, and nothing more is tried.
    assert_eq!(
        outcome(world.reply(id)),
        (BroadcastOutcome::Uncertain, Some("direct"))
    );
    assert_eq!(world.rpcs().len(), 1);
}

#[test]
fn an_unread_reply_still_frees_a_verifier_slot() {
    let mut world = World::new(
        Bounds::default(),
        &[chain(1, &["myotis"], &["a"], ("3", "2", "5000"))],
    );
    world.machine.availability(1, true);
    let id = world.submit(read(1, "eth_call", CALL), None);
    let io = world.requests[0].0;
    assert!(world.machine.runs(id));
    world.machine.cancel(id);
    world.collect();
    assert_eq!(protocol(world.reply(id)), Some(Protocol::Cancelled));
    // The cancelled read's operation keeps the slot until main's reply,
    // which nobody reads.
    assert_eq!(world.machine.state_tables().myotis_slots, vec![(1, 1, 0)]);
    assert!(!world.machine.wants(io));
    assert!(!world.machine.runs(id));
    world.machine.complete_unread(io);
    world.collect();
    assert!(world.machine.state_tables().myotis_slots.is_empty());
}

#[test]
fn a_kept_node_error_counts_against_the_budget() {
    // A node's error can carry as much data as an answer: the last error
    // a request keeps is charged while any copy of it lives. Each answer
    // here is about 3 KB, and so is its error.
    let bounds = Bounds {
        request_bytes: 7_000,
        ..Bounds::default()
    };
    let mut world = World::new(
        bounds,
        &[chain(1, &["direct"], &["a", "b"], ("3", "2", "5000"))],
    );
    let id = world.submit(read(1, "eth_call", CALL), None);
    let revert = || Answer::Rpc {
        status: 200,
        body: exact(format!(
            r#"{{"jsonrpc":"2.0","id":1,"error":{{"code":3,"message":"execution reverted","data":"0x{}"}}}}"#,
            "ab".repeat(1_500)
        )),
    };
    let first = world.rpcs()[0].0;
    assert!(world.answer(first, revert()));
    assert!(!world.replied(id));
    // a's error is kept as the last one; b's answer and its error on top
    // cross the bound.
    let second = world.rpcs()[1].0;
    world.answer(second, revert());
    assert_eq!(protocol(world.reply(id)), Some(Protocol::Budget));
    world.machine.set_output_backlog(0);
    world.collect();
    assert_eq!(world.machine.held(), 0);
}

#[test]
fn the_total_budget_ends_the_request_that_crosses_it_and_refuses_new_ones() {
    let bounds = Bounds {
        request_bytes: 10_000,
        total_bytes: 12_000,
        ..Bounds::default()
    };
    let mut world = World::new(
        bounds,
        &[chain(1, &["quorum"], &["a", "b", "c"], ("3", "3", "5000"))],
    );
    let first = world.submit(read(1, "eth_call", CALL), None);
    let second = world.submit(read(1, "eth_call", CALL), None);
    let rpcs = world.rpcs();
    let answer = format!("\"0x{}\"", "ab".repeat(2_000));
    // The first request keeps two answers while its third is pending.
    assert!(world.answer(rpcs[0].0, ok(&answer)));
    assert!(world.answer(rpcs[1].0, ok(&answer)));
    assert!(!world.replied(first));
    // The second request's first answer crosses the total: it ends.
    assert!(world.answer(rpcs[3].0, ok(&answer)));
    assert!(!world.answer(rpcs[4].0, ok(&answer)));
    assert_eq!(protocol(world.reply(second)), Some(Protocol::Budget));
    assert!(!world.replied(first));
    // Unwritten replies count in the total: a full backlog refuses new
    // requests until it is written.
    world.machine.set_output_backlog(12_000);
    let refused = world.submit(read(1, "eth_call", CALL), None);
    assert_eq!(protocol(world.reply(refused)), Some(Protocol::Busy));
    world.machine.set_output_backlog(0);
    world.collect();
    let admitted = world.submit(read(1, "eth_call", CALL), None);
    assert!(!world.replied(admitted));
}

#[test]
fn an_8_mib_document_through_a_quorum_of_three_fits_the_default_budget() {
    let mut world = World::new(
        Bounds::default(),
        &[chain(
            1,
            &["quorum", "direct"],
            &["a", "b", "c"],
            ("3", "2", "5000"),
        )],
    );
    let id = world.submit(read(1, "eth_call", CALL), None);
    // An html() document at its 8 MiB limit, ABI-encoded: 16,777,346 hex
    // characters.
    let html = format!(
        "\"0x{:064x}{:064x}{}\"",
        32,
        8 * 1024 * 1024,
        "61".repeat(8 * 1024 * 1024)
    );
    for (io, ..) in world.rpcs() {
        world.answer(io, ok(&html));
    }
    assert_eq!(result(world.reply(id)).map(str::len), Some(html.len()));
    // Every charge was released with the request; only its reply counts.
    assert!(world.machine.held() < html.len() + 1_024);
    world.machine.set_output_backlog(0);
    world.collect();
}

// ---------------------------------------------------------------------------
// monotonic-time

#[test]
fn cooldowns_run_on_the_machines_clock() {
    // A Colibri timeout opens the app's route for 15 s of the machine's own
    // clock: the machine reads no wall clock at all.
    let mut config = chain(1, &["colibri", "direct"], &["a"], ("3", "2", "5000"));
    config.prover = Some(Prover {
        endpoint: "p".into(),
        zk: true,
    });
    let mut world = World::new(Bounds::default(), &[config]);
    let interactive = || Call::Read {
        chain_id: 1,
        method: "eth_getBalance".into(),
        params: BALANCE.into(),
        options: ReadOptions {
            origin: Some("https://app.example".into()),
            ..ReadOptions::default()
        },
    };
    let id = world.submit(interactive(), None);
    world.run(2_000);
    let (io, ..) = world.rpcs()[0].clone();
    world.answer(io, ok("\"0xrpc\""));
    assert_eq!(world.reply(id).settled, 2_000);
    let route = &world.machine.state_tables().adaptive[0].1;
    assert_eq!((route.timeout_count, route.open_until), (1, 17_000));
    // Bypassed until 17 000 ms of machine time, asked again from then.
    world.run(16_999);
    let colibri = |w: &World| {
        w.requests
            .iter()
            .filter(|(_, _, r, _)| matches!(r, Request::Verified(VerifiedOp::Colibri { .. })))
            .count()
    };
    world.submit(interactive(), None);
    assert_eq!(colibri(&world), 1);
    world.run(17_000);
    world.submit(interactive(), None);
    assert_eq!(colibri(&world), 2);
}

#[test]
fn the_adaptive_table_evicts_its_oldest_route() {
    // The design leaves the 1,024-route eviction to the machine's own
    // tests: with room for two routes, a third app's evicts the first's.
    let bounds = Bounds {
        adaptive_routes: 2,
        ..Bounds::default()
    };
    let mut config = chain(1, &["colibri", "direct"], &["a"], ("3", "2", "5000"));
    config.prover = Some(Prover {
        endpoint: "p".into(),
        zk: true,
    });
    let mut world = World::new(bounds, &[config]);
    for (i, origin) in [
        "https://one.example",
        "https://two.example",
        "https://three.example",
    ]
    .iter()
    .enumerate()
    {
        let call = Call::Read {
            chain_id: 1,
            method: "eth_getBalance".into(),
            params: BALANCE.into(),
            options: ReadOptions {
                origin: Some((*origin).into()),
                ..ReadOptions::default()
            },
        };
        let id = world.submit(call, None);
        let op = world
            .requests
            .iter()
            .rev()
            .find(|(_, _, r, _)| matches!(r, Request::Verified(_)))
            .map(|(id, ..)| *id)
            .unwrap();
        // Colibri hits its execution limit: the route is blocked.
        world.answer(
            op,
            Answer::Colibri(ColibriReply::Failure {
                class: fc_chain::machine::ColibriClass::Capacity,
                fault: false,
            }),
        );
        let rpc = world.rpcs()[i].0;
        world.answer(rpc, ok("\"0x1\""));
        assert!(world.replied(id));
    }
    let routes: Vec<String> = world
        .machine
        .state_tables()
        .adaptive
        .into_iter()
        .map(|(key, state)| {
            assert!(state.session_blocked);
            key
        })
        .collect();
    assert_eq!(routes.len(), 2);
    assert!(routes[0].contains("two.example") && routes[1].contains("three.example"));
}

// ---------------------------------------------------------------------------
// broadcast-outcome

fn broadcaster(order: &[&str], rpc: &[&str]) -> ChainConfig {
    ChainConfig {
        broadcast_order: order.iter().map(|s| (*s).to_owned()).collect(),
        ..chain(1, &["direct"], rpc, ("3", "2", "5000"))
    }
}

/// A signed transaction and its hash (vectors/chain.json).
const RAW: &str = "0xf85f8001825208941111111111111111111111111111111111111111018026a045df4733a45ed06c5628f22221a73e0b2faa3959f649cc47e6c2a15c9792ae07a00ea422e4923de6e5b4c52d7fbd39046e96acf73b2037a5f11918ec6c2a64b40a";
const HASH: &str = "0xdff97f6d2d938656e056527357e2ee12f38c03923ab1d11bc556fb5cc123e578";

fn send() -> Call {
    send_without(&[])
}

fn send_without(sources: &[&str]) -> Call {
    Call::Broadcast {
        chain_id: 1,
        raw: RAW.into(),
        exclude_sources: sources.iter().map(|s| (*s).to_owned()).collect(),
    }
}

fn outcome(reply: &Reply) -> (BroadcastOutcome, Option<&str>) {
    match &reply.result {
        Ok(Success::Broadcast {
            outcome, source, ..
        }) => (*outcome, Some(source)),
        Err(_) => (reply.outcome.unwrap(), None),
        Ok(other) => panic!("{other:?}"),
    }
}

#[test]
fn an_accepted_attempt_is_sent() {
    let mut world = World::new(Bounds::default(), &[broadcaster(&["direct"], &["a", "b"])]);
    let id = world.submit(send(), None);
    let rpcs = world.rpcs();
    world.answer(
        rpcs[0].0,
        node_error(-32000, "nonce too low: next nonce 8, tx nonce 7"),
    );
    let rpcs = world.rpcs();
    // The hash compares as bytes, any case.
    world.answer(
        rpcs[1].0,
        ok(&format!(
            "\"{}\"",
            HASH.to_uppercase().replacen("0X", "0x", 1)
        )),
    );
    assert_eq!(
        outcome(world.reply(id)),
        (BroadcastOutcome::Sent, Some("direct"))
    );
    match &world.reply(id).result {
        Ok(Success::Broadcast { hash, .. }) => assert_eq!(hash.as_deref(), Some(HASH)),
        other => panic!("{other:?}"),
    }
}

#[test]
fn an_excluded_broadcaster_is_not_asked() {
    let order = ["myotis", "direct"];
    let mut world = World::new(Bounds::default(), &[broadcaster(&order, &["a"])]);
    world.machine.availability(1, true);
    let id = world.submit(send_without(&["myotis"]), None);
    let rpcs = world.rpcs();
    assert_eq!(rpcs[0].3, "eth_sendRawTransaction");
    world.answer(rpcs[0].0, ok(&format!("\"{HASH}\"")));
    assert_eq!(
        outcome(world.reply(id)),
        (BroadcastOutcome::Sent, Some("direct"))
    );

    // The same for the servers.
    let mut world = World::new(
        Bounds::default(),
        &[broadcaster(&["direct", "myotis"], &["a"])],
    );
    world.machine.availability(1, true);
    let id = world.submit(send_without(&["direct"]), None);
    let op = world.requests[0].0;
    world.answer(op, Answer::Myotis(MyotisReply::NotSent));
    assert_eq!(outcome(world.reply(id)), (BroadcastOutcome::NotSent, None));
    assert!(world.rpcs().is_empty());

    // With nobody left it wasn't sent, and the error says why.
    let id = world.submit(send_without(&["direct", "myotis"]), None);
    assert_eq!(outcome(world.reply(id)), (BroadcastOutcome::NotSent, None));
    match &world.reply(id).result {
        Err(ChainError::Thrown(thrown)) => assert_eq!(
            thrown.message.to_string_lossy(),
            "All transaction broadcasters failed (direct: excluded for this request; \
             myotis: excluded for this request)"
        ),
        other => panic!("{other:?}"),
    }
    assert!(world.rpcs().is_empty());
}

#[test]
fn refusals_alone_are_rejected_with_the_last_refusal() {
    let mut world = World::new(Bounds::default(), &[broadcaster(&["direct"], &["a", "b"])]);
    let id = world.submit(send(), None);
    let rpcs = world.rpcs();
    world.answer(rpcs[0].0, node_error(-32000, "nonce too low"));
    let rpcs = world.rpcs();
    world.answer(
        rpcs[1].0,
        node_error(-32000, "insufficient funds for gas * price + value"),
    );
    assert_eq!(outcome(world.reply(id)), (BroadcastOutcome::Rejected, None));
    match &world.reply(id).result {
        Err(ChainError::Thrown(thrown)) => assert_eq!(
            thrown.message.to_string_lossy(),
            "insufficient funds for gas * price + value"
        ),
        other => panic!("{other:?}"),
    }
}

#[test]
fn a_refusal_after_an_ambiguous_attempt_stops_and_is_uncertain() {
    let mut world = World::new(
        Bounds::default(),
        &[broadcaster(&["direct"], &["a", "b", "c"])],
    );
    let id = world.submit(send(), None);
    let rpcs = world.rpcs();
    world.answer(
        rpcs[0].0,
        Answer::Rpc {
            status: 502,
            body: Vec::new(),
        },
    );
    let rpcs = world.rpcs();
    world.answer(rpcs[1].0, node_error(-32000, "nonce too low"));
    // c is never asked: the refusal may be the first attempt's own doing.
    let sends = world
        .rpcs()
        .iter()
        .filter(|(.., m)| m == "eth_sendRawTransaction")
        .count();
    assert_eq!(sends, 2);
    // Reconciliation: the network doesn't know the hash.
    let lookup = world.rpcs().last().unwrap().clone();
    assert_eq!(lookup.3, "eth_getTransactionByHash");
    world.answer(lookup.0, ok("null"));
    assert_eq!(
        outcome(world.reply(id)),
        (BroadcastOutcome::Uncertain, Some("direct"))
    );
}

#[test]
fn reconciliation_finds_a_lost_reply() {
    let mut world = World::new(Bounds::default(), &[broadcaster(&["direct"], &["a"])]);
    let id = world.submit(send(), None);
    // The endpoint accepts, but its reply is lost: a timeout.
    world.run(5_000);
    let lookup = world.rpcs().last().unwrap().clone();
    assert_eq!(
        (lookup.1, lookup.3.as_str()),
        (5_000, "eth_getTransactionByHash")
    );
    world.answer(
        lookup.0,
        ok(&format!(r#"{{"hash":"{HASH}","nonce":"0x7"}}"#)),
    );
    assert_eq!(
        outcome(world.reply(id)),
        (BroadcastOutcome::Sent, Some("reconcile"))
    );
}

#[test]
fn nothing_sent_is_not_sent_with_todays_text() {
    let mut world = World::new(
        Bounds::default(),
        &[broadcaster(&["myotis", "direct"], &[])],
    );
    world.machine.availability(1, true);
    let id = world.submit(send(), None);
    let op = world.requests[0].0;
    world.answer(
        op,
        Answer::Myotis(MyotisReply::Failure(MyotisClass::NotRunning)),
    );
    assert_eq!(outcome(world.reply(id)), (BroadcastOutcome::NotSent, None));
    match &world.reply(id).result {
        Err(ChainError::Thrown(thrown)) => {
            assert_eq!(
                thrown.message.to_string_lossy(),
                "Ethereum Myotis client is not running"
            );
        }
        other => panic!("{other:?}"),
    }
    // A cancel before anything could be sent is `cancelled`, not sent...
    let bounds = Bounds {
        running: 1,
        ..Bounds::default()
    };
    let mut world = World::new(bounds, &[broadcaster(&["myotis", "direct"], &["a"])]);
    let id = world.submit(send(), None);
    let queued = world.submit(send(), None);
    world.machine.cancel(queued);
    world.collect();
    let reply = world.reply(queued);
    assert_eq!(
        (protocol(reply), reply.outcome),
        (Some(Protocol::Cancelled), Some(BroadcastOutcome::NotSent))
    );
    // ...but once an attempt is out, a cancel is uncertain.
    assert_eq!(world.rpcs().len(), 1);
    world.machine.cancel(id);
    world.collect();
    assert_eq!(
        outcome(world.reply(id)),
        (BroadcastOutcome::Uncertain, Some("direct"))
    );
}

#[test]
fn myotis_verdicts_end_the_loop() {
    // Either definite refusal ends the broadcast `rejected`, Direct never
    // asked, with the adapter's error as it threw it: its message, its
    // code, then its marker.
    for (kind, reason, code, marker) in [
        (
            MyotisRejection::Rejected,
            "nonce too low: next nonce 5, tx nonce 4",
            "-32000",
            r#""rejected""#,
        ),
        (
            MyotisRejection::InvalidParams,
            "invalid raw transaction: malformed type 0x2 transaction",
            "-32602",
            r#""invalid-params""#,
        ),
    ] {
        let mut world = World::new(
            Bounds::default(),
            &[broadcaster(&["myotis", "direct"], &["a"])],
        );
        world.machine.availability(1, true);
        let id = world.submit(send(), None);
        world.answer(
            world.requests[0].0,
            Answer::Myotis(MyotisReply::Rejected {
                reason: reason.into(),
                kind,
            }),
        );
        assert_eq!(outcome(world.reply(id)), (BroadcastOutcome::Rejected, None));
        assert!(world.rpcs().is_empty());
        match &world.reply(id).result {
            Err(ChainError::Thrown(thrown)) => {
                assert_eq!(thrown.message.to_string_lossy(), reason);
                let props: Vec<_> = thrown
                    .props
                    .iter()
                    .map(|(key, value)| (*key, value.clone()))
                    .collect();
                assert_eq!(
                    props,
                    [
                        ("code", Prop::Json(code.into())),
                        ("myotisRefusal", Prop::Json(marker.into())),
                    ]
                );
            }
            other => panic!("{other:?}"),
        }
    }
}

#[test]
fn attempts_stop_before_the_deadline_to_leave_room_for_reconciling() {
    let bounds = Bounds {
        deadline_ms: 30_000,
        ..Bounds::default()
    };
    let mut config = broadcaster(&["direct"], &["a"]);
    config.quorum.timeout_ms = Some("60000".into());
    let mut world = World::new(bounds, &[config]);
    let id = world.submit(send(), None);
    // The attempt hangs; at 20 s (10 s before the deadline) it is dropped
    // and counts as ambiguous, and the lookup runs.
    world.run(20_000);
    let rpcs = world.rpcs();
    assert_eq!(world.cancelled(rpcs[0].0), Some(20_000));
    assert_eq!(
        (rpcs[1].1, rpcs[1].3.as_str()),
        (20_000, "eth_getTransactionByHash")
    );
    // The lookup hangs too: at the deadline the outcome is uncertain.
    world.run(30_000);
    let reply = world.reply(id);
    assert_eq!(
        (outcome(reply), reply.settled),
        ((BroadcastOutcome::Uncertain, Some("direct")), 30_000)
    );
    // With no room at all, nothing is attempted.
    let id = world.submit(send(), Some(5_000));
    let reply = world.reply(id);
    assert_eq!(
        (protocol(reply), reply.outcome),
        (Some(Protocol::Deadline), Some(BroadcastOutcome::NotSent))
    );
}

// ---------------------------------------------------------------------------
// Replies

#[test]
fn a_reply_over_the_message_cap_is_too_large() {
    let bounds = Bounds {
        message_bytes: 1_000,
        ..Bounds::default()
    };
    let mut world = World::new(bounds, &[chain(1, &["direct"], &["a"], ("3", "2", "5000"))]);
    let id = world.submit(read(1, "eth_call", CALL), None);
    let (io, ..) = world.rpcs()[0].clone();
    world.answer(io, ok(&format!("\"0x{}\"", "ab".repeat(500))));
    assert_eq!(protocol(world.reply(id)), Some(Protocol::TooLarge));
}

#[test]
fn colibri_reverts_and_failures_carry_no_adapter_text() {
    let mut config = chain(1, &["colibri", "direct"], &[], ("3", "2", "5000"));
    config.prover = Some(Prover {
        endpoint: "p".into(),
        zk: false,
    });
    let mut world = World::new(Bounds::default(), &[config]);
    let id = world.submit(read(1, "eth_getBalance", BALANCE), None);
    let op = world.requests[0].0;
    world.answer(
        op,
        Answer::Colibri(ColibriReply::Revert {
            data: "0x08c379a0".into(),
            capacity: false,
            fault: false,
        }),
    );
    match &world.reply(id).result {
        Err(ChainError::Thrown(thrown)) => {
            assert_eq!(thrown.message.to_string_lossy(), "execution reverted");
            assert_eq!(thrown.code(), Some("3"));
            assert_eq!(
                thrown.prop("data").and_then(|d| d.json()),
                Some("\"0x08c379a0\"")
            );
        }
        other => panic!("{other:?}"),
    }
}

// ---------------------------------------------------------------------------
// The safety review's cases (PR #55): memory-budgets, verifier slots,
// response-caps and overall-deadline, each as a regression test.

fn colibri_chain(read: &[&str]) -> ChainConfig {
    ChainConfig {
        prover: Some(Prover {
            endpoint: "p".into(),
            zk: true,
        }),
        ..chain(1, read, &["a"], ("3", "2", "5000"))
    }
}

fn interactive(method: &str, params: &str, origin: &str) -> Call {
    Call::Read {
        chain_id: 1,
        method: method.into(),
        params: params.into(),
        options: ReadOptions {
            origin: Some(origin.into()),
            ..ReadOptions::default()
        },
    }
}

/// What a read holds once it has started and its first request has left:
/// its call and its standing room for its params.
fn standing(read: &[&str], params: &str) -> usize {
    let mut world = World::new(
        Bounds::default(),
        &[chain(1, read, &["a"], ("3", "2", "5000"))],
    );
    world.submit(self::read(1, "eth_call", params), None);
    world.machine.held()
}

#[test]
fn a_myotis_answer_over_the_budget_still_frees_its_slot() {
    // Main's one terminal reply ends the operation even when its payload
    // is over the request's budget: the slot is free again.
    let bounds = Bounds {
        request_bytes: 1_000,
        ..Bounds::default()
    };
    let mut world = World::new(bounds, &[chain(1, &["myotis"], &["a"], ("3", "2", "5000"))]);
    world.machine.availability(1, true);
    let id = world.submit(read(1, "eth_call", CALL), None);
    let io = world.requests[0].0;
    assert_eq!(world.machine.state_tables().myotis_slots, vec![(1, 1, 0)]);
    let payload = format!(r#"{{"result_hex":"0x{}"}}"#, "a".repeat(2_000));
    assert!(!world.answer(
        io,
        Answer::Myotis(MyotisReply::Read {
            payload,
            block_before: None,
            block_after: None,
        })
    ));
    assert_eq!(protocol(world.reply(id)), Some(Protocol::Budget));
    assert!(world.machine.state_tables().myotis_slots.is_empty());
    world.machine.set_output_backlog(0);
    world.collect();
    assert_eq!(world.machine.held(), 0);
}

#[test]
fn colibri_answers_over_the_budget_still_free_every_slot() {
    let bounds = Bounds {
        request_bytes: 1_000,
        ..Bounds::default()
    };
    let mut world = World::new(bounds, &[colibri_chain(&["colibri"])]);
    let ids: Vec<u64> = (0..8)
        .map(|i| {
            world.submit(
                interactive(
                    "eth_getBalance",
                    BALANCE,
                    &format!("https://app{i}.example"),
                ),
                None,
            )
        })
        .collect();
    assert_eq!(world.machine.state_tables().colibri_in_flight, 8);
    let ios: Vec<u64> = world.requests.iter().map(|r| r.0).collect();
    for io in ios {
        let result = format!("\"{}\"", "a".repeat(2_000));
        assert!(!world.answer(io, Answer::Colibri(ColibriReply::Result(result))));
    }
    for id in ids {
        assert_eq!(protocol(world.reply(id)), Some(Protocol::Budget));
    }
    let tables = world.machine.state_tables();
    assert_eq!(tables.colibri_in_flight, 0);
    assert!(tables.colibri_routes.is_empty());
}

#[test]
fn a_kept_colibri_revert_is_charged_while_it_lives() {
    // The revert is kept as the last error while Direct is asked: its data
    // is charged until the request ends.
    let mut world = World::new(Bounds::default(), &[colibri_chain(&["colibri", "direct"])]);
    let id = world.submit(read(1, "eth_getBalance", BALANCE), None);
    let before = world.machine.held();
    let data = format!("0x{}", "ab".repeat(400));
    world.answer(
        world.requests[0].0,
        Answer::Colibri(ColibriReply::Revert {
            data,
            capacity: false,
            fault: false,
        }),
    );
    assert!(!world.replied(id));
    assert_eq!(world.rpcs().len(), 1);
    assert!(
        world.machine.held() >= before + 802,
        "held {} after a kept 802-byte revert (before: {before})",
        world.machine.held()
    );
    world.answer(world.rpcs()[0].0, node_error(-32000, "boom"));
    world.machine.set_output_backlog(0);
    world.collect();
    assert!(world.replied(id));
    assert_eq!(world.machine.held(), 0);
}

#[test]
fn a_myotis_revert_counts_against_the_budget() {
    let base = standing(&["myotis"], CALL);
    let bounds = Bounds {
        request_bytes: base + 6_000,
        ..Bounds::default()
    };
    let mut world = World::new(bounds, &[chain(1, &["myotis"], &["a"], ("3", "2", "5000"))]);
    world.machine.availability(1, true);
    let id = world.submit(read(1, "eth_call", CALL), None);
    // The payload fits; its revert data's copies don't.
    let payload = format!(
        r#"{{"status":"revert","data_hex":"0x{}"}}"#,
        "ab".repeat(1_000)
    );
    world.answer(
        world.requests[0].0,
        Answer::Myotis(MyotisReply::Read {
            payload,
            block_before: None,
            block_after: None,
        }),
    );
    assert_eq!(protocol(world.reply(id)), Some(Protocol::Budget));
    assert!(world.machine.state_tables().myotis_slots.is_empty());
}

#[test]
fn replacement_decoding_growth_counts_against_the_budget() {
    // 5,000 invalid bytes decode to 15,000 bytes of U+FFFD: over 7,000.
    let bounds = Bounds {
        request_bytes: 7_000,
        ..Bounds::default()
    };
    let mut world = World::new(
        bounds,
        &[chain(1, &["quorum"], &["a", "b", "c"], ("3", "3", "5000"))],
    );
    let id = world.submit(read(1, "eth_call", CALL), None);
    let mut body = br#"{"result":""#.to_vec();
    body.extend(vec![0xff; 5_000]);
    body.extend(br#""}"#);
    world.answer(world.rpcs()[0].0, Answer::Rpc { status: 200, body });
    assert_eq!(protocol(world.reply(id)), Some(Protocol::Budget));
}

#[test]
fn queued_calls_count_and_admission_judges_the_new_one() {
    let bounds = Bounds {
        running: 1,
        waiting: 4,
        ..Bounds::default()
    };
    let mut world = World::new(bounds, &[chain(1, &["direct"], &["a"], ("3", "2", "5000"))]);
    let running = world.submit(read(1, "eth_call", CALL), None);
    let before = world.machine.held();
    let params = format!(
        r#"[{{"to":"0xabc","data":"0x{}"}},"latest"]"#,
        "ab".repeat(350)
    );
    let queued = world.submit(read(1, "eth_call", &params), None);
    assert_eq!(world.machine.waiting(), 1);
    // A waiting call holds its strings.
    assert!(world.machine.held() >= before + params.len());
    // The ledger is under the total, but not by enough for the new call.
    let room = bounds.total_bytes - world.machine.held();
    world.machine.set_output_backlog(room - params.len() / 2);
    let refused = world.submit(read(1, "eth_call", &params), None);
    assert_eq!(protocol(world.reply(refused)), Some(Protocol::Busy));
    // Its charge goes with it.
    world.machine.set_output_backlog(0);
    assert!(world.machine.cancel(queued));
    world.collect();
    assert_eq!(world.machine.held(), before);
    assert!(!world.replied(running));
}

#[test]
fn an_expired_call_starts_nothing() {
    for call in [read(1, "eth_call", CALL), Call::FeeQuote { chain_id: 1 }] {
        let mut world = World::new(
            Bounds::default(),
            &[chain(1, &["direct"], &["a"], ("3", "2", "5000"))],
        );
        // A configuration change: the reply carries the chain's generation.
        let mut changed = chain(1, &["direct"], &["b"], ("3", "2", "5000"));
        changed.display_name = "Changed".into();
        let generations = world.machine.configure(&[changed]);
        let id = world.submit(call, Some(0));
        let reply = world.reply(id);
        assert_eq!(protocol(reply), Some(Protocol::Deadline));
        assert_eq!(Some(&reply.generation), generations.get(&1));
        assert_ne!(reply.generation, 0);
        assert!(world.requests.is_empty(), "{:?}", world.requests);
    }
}

#[test]
fn a_broadcast_starts_no_attempt_at_its_cutoff() {
    let mut config = chain(1, &["direct"], &["a", "b", "c"], ("3", "2", "5000"));
    config.broadcast_order = vec!["direct".into()];
    let bounds = Bounds {
        deadline_ms: 15_000,
        ..Bounds::default()
    };
    let mut world = World::new(bounds, &[config]);
    world.submit(send(), None);
    world.run(5_000);
    let sends = world
        .rpcs()
        .into_iter()
        .filter(|r| r.3 == "eth_sendRawTransaction")
        .count();
    assert_eq!(sends, 1);
}

#[test]
fn a_read_asks_nothing_more_at_its_deadline() {
    let mut world = World::new(
        Bounds::default(),
        &[chain(1, &["direct"], &["a", "b"], ("3", "2", "5000"))],
    );
    let id = world.submit(read(1, "eth_call", CALL), Some(5_000));
    world.run(5_000);
    assert_eq!(protocol(world.reply(id)), Some(Protocol::Deadline));
    assert_eq!(world.rpcs().len(), 1);
}

#[test]
fn an_rpc_answer_over_its_cap_is_too_large_whatever_the_budget() {
    let bounds = Bounds {
        answer_bytes: 100,
        ..Bounds::default()
    };
    let mut world = World::new(bounds, &[chain(1, &["direct"], &["a"], ("3", "2", "5000"))]);
    let id = world.submit(read(1, "eth_call", CALL), None);
    world.answer(world.rpcs()[0].0, ok(&format!("\"{}\"", "a".repeat(200))));
    match &world.reply(id).result {
        Err(ChainError::Thrown(error)) => {
            assert_eq!(
                error.message.to_string_lossy(),
                "The RPC answer is too large"
            );
        }
        other => panic!("{other:?}"),
    }
}

#[test]
fn a_broadcast_answers_index_counts_and_ends_through_the_outcome_table() {
    // Under 2,500 bytes of body, but some 9,600 bytes of index: the attempt
    // was made, so the outcome is uncertain, never a refusal.
    let bounds = Bounds {
        request_bytes: 5_000,
        ..Bounds::default()
    };
    let mut world = World::new(bounds, &[broadcaster(&["direct"], &["a"])]);
    let id = world.submit(send(), None);
    let data = format!("[{}]", vec!["0"; 1_200].join(","));
    let body = format!(r#"{{"error":{{"code":-32000,"message":"nonce too low","data":{data}}}}}"#);
    assert!(body.len() < 5_000);
    world.answer(
        world.rpcs()[0].0,
        Answer::Rpc {
            status: 200,
            body: exact(body),
        },
    );
    // Ended at once by its budget, with no reconciliation: the attempt is
    // outstanding.
    assert_eq!(outcome(world.reply(id)).0, BroadcastOutcome::Uncertain);
    assert_eq!(world.reply(id).settled, 0);
    assert_eq!(world.rpcs().len(), 1);
}

#[test]
fn a_quorum_answers_index_counts_against_the_budget() {
    let bounds = Bounds {
        request_bytes: 5_000,
        ..Bounds::default()
    };
    let mut world = World::new(
        bounds,
        &[chain(1, &["quorum"], &["a", "b", "c"], ("3", "2", "5000"))],
    );
    let id = world.submit(read(1, "eth_call", CALL), None);
    let result = format!("[{}]", vec!["0"; 1_200].join(","));
    world.answer(world.rpcs()[0].0, ok(&result));
    assert_eq!(protocol(world.reply(id)), Some(Protocol::Budget));
}

/// Two servers' answers to a log query, and what the read gives out.
fn agreed(first: &str, second: &str) -> String {
    let mut world = World::new(
        Bounds::default(),
        &[chain(1, &["quorum"], &["a", "b"], ("2", "2", "5000"))],
    );
    let id = world.submit(read(1, "eth_getLogs", "[{}]"), None);
    for ((io, ..), answer) in world.rpcs().into_iter().zip([first, second]) {
        world.answer(io, ok(answer));
    }
    result(world.reply(id)).unwrap().to_owned()
}

#[test]
fn an_answer_has_each_key_once() {
    // The members agree on the last of a repeated key. A host that takes the
    // first would believe `a` alone.
    assert_eq!(
        agreed(
            r#"[{"data":"0xbad","n":1e2, "\u0064ata":"0x1"}]"#,
            r#"[{"data":"0x1","n":100}]"#
        ),
        r#"[{"data":"0x1","n":100}]"#
    );
    // Any other text stays as the first member wrote it.
    let plain = r#"[{"n":1e2, "data":"0x1"}]"#;
    assert_eq!(agreed(plain, r#"[{"data":"0x1","n":100}]"#), plain);

    // The proven receipt is checked for its last hash as well.
    let receipt =
        r#"{"transactionHash":"0x02","status":"0x1","transactionHash":"0x01","status":"0x0"}"#;
    for text in [receipt.to_owned(), format!(" \r\n\t{receipt}")] {
        let mut world = World::new(Bounds::default(), &[colibri_chain(&["colibri"])]);
        let id = world.submit(read(1, "eth_getTransactionReceipt", r#"["0x01"]"#), None);
        let (io, ..) = world.requests[0].clone();
        world.answer(io, Answer::Colibri(ColibriReply::Result(text)));
        assert_eq!(
            result(world.reply(id)),
            Some(r#"{"transactionHash":"0x01","status":"0x0"}"#)
        );
    }
}

#[test]
fn the_replys_copy_of_a_result_counts_against_the_budget() {
    let result = format!("\"0x{}\"", "ab".repeat(1_500));
    let body = format!(r#"{{"jsonrpc":"2.0","id":1,"result":{result}}}"#).len();
    let base = standing(&["direct"], CALL);
    // Room for the answer, but not for the answer and the reply's copy.
    for (extra, fits) in [(result.len() / 2, false), (result.len() + 512, true)] {
        let bounds = Bounds {
            request_bytes: base + body + extra,
            ..Bounds::default()
        };
        let mut world = World::new(bounds, &[chain(1, &["direct"], &["a"], ("3", "2", "5000"))]);
        let id = world.submit(read(1, "eth_call", CALL), None);
        world.answer(world.rpcs()[0].0, ok(&result));
        if fits {
            assert_eq!(self::result(world.reply(id)), Some(result.as_str()));
        } else {
            assert_eq!(protocol(world.reply(id)), Some(Protocol::Budget));
        }
    }
}

#[test]
fn adaptive_route_keys_are_bounded_in_bytes() {
    // Eight timed-out interactive reads, each with 100 addresses: the keys
    // keep a digest of the list, not the list.
    let mut world = World::new(
        Bounds::default(),
        &[chain(1, &["quorum"], &["a", "b", "c"], ("3", "2", "5000"))],
    );
    let addresses: Vec<String> = (0..100).map(|n| format!("\"0x{n:040x}\"")).collect();
    let params = format!(r#"[{{"address":[{}]}}]"#, addresses.join(","));
    for i in 0..8 {
        let origin = format!("https://app{i}.example");
        world.submit(interactive("eth_getLogs", &params, &origin), None);
        let now = world.machine.now();
        let ios: Vec<u64> = world
            .rpcs()
            .into_iter()
            .filter(|r| r.1 == now)
            .map(|r| r.0)
            .collect();
        for io in ios {
            world.answer(io, Answer::Failed(Transport::Timeout));
        }
    }
    let adaptive = world.machine.state_tables().adaptive;
    assert_eq!(adaptive.len(), 8);
    for (key, _) in &adaptive {
        assert!(key.len() < 160, "{key}");
        assert!(key.contains("\"sha256:"), "{key}");
    }
}

#[test]
fn every_terminal_path_keeps_a_possibly_sent_broadcast_uncertain() {
    for termination in ["cancel", "configure", "budget", "deadline"] {
        let bounds = Bounds {
            request_bytes: 1_000,
            ..Bounds::default()
        };
        let config = broadcaster(&["direct"], &["a"]);
        let mut world = World::new(bounds, std::slice::from_ref(&config));
        let id = world.submit(send(), None);
        match termination {
            "cancel" => {
                world.machine.cancel(id);
                world.collect();
            }
            "configure" => {
                let mut next = config;
                next.display_name = "changed".into();
                world.machine.configure(&[next]);
                world.collect();
            }
            "budget" => {
                let body = vec![b'a'; 2_000];
                world.answer(world.rpcs()[0].0, Answer::Rpc { status: 200, body });
            }
            _ => world.run(120_000),
        }
        assert_eq!(
            outcome(world.reply(id)).0,
            BroadcastOutcome::Uncertain,
            "{termination}"
        );
    }
}

#[test]
fn reconciliation_never_refuses() {
    for answer in [
        node_error(-32000, "nonce too low"),
        ok("null"),
        ok(r#"{"hash":"0x1234"}"#),
    ] {
        let mut world = World::new(Bounds::default(), &[broadcaster(&["direct"], &["a"])]);
        let id = world.submit(send(), None);
        world.run(5_000);
        let lookup = world.rpcs().last().unwrap().0;
        world.answer(lookup, answer);
        assert_eq!(outcome(world.reply(id)).0, BroadcastOutcome::Uncertain);
    }
}

// ---------------------------------------------------------------------------
// The safety review's second round (PR #55).

#[test]
fn a_myotis_waiter_that_ends_gives_its_place_up() {
    // A waiter dropped with its request leaves the queue at once, and the
    // slot passes on when the read in flight ends.
    for reason in ["cancel", "configure", "deadline"] {
        let config = chain(1, &["myotis"], &["a"], ("3", "2", "5000"));
        let mut world = World::new(Bounds::default(), std::slice::from_ref(&config));
        world.machine.availability(1, true);
        world.submit(read(1, "eth_call", CALL), None);
        let io = world.requests[0].0;
        let waiter = world.submit(read(1, "eth_call", CALL), Some(1_000));
        assert_eq!(world.machine.state_tables().myotis_slots, vec![(1, 1, 1)]);
        match reason {
            "cancel" => {
                world.machine.cancel(waiter);
                world.collect();
            }
            "configure" => {
                let mut next = config;
                next.display_name = "Changed".into();
                world.machine.configure(&[next]);
                world.collect();
            }
            _ => world.run(1_000),
        }
        assert!(world.replied(waiter), "{reason}");
        assert_eq!(
            world.machine.state_tables().myotis_slots,
            vec![(1, 1, 0)],
            "{reason}"
        );
        world.answer(io, Answer::Myotis(MyotisReply::Failure(MyotisClass::Error)));
        assert!(
            world.machine.state_tables().myotis_slots.is_empty(),
            "{reason}"
        );
        // The next read takes the slot at once.
        let before = world.requests.len();
        world.submit(read(1, "eth_call", CALL), None);
        assert!(
            matches!(
                world.requests.get(before),
                Some((_, _, Request::Verified(VerifiedOp::MyotisRead { .. }), _))
            ),
            "{reason}"
        );
    }
}

#[test]
fn a_myotis_slot_granted_to_a_request_over_its_budget_passes_on() {
    // The waiter is granted the slot, then crosses the total budget
    // reserving its operation's copy of its call: the slot is freed with
    // it, never dispatched.
    let bounds = Bounds::default();
    let mut world = World::new(bounds, &[chain(1, &["myotis"], &["a"], ("3", "2", "5000"))]);
    world.machine.availability(1, true);
    let first = world.submit(read(1, "eth_call", CALL), None);
    let io = world.requests[0].0;
    let large = format!(
        r#"[{{"to":"0xabc","data":"0x{}"}},"latest"]"#,
        "ab".repeat(2_000)
    );
    let waiter = world.submit(read(1, "eth_call", &large), None);
    assert_eq!(world.machine.state_tables().myotis_slots, vec![(1, 1, 1)]);
    // Unwritten output leaves 3,000 bytes of the total: room for the first
    // read's answer and its work, not for the waiter's 4 KB call copy.
    world
        .machine
        .set_output_backlog(bounds.total_bytes - world.machine.held() - 3_000);
    world.answer(
        io,
        Answer::Myotis(MyotisReply::Read {
            payload: r#"{"result_hex":"0x1"}"#.into(),
            block_before: None,
            block_after: None,
        }),
    );
    assert_eq!(result(world.reply(first)), Some(r#""0x1""#));
    assert_eq!(protocol(world.reply(waiter)), Some(Protocol::Budget));
    assert_eq!(world.requests.len(), 1);
    assert!(world.machine.state_tables().myotis_slots.is_empty());
}

#[test]
fn a_broadcast_answer_stays_charged_while_its_error_is_copied() {
    // The body and the copy of its error's 3,000-byte data coexist: over
    // 5,000 together, though each fits. The attempt is outstanding, so the
    // outcome is uncertain, never a refusal.
    let bounds = Bounds {
        request_bytes: 5_000,
        ..Bounds::default()
    };
    let mut world = World::new(bounds, &[broadcaster(&["direct"], &["a"])]);
    let id = world.submit(send(), None);
    let data = format!("\"0x{}\"", "ab".repeat(1_500));
    let body = format!(r#"{{"error":{{"code":-32000,"message":"nonce too low","data":{data}}}}}"#);
    assert!(body.len() < 5_000);
    world.answer(
        world.rpcs()[0].0,
        Answer::Rpc {
            status: 200,
            body: exact(body),
        },
    );
    assert_eq!(outcome(world.reply(id)).0, BroadcastOutcome::Uncertain);
    assert_eq!(world.reply(id).settled, 0);
    assert_eq!(world.rpcs().len(), 1);
}

#[test]
fn a_fee_quotes_codec_work_counts_against_the_budget() {
    // A gas price of 1,000 nulls fits as an answer; the codec's index of it
    // does not. The gas price is read as it arrives, before the hint is
    // asked for, so the request ends there.
    let gas = format!("[{}]", vec!["null"; 1_000].join(","));
    let priority = format!("\"{}\"", "a".repeat(9_000));
    let bounds = Bounds {
        request_bytes: gas.len() + 1_000,
        ..Bounds::default()
    };
    let mut world = World::new(bounds, &[chain(1, &["direct"], &["a"], ("3", "2", "5000"))]);
    let id = world.submit(Call::FeeQuote { chain_id: 1 }, None);
    world.answer(world.rpcs()[0].0, ok(&gas));
    assert_eq!(protocol(world.reply(id)), Some(Protocol::Budget));
    assert_eq!(world.rpcs().len(), 1);
    // Within the default budget the codec's answer is today's, once the
    // hint's exchange has ended.
    let mut world = World::new(
        Bounds::default(),
        &[chain(1, &["direct"], &["a"], ("3", "2", "5000"))],
    );
    let id = world.submit(Call::FeeQuote { chain_id: 1 }, None);
    world.answer(world.rpcs()[0].0, ok(&gas));
    assert!(!world.replied(id));
    world.answer(world.rpcs()[1].0, ok(&priority));
    match &world.reply(id).result {
        Err(ChainError::Thrown(error)) => assert!(
            error
                .message
                .to_string_lossy()
                .contains("Cannot convert ,,,"),
            "{:?}",
            error.message
        ),
        other => panic!("{other:?}"),
    }
}

#[test]
fn a_queued_error_reply_counts_its_utf16_message() {
    let mut world = World::new(
        Bounds::default(),
        &[chain(1, &["direct"], &["a"], ("3", "2", "5000"))],
    );
    let id = world.submit(read(1, "eth_call", CALL), None);
    let io = world.rpcs()[0].0;
    assert!(
        world
            .machine
            .complete(io, node_error(-32000, &"a".repeat(3_000)))
    );
    world.machine.poll();
    assert_eq!(world.machine.running(), 0);
    // 3,000 units of UTF-16 in the queue: at least 6,000 bytes.
    assert!(world.machine.held() >= 6_000, "{}", world.machine.held());
    let replies = world.machine.take_replies();
    match &replies.iter().find(|r| r.id == id).unwrap().result {
        Err(ChainError::Thrown(error)) => assert_eq!(error.message.len(), 3_000),
        other => panic!("{other:?}"),
    }
    world.machine.set_output_backlog(0);
    assert_eq!(world.machine.held(), 0);
}

// ---------------------------------------------------------------------------
// The safety review's third round (PR #55). The hash and fee conversion
// peaks are measured in their own processes: `tests/peak_hash.rs`,
// `tests/peak_fee.rs`.

#[test]
fn a_node_errors_message_holds_what_was_reserved_for_it() {
    // The message is built in a buffer of exactly its length: the
    // reservation, its length in UTF-16, covers what it holds.
    let message = "a".repeat(131_073);
    let body = format!(r#"{{"error":{{"code":-32000,"message":"{message}"}}}}"#);
    let decoded = fc_chain::decode_answer(200, body.into_bytes()).unwrap();
    let fc_chain::Outcome::NodeError(error) = decoded.outcome() else {
        panic!("not a node error");
    };
    assert_eq!(error.message.len(), 131_073);
    assert_eq!(error.message.heap_bytes(), 2 * error.message.len());
}

#[test]
fn an_oversized_hash_answer_stays_ambiguous() {
    // A result of "0x" and 4 MiB of hex is another hash, read without
    // copies: the attempt is ambiguous and the core reconciles.
    let mut world = World::new(Bounds::default(), &[broadcaster(&["direct"], &["a"])]);
    let id = world.submit(send(), None);
    world.answer(
        world.rpcs()[0].0,
        ok(&format!("\"0x{}\"", "a".repeat(4 * 1024 * 1024))),
    );
    assert!(!world.replied(id));
    let lookup = world.rpcs()[1].clone();
    assert_eq!(lookup.3, "eth_getTransactionByHash");
    world.answer(lookup.0, ok("null"));
    assert_eq!(
        outcome(world.reply(id)),
        (BroadcastOutcome::Uncertain, Some("direct"))
    );
}

// ---------------------------------------------------------------------------
// Transaction lookups and Colibri's verifier faults (design 0005, Colibri;
// freedom-browser #752). The replay holds main's cases; these pin the
// edges of the mined test and of the fault record.

/// Whether Direct's answer to `eth_getTransactionByHash` goes on to
/// Colibri for its proof.
fn sent_for_proof(result: &str) -> bool {
    let mut world = World::new(Bounds::default(), &[colibri_chain(&["colibri", "direct"])]);
    let id = world.submit(read(1, "eth_getTransactionByHash", r#"["0x01"]"#), None);
    let (io, ..) = world.rpcs()[0].clone();
    world.answer(io, ok(result));
    let proof = world
        .requests
        .iter()
        .any(|(_, _, request, _)| matches!(request, Request::Verified(_)));
    assert_eq!(world.replied(id), !proof, "{result}");
    proof
}

#[test]
fn a_transaction_is_mined_when_its_last_block_members_are_set() {
    assert!(sent_for_proof(r#"{"blockNumber":"0x1","blockHash":"0x2"}"#));
    // The last of duplicate members counts, as JSON.parse keeps it.
    assert!(sent_for_proof(
        r#"{"blockNumber":null,"blockHash":"0x2","blockNumber":"0x1"}"#
    ));
    assert!(!sent_for_proof(
        r#"{"blockNumber":"0x1","blockHash":"0x2","blockNumber":null}"#
    ));
    // `!= null`: any other value is set, `false` and `0` included.
    assert!(sent_for_proof(r#"{"blockNumber":0,"blockHash":false}"#));
    for result in [
        "null",
        r#"{"blockNumber":"0x1"}"#,
        r#"{"blockNumber":"0x1","blockHash":null}"#,
        r#""0x1""#,
        r#"["0x1","0x2"]"#,
        "7",
    ] {
        assert!(!sent_for_proof(result), "{result}");
    }
}

#[test]
fn a_colibri_reply_over_the_message_cap_is_no_answer_and_no_fault() {
    let mut world = World::new(Bounds::default(), &[colibri_chain(&["colibri", "direct"])]);
    let fault = || {
        Answer::Colibri(ColibriReply::Failure {
            class: fc_chain::machine::ColibriClass::Error,
            fault: true,
        })
    };
    let too_large = Answer::Colibri(ColibriReply::Failure {
        class: fc_chain::machine::ColibriClass::TooLarge,
        fault: false,
    });
    for answer in [fault(), too_large] {
        world.submit(read(1, "eth_getBalance", BALANCE), None);
        let (op, ..) = world.requests.last().cloned().unwrap();
        world.answer(op, answer);
        let (io, ..) = world.rpcs().last().cloned().unwrap();
        world.answer(io, ok(r#""0x1""#));
    }
    // One fault, kept: `too_large` neither counted nor cleared it.
    let faults = world.machine.state_tables().colibri_faults;
    assert_eq!(faults.len(), 1);
    assert_eq!(faults[0].0, "1 eth_getBalance");
    assert_eq!(faults[0].1.faults.len(), 1);
    assert!(world.machine.take_backed_off().is_empty());
    // A second fault starts the cooldown, which the driver logs.
    world.submit(read(1, "eth_getBalance", BALANCE), None);
    let (op, ..) = world.requests.last().cloned().unwrap();
    world.answer(op, fault());
    let started = world.machine.take_backed_off();
    assert_eq!(started.len(), 1);
    assert_eq!(
        (
            started[0].chain_id,
            started[0].method.as_str(),
            started[0].cooldown_ms
        ),
        (1, "eth_getBalance", 60_000)
    );
}

// fee-combination (design 0005, B: combining Direct's quotes): the
// collection's machine tests, `boundary-fee-combine-*`.

/// A chain for B: `read` order, endpoints `rpc`, `configured` 5 s, and a
/// prover when `prover`.
fn fee_chain(read: &[&str], rpc: &[&str], prover: bool) -> ChainConfig {
    ChainConfig {
        prover: prover.then(|| Prover {
            endpoint: "p".into(),
            zk: true,
        }),
        ..chain(1, read, rpc, ("3", "2", "5000"))
    }
}

const FEE: Call = Call::FeeQuote { chain_id: 1 };

/// A legacy endpoint's answer to the hint: the node doesn't know it.
fn no_hint() -> Answer {
    node_error(-32601, "the method eth_maxPriorityFeePerGas does not exist")
}

fn eip1559(base_fee: &str, priority: &str, max_fee: &str, effective: &str, answered: u8) -> String {
    format!(
        r#"{{"type":"eip1559","baseFee":"{base_fee}","maxPriorityFeePerGas":"{priority}","maxFeePerGas":"{max_fee}","effectiveGasPrice":"{effective}","source":"direct","verified":false,"answered":{answered}}}"#
    )
}

fn legacy(gas_price: &str, answered: u8) -> String {
    format!(
        r#"{{"type":"legacy","gasPrice":"{gas_price}","effectiveGasPrice":"{gas_price}","source":"direct","verified":false,"answered":{answered}}}"#
    )
}

fn quote_json(reply: &Reply) -> String {
    match &reply.result {
        Ok(Success::FeeQuote(quote)) => quote.to_json(),
        other => panic!("{other:?}"),
    }
}

/// `n` gwei as a hex quantity, the way nodes write fees.
fn g(n: u64) -> String {
    format!("0x{:x}", u128::from(n) * 1_000_000_000)
}

/// `n` gwei and a fraction (`tenths` of a gwei more), in decimal wei.
fn wei(n: u64, tenths: u64) -> String {
    (u128::from(n) * 1_000_000_000 + u128::from(tenths) * 100_000_000).to_string()
}

/// A block without a base fee: an endpoint's quote from it is legacy.
const NO_BASE_FEE: &str = r#"{"number":"0x10"}"#;

/// A verified header with `base_fee` (hex), or none.
fn header(base_fee: Option<&str>) -> Answer {
    let base_fee = base_fee.map_or_else(String::new, |fee| format!(r#","baseFeePerGas":"{fee}""#));
    Answer::Colibri(ColibriReply::Result(format!(
        r#"{{"number":"0x1312d00","timestamp":"0x6553f100","hash":"0xab"{base_fee}}}"#
    )))
}

/// What a combined EIP-1559 quote pays per gas at `base_fee`:
/// min(M, base fee + P).
fn pays(quote: &str, base_fee: u128) -> u128 {
    let value: serde_json::Value = serde_json::from_str(quote).unwrap();
    let field = |key: &str| value[key].as_str().unwrap().parse::<u128>().unwrap();
    match value["type"].as_str().unwrap() {
        "eip1559" => field("maxFeePerGas").min(base_fee + field("maxPriorityFeePerGas")),
        _ => field("gasPrice"),
    }
}

impl World {
    /// The io id of the latest `method` exchange with `endpoint`.
    fn rpc_to(&self, endpoint: &str, method: &str) -> u64 {
        self.rpcs()
            .iter()
            .rev()
            .find(|(_, _, e, m)| e == endpoint && m == method)
            .map(|(id, ..)| *id)
            .unwrap_or_else(|| panic!("no {method} to {endpoint}"))
    }

    /// The `(endpoint, method, at)` of every exchange, in order.
    fn asked(&self) -> Vec<(String, String, u64)> {
        self.rpcs()
            .into_iter()
            .map(|(_, at, endpoint, method)| (endpoint, method, at))
            .collect()
    }

    /// The verified header reads: `(io id, at)`.
    fn header_reads(&self) -> Vec<(u64, u64)> {
        self.requests
            .iter()
            .filter_map(|(id, at, request, _)| match request {
                Request::Verified(VerifiedOp::Colibri { method, params, .. })
                    if method == "eth_getBlockByNumber" =>
                {
                    assert_eq!(params, r#"["latest",false]"#);
                    Some((*id, *at))
                }
                _ => None,
            })
            .collect()
    }

    /// Answers `endpoint`'s gas price, then its hint (`None`: it has none).
    /// A hint that can't price a quote has the endpoint ask for its block:
    /// it is answered without a base fee, so the quote is legacy.
    fn quote_from(&mut self, endpoint: &str, gas: &str, priority: Option<&str>) {
        self.answer(
            self.rpc_to(endpoint, "eth_gasPrice"),
            ok(&format!("\"{gas}\"")),
        );
        let hint = self.rpc_to(endpoint, "eth_maxPriorityFeePerGas");
        self.answer(
            hint,
            priority.map_or_else(no_hint, |p| ok(&format!("\"{p}\""))),
        );
        if let Some(block) = self.rpc_to_opt(endpoint, "eth_getBlockByNumber") {
            self.answer(block, ok(NO_BASE_FEE));
        }
    }

    /// The io id of the latest `method` exchange with `endpoint`, if any.
    fn rpc_to_opt(&self, endpoint: &str, method: &str) -> Option<u64> {
        self.rpcs()
            .iter()
            .rev()
            .find(|(_, _, e, m)| e == endpoint && m == method)
            .map(|(id, ..)| *id)
    }

    /// Answers `endpoint`'s gas price, its missing hint, and then its block
    /// with `block` (or a failed read).
    fn quote_with_block(&mut self, endpoint: &str, gas: &str, block: Option<&str>) {
        self.answer(
            self.rpc_to(endpoint, "eth_gasPrice"),
            ok(&format!("\"{gas}\"")),
        );
        self.answer(self.rpc_to(endpoint, "eth_maxPriorityFeePerGas"), no_hint());
        let read = self.rpc_to(endpoint, "eth_getBlockByNumber");
        self.answer(
            read,
            block.map_or_else(|| node_error(-32000, "block unavailable"), ok),
        );
    }
}

#[test]
fn boundary_fee_combine_three_successes() {
    let mut world = World::new(
        Bounds::default(),
        &[fee_chain(&["direct"], &["a", "b", "c", "d"], false)],
    );
    let id = world.submit(FEE, None);
    // The first three start together; the fourth is never asked.
    let started: Vec<_> = world.asked();
    assert_eq!(
        started,
        ["a", "b", "c"].map(|e| (e.to_owned(), "eth_gasPrice".to_owned(), 0))
    );
    world.quote_from("a", &g(100), Some(&g(10)));
    world.quote_from("b", &g(120), Some(&g(5)));
    assert!(!world.replied(id));
    world.quote_from("c", &g(110), Some(&g(20)));
    // M: 190, 235, 200 gwei; P: 10, 5, 20.
    assert_eq!(
        quote_json(world.reply(id)),
        eip1559(&wei(92, 5), &wei(5, 0), &wei(190, 0), &wei(97, 5), 3)
    );
    assert_eq!(world.reply(id).settled, 0);
    assert!(world.asked().iter().all(|(e, ..)| e != "d"));
    assert!(world.cancels.is_empty());
}

#[test]
fn boundary_fee_combine_independent_minima() {
    for (answers, want) in [
        // M − P odd: hints of 60,000,001 and 60,000,000 wei at 1 gwei.
        (
            [
                (g(1), "0x3938701".to_owned()),
                (g(1), "0x3938700".to_owned()),
            ],
            eip1559("939999999", "60000000", "1939999999", "999999999", 2),
        ),
        // The raw-minima trap: 100/10 with 100/9 gwei gives M = 190, not
        // 191.
        (
            [(g(100), g(10)), (g(100), g(9))],
            eip1559(&wei(90, 5), &wei(9, 0), &wei(190, 0), &wei(99, 5), 2),
        ),
        // Tips under the floor: both 0.05 gwei.
        (
            [(g(1), "0x3e8".to_owned()), (g(2), "0x0".to_owned())],
            eip1559("999999000", "50000000", "2049998000", "1049999000", 2),
        ),
    ] {
        let mut world = World::new(
            Bounds::default(),
            &[fee_chain(&["direct"], &["a", "b"], false)],
        );
        let id = world.submit(FEE, None);
        world.quote_from("a", &answers[0].0, Some(&answers[0].1));
        world.quote_from("b", &answers[1].0, Some(&answers[1].1));
        assert_eq!(quote_json(world.reply(id)), want);
    }
}

#[test]
fn boundary_fee_combine_all_legacy() {
    let mut world = World::new(
        Bounds::default(),
        &[fee_chain(&["direct", "colibri"], &["a", "b", "c"], true)],
    );
    let id = world.submit(FEE, None);
    world.quote_from("a", &g(16), None);
    // A hint above the gas price, and a negative one, are priced from the
    // endpoints' blocks, which have no base fee: legacy quotes.
    world.quote_from("b", &g(12), Some(&g(13)));
    world.quote_from("c", &g(20), Some("-1"));
    // All legacy: the lowest signed gas price, 12 gwei with the headroom,
    // without waiting for the header.
    assert_eq!(quote_json(world.reply(id)), legacy("15050000000", 3));
    assert_eq!(world.header_reads().len(), 1);
}

/// The boundary case combined as EIP-1559: an EIP-1559 100/1 gwei (M =
/// 199) and a legacy 1000 gwei (signed 1250.05).
fn boundary_eip1559() -> String {
    eip1559(&wei(99, 0), &wei(1, 0), &wei(199, 0), &wei(100, 0), 2)
}

/// The boundary case combined as legacy: the headroom of the lowest raw
/// gas price, 100 gwei.
fn boundary_legacy() -> String {
    legacy("125050000000", 2)
}

#[test]
fn boundary_fee_combine_mixed_with_a_verified_header() {
    // The boundary case: an EIP-1559 100/1 gwei (M = 199) and a legacy
    // 1000 gwei.
    let mut world = World::new(
        Bounds::default(),
        &[fee_chain(&["direct", "colibri"], &["a", "b"], true)],
    );
    let id = world.submit(FEE, None);
    // The header read starts with the collection, after its first
    // exchanges.
    let reads = world.header_reads();
    assert_eq!(reads.len(), 1);
    assert_eq!(world.requests.last().map(|r| r.0), Some(reads[0].0));
    world.quote_from("a", &g(100), Some(&g(1)));
    world.quote_from("b", &g(1000), None);
    // Mixed: the combination waits for the header, which arrives after the
    // collection ended.
    world.run(300);
    assert!(!world.replied(id));
    world.answer(reads[0].0, header(Some("0x7")));
    let reply = world.reply(id);
    assert_eq!(reply.settled, 300);
    let quote = quote_json(reply);
    assert_eq!(quote, boundary_eip1559());
    // If the base fee falls to 1 gwei, it pays 2 per gas, as the honest one
    // would.
    assert_eq!(pays(&quote, 1_000_000_000), 2_000_000_000);
    // Any base fee shows EIP-1559, zero and 256 bits included.
    let widest = format!("0x{}", "f".repeat(64));
    for base_fee in ["0x0", widest.as_str()] {
        let mut world = World::new(
            Bounds::default(),
            &[fee_chain(&["direct", "colibri"], &["a", "b"], true)],
        );
        let id = world.submit(FEE, None);
        world.quote_from("a", &g(100), Some(&g(1)));
        world.quote_from("b", &g(1000), None);
        world.answer(world.header_reads()[0].0, header(Some(base_fee)));
        assert_eq!(
            quote_json(world.reply(id)),
            boundary_eip1559(),
            "{base_fee}"
        );
    }
}

#[test]
fn boundary_fee_combine_mixed_without_a_verified_header() {
    // The boundary case without a verified header: legacy at the headroom
    // of G = 100 gwei, which pays 125.05 at a base fee of 1.
    let malformed = [
        // A base fee with a leading zero, an upper-case digit, a number
        // that is no quantity, and no header at all.
        r#"{"number":"0x10","timestamp":"0x10","baseFeePerGas":"0x07"}"#,
        r#"{"number":"0x10","timestamp":"0x10","baseFeePerGas":"0xA"}"#,
        r#"{"number":16,"timestamp":"0x10","baseFeePerGas":"0x7"}"#,
        r#"{"number":"0x10","baseFeePerGas":"0x7"}"#,
        r#"{"number":"0x10","timestamp":"0x10","baseFeePerGas":null}"#,
        // Wider than 256 bits, and a number wider than 64.
        r#"{"number":"0x10","timestamp":"0x10","baseFeePerGas":"0x10000000000000000000000000000000000000000000000000000000000000000"}"#,
        r#"{"number":"0x10000000000000000","timestamp":"0x10","baseFeePerGas":"0x7"}"#,
        "null",
        r#"["0x7"]"#,
    ];
    let mut cases: Vec<(ChainConfig, Option<Answer>)> = vec![
        // No prover: no header is read.
        (fee_chain(&["direct", "colibri"], &["a", "b"], false), None),
        // Colibri out of the read order.
        (fee_chain(&["direct"], &["a", "b"], true), None),
        // A failed header.
        (
            fee_chain(&["direct", "colibri"], &["a", "b"], true),
            Some(Answer::Colibri(ColibriReply::Failure {
                class: fc_chain::machine::ColibriClass::Error,
                fault: false,
            })),
        ),
        // `undefined`.
        (
            fee_chain(&["direct", "colibri"], &["a", "b"], true),
            Some(Answer::Colibri(ColibriReply::Undefined)),
        ),
        // A header without a base fee: a chain without EIP-1559.
        (
            fee_chain(&["direct", "colibri"], &["a", "b"], true),
            Some(header(None)),
        ),
    ];
    for text in malformed {
        cases.push((
            fee_chain(&["direct", "colibri"], &["a", "b"], true),
            Some(Answer::Colibri(ColibriReply::Result(text.into()))),
        ));
    }
    for (config, answer) in cases {
        let mut world = World::new(Bounds::default(), &[config]);
        let id = world.submit(FEE, None);
        world.quote_from("a", &g(100), Some(&g(1)));
        world.quote_from("b", &g(1000), None);
        match answer {
            None => assert!(world.header_reads().is_empty()),
            Some(answer) => {
                assert!(!world.replied(id));
                world.answer(world.header_reads()[0].0, answer);
            }
        }
        let quote = quote_json(world.reply(id));
        assert_eq!(quote, boundary_legacy());
        assert_eq!(pays(&quote, 1_000_000_000), 125_050_000_000);
    }
}

#[test]
fn boundary_fee_combine_mixed_waits_for_the_header_within_colibris_budget() {
    let mut world = World::new(
        Bounds::default(),
        &[fee_chain(&["direct", "colibri"], &["a", "b"], true)],
    );
    let id = world.submit(FEE, None);
    world.quote_from("a", &g(100), Some(&g(1)));
    world.quote_from("b", &g(1000), None);
    // Colibri's budget is `configured`: at 5 s the header has failed, and
    // the quote is legacy. The operation keeps its slot until main's reply.
    world.run(4_999);
    assert!(!world.replied(id));
    world.run(5_000);
    assert_eq!(world.reply(id).settled, 5_000);
    assert_eq!(quote_json(world.reply(id)), boundary_legacy());
    assert_eq!(world.machine.state_tables().colibri_in_flight, 1);
    let (read, _) = world.header_reads()[0];
    assert!(!world.machine.wants(read));
    world.machine.complete_unread(read);
    world.collect();
    assert_eq!(world.machine.state_tables().colibri_in_flight, 0);
}

/// 100/10 with 100/9 gwei: M = 190, P = 9.
fn trap() -> String {
    eip1559(&wei(90, 5), &wei(9, 0), &wei(190, 0), &wei(99, 5), 2)
}

#[test]
fn boundary_fee_combine_header_dropped_when_not_mixed() {
    let mut world = World::new(
        Bounds::default(),
        &[fee_chain(&["direct", "colibri"], &["a", "b"], true)],
    );
    let id = world.submit(FEE, None);
    world.quote_from("a", &g(100), Some(&g(10)));
    world.quote_from("b", &g(100), Some(&g(9)));
    // All EIP-1559: nothing waits for the header.
    assert_eq!(world.reply(id).settled, 0);
    assert_eq!(quote_json(world.reply(id)), trap());
    // Its operation keeps its slot until main's reply, which is dropped.
    assert_eq!(world.machine.state_tables().colibri_in_flight, 1);
    let (read, _) = world.header_reads()[0];
    world.run(200);
    assert!(!world.machine.wants(read));
    world.answer(read, header(Some("0x1")));
    assert_eq!(world.machine.state_tables().colibri_in_flight, 0);
    assert_eq!(world.replies.iter().filter(|r| r.id == id).count(), 1);
}

#[test]
fn boundary_fee_combine_header_with_colibri_first_in_the_order() {
    // Today's default order, Myotis not ready: Colibri has no quote of its
    // own (it doesn't serve eth_gasPrice, main's #1046), so Direct's
    // collection reads the header at once.
    let mut world = World::new(
        Bounds::default(),
        &[fee_chain(
            &["myotis", "colibri", "direct"],
            &["a", "b"],
            true,
        )],
    );
    let id = world.submit(FEE, None);
    assert!(!world.requests.iter().any(|(_, _, request, _)| matches!(
        request,
        Request::Verified(VerifiedOp::Colibri { method, .. }) if method != "eth_getBlockByNumber"
    )));
    assert_eq!(world.header_reads().len(), 1);
    world.quote_from("a", &g(100), Some(&g(1)));
    world.quote_from("b", &g(1000), None);
    world.answer(world.header_reads()[0].0, header(Some("0x1")));
    assert_eq!(quote_json(world.reply(id)), boundary_eip1559());
}

#[test]
fn boundary_fee_combine_partial_failures() {
    // One fails after another answered: no replacement, two combine.
    let mut world = World::new(
        Bounds::default(),
        &[fee_chain(&["direct"], &["a", "b", "c", "d"], false)],
    );
    let id = world.submit(FEE, None);
    world.quote_from("b", &g(100), Some(&g(10)));
    world.answer(
        world.rpc_to("a", "eth_gasPrice"),
        Answer::Rpc {
            status: 500,
            body: Vec::new(),
        },
    );
    world.quote_from("c", &g(120), Some(&g(5)));
    assert_eq!(
        quote_json(world.reply(id)),
        eip1559(&wei(92, 5), &wei(5, 0), &wei(190, 0), &wei(97, 5), 2)
    );
    assert!(world.asked().iter().all(|(e, ..)| e != "d"));

    // A failure before any answer is replaced by the next endpoint.
    let mut world = World::new(
        Bounds::default(),
        &[fee_chain(&["direct"], &["a", "b", "c", "d"], false)],
    );
    let id = world.submit(FEE, None);
    world.run(100);
    world.answer(
        world.rpc_to("a", "eth_gasPrice"),
        node_error(-32000, "a is down"),
    );
    assert_eq!(
        world.asked().last(),
        Some(&("d".to_owned(), "eth_gasPrice".to_owned(), 100))
    );
    world.quote_from("b", &g(100), Some(&g(10)));
    world.quote_from("c", &g(120), Some(&g(5)));
    world.quote_from("d", &g(110), Some(&g(20)));
    assert_eq!(
        quote_json(world.reply(id)),
        eip1559(&wei(92, 5), &wei(5, 0), &wei(190, 0), &wei(97, 5), 3)
    );

    // An unparseable hint fails its endpoint (today's codec); the others
    // combine.
    let mut world = World::new(
        Bounds::default(),
        &[fee_chain(&["direct"], &["a", "b", "c"], false)],
    );
    let id = world.submit(FEE, None);
    world.quote_from("b", &g(100), Some(&g(10)));
    world.quote_from("a", "0x10", Some("-0x1"));
    world.quote_from("c", &g(100), Some(&g(9)));
    assert_eq!(quote_json(world.reply(id)), trap());
}

#[test]
fn boundary_fee_combine_all_failing_with_the_last_error() {
    // Every endpoint is reached, as today's walk does: a, b, c at once,
    // then d and e as failures replace them.
    let mut world = World::new(
        Bounds::default(),
        &[fee_chain(&["direct"], &["a", "b", "c", "d", "e"], false)],
    );
    let id = world.submit(FEE, None);
    world.answer(
        world.rpc_to("a", "eth_gasPrice"),
        node_error(-32000, "a down"),
    );
    world.answer(
        world.rpc_to("b", "eth_gasPrice"),
        node_error(-32000, "b down"),
    );
    world.run(100);
    world.answer(
        world.rpc_to("d", "eth_gasPrice"),
        node_error(-32000, "d down"),
    );
    world.run(200);
    // In one tick, the higher registry index's error is the last: e's,
    // though c's arrives after it.
    world.answer(
        world.rpc_to("e", "eth_gasPrice"),
        node_error(-32000, "e down"),
    );
    world.answer(
        world.rpc_to("c", "eth_gasPrice"),
        node_error(-32000, "c down"),
    );
    let asked: Vec<_> = world
        .asked()
        .into_iter()
        .map(|(e, _, at)| (e, at))
        .collect();
    assert_eq!(
        asked,
        [("a", 0), ("b", 0), ("c", 0), ("d", 0), ("e", 0)].map(|(e, at)| (e.to_owned(), at))
    );
    let reply = world.reply(id);
    assert_eq!(reply.settled, 200);
    match &reply.result {
        Err(ChainError::Thrown(error)) => {
            assert_eq!(error.message.to_string_lossy(), "e down");
            assert_eq!(error.origin, fc_chain::machine::Origin::Node);
        }
        other => panic!("{other:?}"),
    }

    // With no endpoint, today's text, and no header read: the next source,
    // Colibri, has no quote of its own (main's #1046), and nothing is asked.
    let mut world = World::new(
        Bounds::default(),
        &[fee_chain(&["direct", "colibri"], &[], true)],
    );
    let id = world.submit(FEE, None);
    assert!(world.requests.is_empty(), "{:?}", world.requests);
    match &world.reply(id).result {
        Err(ChainError::Thrown(error)) => assert_eq!(
            error.message.to_string_lossy(),
            "All chain sources failed for fee quote (direct: No RPC endpoint configured; \
             colibri: Colibri does not support eth_gasPrice)"
        ),
        other => panic!("{other:?}"),
    }
    let mut world = World::new(Bounds::default(), &[fee_chain(&["direct"], &[], false)]);
    let id = world.submit(FEE, None);
    match &world.reply(id).result {
        Err(ChainError::Thrown(error)) => assert_eq!(
            error.message.to_string_lossy(),
            "All chain sources failed for fee quote (direct: No RPC endpoint configured)"
        ),
        other => panic!("{other:?}"),
    }
}

#[test]
fn boundary_fee_combine_singletons() {
    // One endpoint configured: today's quote, marked.
    let mut world = World::new(Bounds::default(), &[fee_chain(&["direct"], &["a"], false)]);
    let id = world.submit(FEE, None);
    world.quote_from("a", &g(100), Some(&g(10)));
    assert_eq!(world.reply(id).settled, 0);
    assert_eq!(
        quote_json(world.reply(id)),
        eip1559(&wei(90, 0), &wei(10, 0), &wei(190, 0), &wei(100, 0), 1)
    );

    // One of three answering: the others are cut off at 1 s.
    let mut world = World::new(
        Bounds::default(),
        &[fee_chain(&["direct"], &["a", "b", "c"], false)],
    );
    let id = world.submit(FEE, None);
    world.run(200);
    world.quote_from("b", &g(16), None);
    world.run(1_199);
    assert!(!world.replied(id));
    world.run(1_200);
    assert_eq!(world.reply(id).settled, 1_200);
    assert_eq!(quote_json(world.reply(id)), legacy("20050000000", 1));
    for endpoint in ["a", "c"] {
        let io = world.rpc_to(endpoint, "eth_gasPrice");
        assert_eq!(world.cancelled(io), Some(1_200), "{endpoint}");
    }
}

#[test]
fn boundary_fee_combine_cutoff() {
    // The first quote answers at 100: the collection ends at 1,100.
    let start = |world: &mut World| {
        let id = world.submit(FEE, None);
        world.run(100);
        world.quote_from("a", &g(100), Some(&g(10)));
        world.run(500);
        world.quote_from("b", &g(100), Some(&g(9)));
        id
    };
    let chains = [fee_chain(&["direct"], &["a", "b", "c"], false)];

    // A third answer after it: cancelled at the cutoff, and left out.
    let mut world = World::new(Bounds::default(), &chains);
    let id = start(&mut world);
    world.run(1_100);
    assert_eq!(world.reply(id).settled, 1_100);
    assert_eq!(quote_json(world.reply(id)), trap());
    let late = world.rpc_to("c", "eth_gasPrice");
    assert_eq!(world.cancelled(late), Some(1_100));
    world.run(1_101);
    assert!(!world.answer(late, ok("\"0x1\"")));

    // An endpoint whose hint is outstanding at the cutoff is left out.
    let mut world = World::new(Bounds::default(), &chains);
    let id = start(&mut world);
    world.run(600);
    world.answer(world.rpc_to("c", "eth_gasPrice"), ok("\"0x1\""));
    world.run(1_100);
    assert_eq!(quote_json(world.reply(id)), trap());
    let hint = world.rpc_to("c", "eth_maxPriorityFeePerGas");
    assert_eq!(world.cancelled(hint), Some(1_100));

    // An answer in its tick is left out: the cutoff goes first, whichever
    // the driver hands over first.
    let mut world = World::new(Bounds::default(), &chains);
    let id = start(&mut world);
    world.run(600);
    world.answer(world.rpc_to("c", "eth_gasPrice"), ok("\"0x1\""));
    world.run(1_099);
    // The clock reaches the cutoff; c's hint is delivered before the
    // machine runs.
    assert!(world.machine.fire_next(1_100).is_some());
    assert_eq!(world.machine.now(), 1_100);
    let hint = world.rpc_to("c", "eth_maxPriorityFeePerGas");
    world.answer(hint, ok("\"0x1\""));
    assert_eq!(world.reply(id).settled, 1_100);
    assert_eq!(quote_json(world.reply(id)), trap());
}

#[test]
fn boundary_fee_combine_races() {
    let chains = [fee_chain(&["direct", "colibri"], &["a", "b", "c"], true)];
    let outstanding = |world: &World| -> Vec<u64> {
        world
            .requests
            .iter()
            .filter(|(_, _, request, _)| matches!(request, Request::Rpc { .. }))
            .map(|(io, ..)| *io)
            .collect()
    };

    // The deadline, with exchanges outstanding: every one is cancelled.
    let mut world = World::new(Bounds::default(), &chains);
    let id = world.submit(FEE, Some(700));
    world.quote_from("a", "0x64", Some("0xa"));
    world.answer(world.rpc_to("b", "eth_gasPrice"), ok("\"0x64\""));
    world.run(700);
    assert_eq!(protocol(world.reply(id)), Some(Protocol::Deadline));
    assert_eq!(world.reply(id).settled, 700);
    let hint = world.rpc_to("b", "eth_maxPriorityFeePerGas");
    let c = world.rpc_to("c", "eth_gasPrice");
    assert_eq!(world.cancelled(hint), Some(700));
    assert_eq!(world.cancelled(c), Some(700));
    // The header's operation keeps its slot until main's reply.
    assert_eq!(world.machine.state_tables().colibri_in_flight, 1);

    // A cancel.
    let mut world = World::new(Bounds::default(), &chains);
    let id = world.submit(FEE, None);
    world.quote_from("a", "0x64", Some("0xa"));
    world.run(300);
    assert!(world.machine.cancel(id));
    world.collect();
    assert_eq!(protocol(world.reply(id)), Some(Protocol::Cancelled));
    assert_eq!(world.reply(id).settled, 300);
    for io in outstanding(&world) {
        if ![
            world.rpc_to("a", "eth_gasPrice"),
            world.rpc_to("a", "eth_maxPriorityFeePerGas"),
        ]
        .contains(&io)
        {
            assert_eq!(world.cancelled(io), Some(300));
        }
    }

    // A configuration change.
    let mut world = World::new(Bounds::default(), &chains);
    let id = world.submit(FEE, None);
    world.run(400);
    world
        .machine
        .configure(&[fee_chain(&["direct", "colibri"], &["a", "b", "d"], true)]);
    world.collect();
    assert_eq!(protocol(world.reply(id)), Some(Protocol::Reconfigured));
    assert_eq!(world.reply(id).settled, 400);
    for io in outstanding(&world) {
        assert_eq!(world.cancelled(io), Some(400));
    }
}

// ---------------------------------------------------------------------------
// chain.fee_reference (design 0005, A: The evidence): the core's machine
// tests.

const REFERENCE: Call = Call::FeeReference { chain_id: 1 };

fn evidence(reply: &Reply) -> &FeeReference {
    match &reply.result {
        Ok(Success::FeeReference(reference)) => reference,
        other => panic!("{other:?}"),
    }
}

/// The header `header(Some(base_fee))` answers, in decimal.
fn verified_header(base_fee: Option<&str>) -> Header {
    Header {
        number: "20000000".into(),
        timestamp: "1700000000".into(),
        base_fee: base_fee.map(str::to_owned),
    }
}

fn no_myotis_operation(world: &World) -> bool {
    !world.requests.iter().any(|(_, _, request, _)| {
        matches!(request, Request::Verified(VerifiedOp::MyotisRead { .. }))
    })
}

/// Colibri asked for anything but the header (a quote's components).
fn colibri_quotes(world: &World) -> usize {
    world
        .requests
        .iter()
        .filter(|(_, _, request, _)| {
            matches!(request, Request::Verified(VerifiedOp::Colibri { method, .. })
                if method != "eth_getBlockByNumber")
        })
        .count()
}

#[test]
fn fee_reference_header_and_quotes() {
    let mut world = World::new(
        Bounds::default(),
        &[fee_chain(&["colibri", "direct"], &["a", "b", "c"], true)],
    );
    let id = world.submit(REFERENCE, None);
    // Both parts at once: B's first exchanges, then the header.
    assert_eq!(
        world.asked(),
        ["a", "b", "c"].map(|e| (e.to_owned(), "eth_gasPrice".to_owned(), 0))
    );
    let reads = world.header_reads();
    assert_eq!(reads, [(reads[0].0, 0)]);
    world.quote_from("a", &g(100), Some(&g(10)));
    world.quote_from("b", &g(1000), None);
    world.quote_from("c", &g(120), Some(&g(5)));
    // B is done; the reply waits for the header.
    world.run(250);
    assert!(!world.replied(id));
    world.answer(reads[0].0, header(Some("0x7")));
    let reply = world.reply(id);
    assert_eq!(reply.settled, 250);
    assert_eq!(reply.generation, 1);
    let reference = evidence(reply);
    assert_eq!(reference.header, Some(verified_header(Some("7"))));
    assert_eq!(reference.lowest_priority, Some(wei(5, 0)));
    // Mixed, and this request's header has a base fee: EIP-1559.
    assert_eq!(
        reference.quote.as_ref().map(FeeQuote::to_json),
        Some(eip1559(
            &wei(92, 5),
            &wei(5, 0),
            &wei(190, 0),
            &wei(97, 5),
            3
        ))
    );
    // Colibri gave only the header; nobody asked Colibri for a quote.
    assert_eq!(colibri_quotes(&world), 0);
}

#[test]
fn fee_reference_runs_past_an_earlier_sources_success() {
    // A read order that starts with Myotis, ready: a fee quote would take
    // Myotis's; the reference asks Myotis nothing, and still gets Colibri's
    // header and B's quotes, the quorum's endpoints included.
    let mut world = World::new(
        Bounds::default(),
        &[fee_chain(
            &["myotis", "colibri", "quorum", "direct"],
            &["a", "b"],
            true,
        )],
    );
    world.machine.availability(1, true);
    let id = world.submit(REFERENCE, None);
    world.quote_from("a", &g(100), Some(&g(10)));
    world.quote_from("b", &g(100), Some(&g(9)));
    world.answer(world.header_reads()[0].0, header(Some("0x1")));
    let reference = evidence(world.reply(id));
    assert_eq!(reference.header, Some(verified_header(Some("1"))));
    assert_eq!(reference.lowest_priority, Some(wei(9, 0)));
    assert_eq!(
        reference.quote.as_ref().map(FeeQuote::to_json),
        Some(trap())
    );
    assert!(no_myotis_operation(&world));
    assert_eq!(colibri_quotes(&world), 0);
    // The quorum, as a source, asks nothing either: one exchange pair per
    // endpoint, B's.
    assert_eq!(world.rpcs().len(), 4);
}

#[test]
fn fee_reference_without_a_header() {
    for config in [
        // No prover.
        fee_chain(&["colibri", "direct"], &["a", "b"], false),
        // Colibri out of the read order.
        fee_chain(&["myotis", "quorum", "direct"], &["a", "b"], true),
    ] {
        let mut world = World::new(Bounds::default(), &[config]);
        let id = world.submit(REFERENCE, None);
        assert!(world.header_reads().is_empty());
        world.quote_from("a", &g(100), Some(&g(1)));
        world.quote_from("b", &g(1000), None);
        let reference = evidence(world.reply(id));
        assert_eq!(reference.header, None);
        assert_eq!(reference.lowest_priority, Some(wei(1, 0)));
        // Mixed without a verified header: legacy.
        assert_eq!(
            reference.quote.as_ref().map(FeeQuote::to_json),
            Some(boundary_legacy())
        );
        assert_eq!(world.reply(id).settled, 0);
    }
}

#[test]
fn fee_reference_without_quorum_or_direct() {
    let mut world = World::new(
        Bounds::default(),
        &[fee_chain(&["myotis", "colibri"], &["a", "b"], true)],
    );
    world.machine.availability(1, true);
    let id = world.submit(REFERENCE, None);
    // Only the header: no endpoint is asked.
    assert!(world.rpcs().is_empty());
    assert_eq!(world.requests.len(), 1);
    world.answer(world.header_reads()[0].0, header(Some("0x2a")));
    let reference = evidence(world.reply(id));
    assert_eq!(reference.header, Some(verified_header(Some("42"))));
    assert_eq!(reference.lowest_priority, None);
    assert_eq!(reference.quote, None);
}

#[test]
fn fee_reference_when_colibri_fails_or_is_malformed() {
    let answers = [
        Answer::Colibri(ColibriReply::Failure {
            class: fc_chain::machine::ColibriClass::Error,
            fault: false,
        }),
        Answer::Colibri(ColibriReply::Undefined),
        Answer::Colibri(ColibriReply::Result("null".into())),
        Answer::Colibri(ColibriReply::Result(
            r#"{"number":"0x10","timestamp":"0x10","baseFeePerGas":"0x007"}"#.into(),
        )),
        Answer::Colibri(ColibriReply::Revert {
            data: "0x".into(),
            capacity: false,
            fault: false,
        }),
    ];
    for answer in answers {
        let mut world = World::new(
            Bounds::default(),
            &[fee_chain(&["colibri", "direct"], &["a", "b"], true)],
        );
        let id = world.submit(REFERENCE, None);
        world.quote_from("a", &g(100), Some(&g(1)));
        world.quote_from("b", &g(1000), None);
        world.answer(world.header_reads()[0].0, answer.clone());
        let reference = evidence(world.reply(id));
        assert_eq!(reference.header, None, "{answer:?}");
        assert_eq!(
            reference.quote.as_ref().map(FeeQuote::to_json),
            Some(boundary_legacy()),
            "{answer:?}"
        );
    }

    // Colibri's own budget: at `configured` the header has failed.
    let mut world = World::new(
        Bounds::default(),
        &[fee_chain(&["colibri", "direct"], &["a"], true)],
    );
    let id = world.submit(REFERENCE, None);
    world.quote_from("a", &g(100), Some(&g(1)));
    world.run(4_999);
    assert!(!world.replied(id));
    world.run(5_000);
    let reference = evidence(world.reply(id));
    assert_eq!(reference.header, None);
    assert_eq!(
        reference.quote.as_ref().map(FeeQuote::to_json),
        Some(eip1559(
            &wei(99, 0),
            &wei(1, 0),
            &wei(199, 0),
            &wei(100, 0),
            1
        ))
    );

    // A header without `baseFeePerGas`: a chain without EIP-1559. Mixed
    // quotes stay legacy.
    let mut world = World::new(
        Bounds::default(),
        &[fee_chain(&["colibri", "direct"], &["a", "b"], true)],
    );
    let id = world.submit(REFERENCE, None);
    world.quote_from("a", &g(100), Some(&g(1)));
    world.quote_from("b", &g(1000), None);
    world.answer(world.header_reads()[0].0, header(None));
    let reference = evidence(world.reply(id));
    assert_eq!(reference.header, Some(verified_header(None)));
    assert_eq!(
        reference.quote.as_ref().map(FeeQuote::to_json),
        Some(boundary_legacy())
    );
}

#[test]
fn fee_reference_when_no_endpoint_answers() {
    // No endpoint: the header is still read; the quote is null.
    let mut world = World::new(
        Bounds::default(),
        &[fee_chain(&["colibri", "direct"], &[], true)],
    );
    let id = world.submit(REFERENCE, None);
    assert_eq!(world.requests.len(), 1);
    world.answer(world.header_reads()[0].0, header(Some("0x7")));
    let reference = evidence(world.reply(id));
    assert_eq!(reference.header, Some(verified_header(Some("7"))));
    assert_eq!(
        (&reference.lowest_priority, &reference.quote),
        (&None, &None)
    );

    // Every endpoint failing, and all-legacy quotes: no priority fee.
    let mut world = World::new(
        Bounds::default(),
        &[fee_chain(&["direct"], &["a", "b"], false)],
    );
    let id = world.submit(REFERENCE, None);
    world.answer(
        world.rpc_to("a", "eth_gasPrice"),
        node_error(-32000, "a down"),
    );
    world.answer(
        world.rpc_to("b", "eth_gasPrice"),
        node_error(-32000, "b down"),
    );
    let reference = evidence(world.reply(id));
    assert_eq!(
        *reference,
        FeeReference {
            header: None,
            lowest_priority: None,
            quote: None,
        }
    );
    let mut world = World::new(
        Bounds::default(),
        &[fee_chain(&["direct"], &["a", "b"], false)],
    );
    let id = world.submit(REFERENCE, None);
    world.quote_from("a", &g(16), None);
    world.quote_from("b", &g(12), Some(&g(13)));
    let reference = evidence(world.reply(id));
    assert_eq!(reference.lowest_priority, None);
    assert_eq!(
        reference.quote.as_ref().map(FeeQuote::to_json),
        Some(legacy("15050000000", 2))
    );

    // Every answering endpoint failing at its block: Direct's last resort
    // is the reference's quote, with no priority fee.
    let mut world = World::new(
        Bounds::default(),
        &[fee_chain(&["direct"], &["a", "b"], false)],
    );
    let id = world.submit(REFERENCE, None);
    world.quote_with_block("a", &g(40), None);
    world.quote_with_block("b", &g(30), None);
    let reference = evidence(world.reply(id));
    assert_eq!(reference.lowest_priority, None);
    assert_eq!(
        reference.quote.as_ref().map(FeeQuote::to_json),
        Some(legacy("37550000000", 2))
    );
}

#[test]
fn fee_reference_races() {
    let chains = [fee_chain(&["colibri", "direct"], &["a", "b", "c"], true)];
    let rpc_ios = |world: &World| -> Vec<u64> { world.rpcs().iter().map(|r| r.0).collect() };

    // The deadline, B done and the header outstanding: the request ends
    // with `deadline`; the header's operation keeps its slot.
    let mut world = World::new(Bounds::default(), &chains);
    let id = world.submit(REFERENCE, Some(800));
    world.quote_from("a", &g(100), Some(&g(10)));
    world.quote_from("b", &g(100), Some(&g(9)));
    world.quote_from("c", "0x64", Some("0x8"));
    world.run(800);
    assert_eq!(protocol(world.reply(id)), Some(Protocol::Deadline));
    assert_eq!(world.reply(id).settled, 800);
    assert_eq!(world.machine.state_tables().colibri_in_flight, 1);
    assert!(!world.machine.wants(world.header_reads()[0].0));

    // A cancel, with exchanges outstanding.
    let mut world = World::new(Bounds::default(), &chains);
    let id = world.submit(REFERENCE, None);
    world.run(100);
    assert!(world.machine.cancel(id));
    world.collect();
    assert_eq!(protocol(world.reply(id)), Some(Protocol::Cancelled));
    for io in rpc_ios(&world) {
        assert_eq!(world.cancelled(io), Some(100));
    }

    // A configuration change ends it with `reconfigured`, under its own
    // generation.
    let mut world = World::new(Bounds::default(), &chains);
    let id = world.submit(REFERENCE, None);
    world.quote_from("a", "0x64", Some("0xa"));
    world.run(300);
    let generations =
        world
            .machine
            .configure(&[fee_chain(&["colibri", "direct"], &["a", "d"], true)]);
    world.collect();
    assert_eq!(generations.get(&1), Some(&2));
    assert_eq!(protocol(world.reply(id)), Some(Protocol::Reconfigured));
    assert_eq!(world.reply(id).generation, 1);
    for endpoint in ["b", "c"] {
        let io = world.rpc_to(endpoint, "eth_gasPrice");
        assert_eq!(world.cancelled(io), Some(300), "{endpoint}");
    }
    // The header's operation keeps its slot until main's reply.
    assert_eq!(world.machine.state_tables().colibri_in_flight, 1);
}

#[test]
fn fee_reference_work_counts_against_the_budget() {
    // As for a fee quote: an endpoint's gas price whose codec index the
    // request's budget can't hold ends the request with `budget`, not a
    // null part. It is read as it arrives, before the hint is asked for.
    let gas = format!("[{}]", vec!["null"; 1_000].join(","));
    let mut world = World::new(
        Bounds {
            request_bytes: gas.len() + 1_000,
            ..Bounds::default()
        },
        &[fee_chain(&["direct"], &["a"], false)],
    );
    let id = world.submit(REFERENCE, None);
    world.answer(world.rpc_to("a", "eth_gasPrice"), ok(&gas));
    assert_eq!(protocol(world.reply(id)), Some(Protocol::Budget));
    assert!(
        world
            .asked()
            .iter()
            .all(|(_, method, _)| method != "eth_maxPriorityFeePerGas")
    );
}

#[test]
fn fee_reference_large_answers_keep_the_budget() {
    // Review of #179, round 1, for the reference: B's collection keeps each
    // endpoint's gas price as its value, so large valid answers on two
    // endpoints leave the third's quote in the reference.
    let mut world = World::new(
        Bounds::default(),
        &[fee_chain(&["direct"], &["a", "b", "c"], false)],
    );
    let id = world.submit(REFERENCE, None);
    let large_gas = format!("\"{}100\"", "0".repeat(17 * 1024 * 1024));
    let medium_priority = format!("\"{}1\"", "0".repeat(8 * 1024 * 1024));
    for endpoint in ["a", "b"] {
        assert!(world.answer(world.rpc_to(endpoint, "eth_gasPrice"), ok(&large_gas)));
    }
    world.quote_from("c", "0x64", Some("0x1"));
    assert!(world.answer(
        world.rpc_to("a", "eth_maxPriorityFeePerGas"),
        ok(&medium_priority),
    ));
    assert!(world.answer(world.rpc_to("b", "eth_maxPriorityFeePerGas"), ok("\"0x1\"")));
    match &world.reply(id).result {
        Ok(Success::FeeReference(reference)) => {
            // Its tip of 1 wei, floored.
            assert_eq!(reference.lowest_priority.as_deref(), Some("50000000"));
            assert!(
                reference
                    .quote
                    .as_ref()
                    .is_some_and(|quote| quote.to_json().contains(r#""answered":3"#))
            );
        }
        other => panic!("{other:?}"),
    }
}

#[test]
fn fee_reference_measures_its_whole_reply() {
    // 181-m1: an endpoint's quote of 1,024 hex digits is accepted (B's codec
    // takes 4096 bits), and its 1,234-digit priority fee, in
    // `lowest_priority` and in the quote, counts toward the message cap.
    let wide = format!("\"0x{}\"", "f".repeat(1_024));
    let reply = |message_bytes: usize| {
        let mut world = World::new(
            Bounds {
                message_bytes,
                ..Bounds::default()
            },
            &[fee_chain(&["direct"], &["a"], false)],
        );
        let id = world.submit(REFERENCE, None);
        world.answer(world.rpc_to("a", "eth_gasPrice"), ok(&wide));
        world.answer(world.rpc_to("a", "eth_maxPriorityFeePerGas"), ok(&wide));
        world.reply(id).clone()
    };
    let reference = match reply(Bounds::default().message_bytes).result {
        Ok(Success::FeeReference(reference)) => reference,
        other => panic!("{other:?}"),
    };
    let priority = reference.lowest_priority.as_deref().unwrap();
    assert_eq!(priority.len(), 1_234);
    // Over 5,000 bytes in all: past a 5,000-byte cap it is too large.
    assert!(reference.json_len() > 5_000);
    assert_eq!(protocol(&reply(5_000)), Some(Protocol::TooLarge));
    // Within one of its exact length plus the envelope, it is sent.
    assert!(reply(reference.json_len() + 256).result.is_ok());
}

// Review of #179, round 1: B's endpoints run at once, so what one keeps
// across its hint's request is kept three times over. Each reads its gas
// price as it arrives and keeps only the value: valid answers within the
// answer cap can't push the request past its budget and discard a quote
// another endpoint answered.
#[test]
fn boundary_fee_combine_large_answers_keep_the_budget() {
    // Two endpoints answer ~17 MiB gas prices (leading zeros, then 100);
    // an ordinary one answers 100/1; then the first answers an ~8 MiB hint.
    let mut world = World::new(
        Bounds::default(),
        &[fee_chain(&["direct"], &["a", "b", "c"], false)],
    );
    let id = world.submit(FEE, None);
    let large_gas = format!("\"{}100\"", "0".repeat(17 * 1024 * 1024));
    let medium_priority = format!("\"{}1\"", "0".repeat(8 * 1024 * 1024));
    for endpoint in ["a", "b"] {
        assert!(world.answer(world.rpc_to(endpoint, "eth_gasPrice"), ok(&large_gas)));
    }
    world.quote_from("c", "0x64", Some("0x1"));
    assert!(!world.replied(id));
    assert!(world.answer(
        world.rpc_to("a", "eth_maxPriorityFeePerGas"),
        ok(&medium_priority),
    ));
    assert!(!world.replied(id));
    assert!(world.answer(world.rpc_to("b", "eth_maxPriorityFeePerGas"), ok("\"0x1\"")));
    // All three quoted 100/1, the tip floored at 0.05 gwei.
    assert_eq!(
        quote_json(world.reply(id)),
        r#"{"type":"eip1559","baseFee":"99","maxPriorityFeePerGas":"50000000","maxFeePerGas":"50000198","effectiveGasPrice":"50000099","source":"direct","verified":false,"answered":3}"#
    );

    // Three gas prices at the answer cap, then three hints as large: each
    // is read on arrival, so the request stays within its budget.
    let mut world = World::new(
        Bounds::default(),
        &[fee_chain(&["direct"], &["a", "b", "c"], false)],
    );
    let id = world.submit(FEE, None);
    let result = format!("\"{}1\"", "0".repeat(17 * 1024 * 1024));
    for endpoint in ["a", "b", "c"] {
        assert!(world.answer(world.rpc_to(endpoint, "eth_gasPrice"), ok(&result)));
        assert!(world.machine.held() <= Bounds::default().request_bytes);
    }
    assert_eq!(
        world
            .asked()
            .iter()
            .filter(|(_, method, _)| method == "eth_maxPriorityFeePerGas")
            .count(),
        3
    );
    for endpoint in ["a", "b", "c"] {
        assert!(!world.replied(id));
        assert!(world.answer(
            world.rpc_to(endpoint, "eth_maxPriorityFeePerGas"),
            ok(&result),
        ));
    }
    assert_eq!(protocol(world.reply(id)), None);
    assert!(quote_json(world.reply(id)).contains(r#""answered":3"#));

    // Two large endpoints and one ordinary gas price: the request goes on.
    let mut world = World::new(
        Bounds::default(),
        &[fee_chain(&["direct"], &["a", "b", "c"], false)],
    );
    let id = world.submit(FEE, None);
    for endpoint in ["a", "b"] {
        assert!(world.answer(world.rpc_to(endpoint, "eth_gasPrice"), ok(&result)));
    }
    assert!(world.answer(world.rpc_to("c", "eth_gasPrice"), ok("\"0x1\"")));
    assert!(world.answer(world.rpc_to("a", "eth_maxPriorityFeePerGas"), ok(&result)));
    assert!(!world.replied(id), "{:?}", protocol(world.reply(id)));
}

// Review of #179, round 1: an endpoint's failure, and B's other errors,
// are kept only while no quote has answered: the reply is an error only
// then. A gas price that fails the codec still fails its endpoint once the
// hint's exchange has ended, with the codec's error.
#[test]
fn boundary_fee_combine_errors_after_the_hint() {
    let mut world = World::new(Bounds::default(), &[fee_chain(&["direct"], &["a"], false)]);
    let id = world.submit(FEE, None);
    assert!(world.answer(world.rpc_to("a", "eth_gasPrice"), ok("\"0xzz\"")));
    // The hint is still asked for.
    assert!(!world.replied(id));
    assert!(world.answer(world.rpc_to("a", "eth_maxPriorityFeePerGas"), ok("\"0x1\"")));
    match &world.reply(id).result {
        Err(ChainError::Thrown(error)) => {
            assert_eq!(
                error.message.to_string_lossy(),
                "Cannot convert 0xzz to a BigInt"
            );
        }
        other => panic!("{other:?}"),
    }
}

// Review of #179, round 1 (from its probes): a tick's answers count
// before its failures. A failure in the tick a quote answered isn't
// replaced: once one has answered, no endpoint starts.
#[test]
fn boundary_fee_combine_no_replacement_in_an_answers_tick() {
    let mut world = World::new(
        Bounds::default(),
        &[fee_chain(&["direct"], &["a", "b", "c", "d"], false)],
    );
    let id = world.submit(FEE, None);
    assert!(world.answer(world.rpc_to("b", "eth_gasPrice"), ok("\"0x64\"")));
    // a's failure and b's quote, handed to the machine at one instant.
    let a = world.rpc_to("a", "eth_gasPrice");
    let b = world.rpc_to("b", "eth_maxPriorityFeePerGas");
    assert!(world.machine.complete(a, node_error(-32000, "a down")));
    assert!(world.machine.complete(b, ok("\"0x1\"")));
    world.collect();
    // c is still running, and d is never asked.
    assert!(!world.replied(id));
    assert!(world.asked().iter().all(|(endpoint, ..)| endpoint != "d"));
    world.quote_from("c", "0x64", Some("0x1"));
    assert!(quote_json(world.reply(id)).contains(r#""answered":2"#));
    assert!(world.asked().iter().all(|(endpoint, ..)| endpoint != "d"));

    // Before any answer, a failure is still replaced in its tick.
    let mut world = World::new(
        Bounds::default(),
        &[fee_chain(&["direct"], &["a", "b", "c", "d"], false)],
    );
    let id = world.submit(FEE, None);
    assert!(world.answer(
        world.rpc_to("a", "eth_gasPrice"),
        node_error(-32000, "a down")
    ));
    assert!(!world.replied(id));
    assert!(world.asked().iter().any(|(endpoint, ..)| endpoint == "d"));
}

// Main's #749 (design 0005, Fee quotes, and B as amended for it): the
// headroom and the source's block, through the machine.

impl World {
    /// The io id of the latest Colibri operation for `method`.
    fn colibri_op(&self, method: &str) -> u64 {
        self.requests
            .iter()
            .rev()
            .find_map(|(io, _, request, _)| match request {
                Request::Verified(VerifiedOp::Colibri { method: m, .. }) if m == method => {
                    Some(*io)
                }
                _ => None,
            })
            .unwrap_or_else(|| panic!("no Colibri {method}"))
    }
}

fn colibri_result(json: &str) -> Answer {
    Answer::Colibri(ColibriReply::Result(json.into()))
}

/// A block with this base fee.
fn base_fee_block(base_fee: &str) -> String {
    format!(r#"{{"number":"0x10","baseFeePerGas":"{base_fee}"}}"#)
}

#[test]
fn boundary_fee_combine_blocks() {
    // A hint priced from the endpoint's own block, beside a usable one:
    // all EIP-1559. The block read is the endpoint's third exchange.
    let mut world = World::new(
        Bounds::default(),
        &[fee_chain(&["direct"], &["a", "b"], false)],
    );
    let id = world.submit(FEE, None);
    world.quote_from("a", &g(100), Some(&g(10)));
    world.quote_with_block("b", &g(100), Some(&base_fee_block(&g(80))));
    assert_eq!(
        quote_json(world.reply(id)),
        eip1559(&wei(85, 0), &wei(10, 0), &wei(180, 0), &wei(95, 0), 2)
    );
    let asked: Vec<String> = world
        .asked()
        .into_iter()
        .filter(|(endpoint, ..)| endpoint == "b")
        .map(|(_, method, _)| method)
        .collect();
    assert_eq!(
        asked,
        [
            "eth_gasPrice",
            "eth_maxPriorityFeePerGas",
            "eth_getBlockByNumber"
        ]
    );
    let block = world.rpc_to("b", "eth_getBlockByNumber");
    let body = world
        .requests
        .iter()
        .find_map(|(io, _, request, _)| match request {
            Request::Rpc { body, .. } if *io == block => Some(body.clone()),
            _ => None,
        });
    assert!(body.is_some_and(|body| body.contains(r#""params":["latest",false]"#)));

    // A block read that fails: the endpoint is replaced, as any failure
    // before an answer, and its quote is left out.
    let mut world = World::new(
        Bounds::default(),
        &[fee_chain(&["direct"], &["a", "b", "c", "d"], false)],
    );
    let id = world.submit(FEE, None);
    world.run(100);
    world.quote_with_block("a", &g(50), None);
    assert_eq!(
        world.asked().last(),
        Some(&("d".to_owned(), "eth_gasPrice".to_owned(), 100))
    );
    world.quote_from("b", &g(100), Some(&g(10)));
    world.quote_from("c", &g(120), Some(&g(5)));
    world.quote_from("d", &g(110), Some(&g(20)));
    assert_eq!(
        quote_json(world.reply(id)),
        eip1559(&wei(92, 5), &wei(5, 0), &wei(190, 0), &wei(97, 5), 3)
    );

    // Every answering endpoint failing at its block: Direct's last resort,
    // the headroom of their lowest gas price, `answered` counting them.
    let mut world = World::new(
        Bounds::default(),
        &[fee_chain(&["direct"], &["a", "b"], false)],
    );
    let id = world.submit(FEE, None);
    world.quote_with_block("a", &g(40), None);
    world.quote_with_block("b", &g(30), None);
    assert_eq!(quote_json(world.reply(id)), legacy("37550000000", 2));

    // A block that isn't one, or a base fee that can't be read, fails the
    // read too; one without a base fee is a legacy quote.
    for (block, want) in [
        ("null", legacy("50000125", 1)),
        (r#""0x11""#, legacy("50000125", 1)),
        (r#"{"baseFeePerGas":"xyz"}"#, legacy("50000125", 1)),
        (r#"{"baseFeePerGas":"-1"}"#, legacy("50000125", 1)),
        (r#"{"baseFeePerGas":null}"#, legacy("50000125", 1)),
        ("[]", legacy("50000125", 1)),
        (
            r#"{"baseFeePerGas":"0x50"}"#,
            eip1559("80", "50000000", "50000160", "50000080", 1),
        ),
    ] {
        let mut world = World::new(Bounds::default(), &[fee_chain(&["direct"], &["a"], false)]);
        let id = world.submit(FEE, None);
        world.quote_with_block("a", "0x64", Some(block));
        assert_eq!(quote_json(world.reply(id)), want, "{block}");
    }
}

#[test]
fn fee_quote_last_resorts_through_the_walk() {
    // The walk's other source is the quorum: Colibri has no quote of its
    // own (main's #1046). Both endpoints answer each of its rounds alike.
    let quorum = |world: &mut World, method: &str, answer: &dyn Fn() -> Answer| {
        for endpoint in ["a", "b"] {
            let io = world.rpc_to(endpoint, method);
            world.answer(io, answer());
        }
    };
    let quoted = |gas: u64| move || ok(&format!("\"{}\"", g(gas)));

    // A later source's quote wins over Direct's last resort.
    let mut world = World::new(
        Bounds::default(),
        &[fee_chain(&["direct", "quorum"], &["a", "b"], false)],
    );
    let id = world.submit(FEE, None);
    world.quote_with_block("a", &g(40), None);
    world.quote_with_block("b", &g(40), None);
    assert!(!world.replied(id));
    quorum(&mut world, "eth_gasPrice", &quoted(3));
    quorum(&mut world, "eth_maxPriorityFeePerGas", &quoted(1));
    assert_eq!(
        quote_json(world.reply(id)),
        r#"{"type":"eip1559","baseFee":"2000000000","maxPriorityFeePerGas":"1000000000","maxFeePerGas":"5000000000","effectiveGasPrice":"3000000000","source":"quorum","verified":true}"#
    );

    // An earlier source's last resort is kept first: the quorum's block
    // read fails, then Direct's endpoints fail at their own.
    let mut world = World::new(
        Bounds::default(),
        &[fee_chain(&["quorum", "direct"], &["a", "b"], false)],
    );
    let id = world.submit(FEE, None);
    quorum(&mut world, "eth_gasPrice", &quoted(4));
    quorum(&mut world, "eth_maxPriorityFeePerGas", &no_hint);
    quorum(&mut world, "eth_getBlockByNumber", &|| {
        node_error(-32000, "block unavailable")
    });
    assert!(!world.replied(id));
    world.quote_with_block("a", &g(40), None);
    world.quote_with_block("b", &g(40), None);
    assert_eq!(
        quote_json(world.reply(id)),
        r#"{"type":"legacy","gasPrice":"5050000000","effectiveGasPrice":"5050000000","source":"quorum","verified":true}"#
    );

    // The last resort wins over a later source's node error.
    let mut world = World::new(
        Bounds::default(),
        &[fee_chain(&["direct", "quorum"], &["a", "b"], false)],
    );
    let id = world.submit(FEE, None);
    world.quote_with_block("a", &g(4), None);
    world.quote_with_block("b", &g(4), None);
    quorum(&mut world, "eth_gasPrice", &|| node_error(-32000, "down"));
    assert_eq!(quote_json(world.reply(id)), legacy("5050000000", 2));
}

#[test]
fn boundary_fee_combine_block_reads_and_the_cutoff() {
    // An endpoint whose block read is outstanding at the cutoff is left
    // out, and its read cancelled.
    let mut world = World::new(
        Bounds::default(),
        &[fee_chain(&["direct"], &["a", "b"], false)],
    );
    let id = world.submit(FEE, None);
    world.run(100);
    world.quote_from("a", &g(100), Some(&g(10)));
    world.run(200);
    world.answer(
        world.rpc_to("b", "eth_gasPrice"),
        ok(&format!("\"{}\"", g(90))),
    );
    world.answer(world.rpc_to("b", "eth_maxPriorityFeePerGas"), no_hint());
    let block = world.rpc_to("b", "eth_getBlockByNumber");
    world.run(1_100);
    assert_eq!(world.reply(id).settled, 1_100);
    assert_eq!(
        quote_json(world.reply(id)),
        eip1559(&wei(90, 0), &wei(10, 0), &wei(190, 0), &wei(100, 0), 1)
    );
    assert_eq!(world.cancelled(block), Some(1_100));

    // The block read has its own `configured`: past it, the read has failed,
    // and the endpoint leaves its last resort.
    let mut world = World::new(Bounds::default(), &[fee_chain(&["direct"], &["a"], false)]);
    let id = world.submit(FEE, None);
    world.run(300);
    world.answer(
        world.rpc_to("a", "eth_gasPrice"),
        ok(&format!("\"{}\"", g(4))),
    );
    world.answer(world.rpc_to("a", "eth_maxPriorityFeePerGas"), no_hint());
    let (block, at) = world
        .rpcs()
        .iter()
        .find(|(_, _, endpoint, method)| endpoint == "a" && method == "eth_getBlockByNumber")
        .map(|(io, at, ..)| (*io, *at))
        .unwrap();
    assert_eq!(at, 300);
    world.run(5_299);
    assert!(!world.replied(id));
    world.run(5_300);
    assert_eq!(world.reply(id).settled, 5_300);
    assert_eq!(quote_json(world.reply(id)), legacy("5050000000", 1));
    assert_eq!(world.cancelled(block), Some(5_300));
}

#[test]
fn fee_quote_myotis_block_through_the_read_path() {
    // Myotis without a hint: its block is a read through the read path,
    // here Colibri's: the quote names it, and is as verified as it.
    for (order, verified) in [
        (&["myotis", "colibri"][..], true),
        (&["myotis", "direct"][..], false),
    ] {
        let mut world = World::new(Bounds::default(), &[fee_chain(order, &["a"], true)]);
        world.machine.availability(1, true);
        let id = world.submit(FEE, None);
        let fee = world.requests[0].0;
        world.answer(
            fee,
            Answer::Myotis(MyotisReply::Read {
                payload: r#"{"gas_price_wei":"3000000000"}"#.into(),
                block_before: None,
                block_after: None,
            }),
        );
        let block = base_fee_block(&g(2));
        if verified {
            world.answer(
                world.colibri_op("eth_getBlockByNumber"),
                colibri_result(&block),
            );
        } else {
            world.answer(world.rpc_to("a", "eth_getBlockByNumber"), ok(&block));
        }
        let source = if verified { "colibri" } else { "direct" };
        assert_eq!(
            quote_json(world.reply(id)),
            format!(
                r#"{{"type":"eip1559","baseFee":"2000000000","maxPriorityFeePerGas":"1000000000","maxFeePerGas":"5000000000","effectiveGasPrice":"3000000000","source":"myotis","verified":{verified},"baseFeeSource":"{source}"}}"#
            )
        );
    }

    // A read that fails: Myotis's last resort, verified, without a block
    // source.
    let mut world = World::new(
        Bounds::default(),
        &[fee_chain(&["myotis", "direct"], &["a"], true)],
    );
    world.machine.availability(1, true);
    let id = world.submit(FEE, None);
    world.answer(
        world.requests[0].0,
        Answer::Myotis(MyotisReply::Read {
            payload: r#"{"gas_price_wei":"100"}"#.into(),
            block_before: None,
            block_after: None,
        }),
    );
    world.answer(
        world.rpc_to("a", "eth_getBlockByNumber"),
        node_error(-32601, "block unavailable"),
    );
    // Direct's own quote fails too; the last resort wins over its error.
    world.answer(
        world.rpc_to("a", "eth_gasPrice"),
        node_error(-32000, "down"),
    );
    assert_eq!(
        quote_json(world.reply(id)),
        r#"{"type":"legacy","gasPrice":"50000125","effectiveGasPrice":"50000125","source":"myotis","verified":true}"#
    );
}

/// The verified operations emitted since the last call: `(io id, the chain
/// request that made it, its verifier)`.
fn verified_ops(machine: &mut Machine) -> Vec<(u64, Option<u64>, &'static str)> {
    machine.poll();
    machine
        .take_effects()
        .into_iter()
        .filter_map(|emitted| match emitted.effect {
            Effect::Request {
                id,
                request: Request::Verified(op),
                ..
            } => {
                let verifier = match op {
                    VerifiedOp::Colibri { .. } => "colibri",
                    _ => "myotis",
                };
                Some((id, emitted.request, verifier))
            }
            _ => None,
        })
        .collect()
}

/// Every verified operation names the chain request that made it
/// (`Emitted::request`), which the driver turns into main's ID for
/// `shell.verified`'s `serves` (freedom-core #285): reads in flight
/// together each name their own, and a Myotis slot passed on names the
/// waiter that takes it, not the read whose answer freed it.
#[test]
fn each_verified_operation_names_the_request_that_made_it() {
    let colibri = ChainConfig {
        prover: Some(Prover {
            endpoint: "p".into(),
            zk: true,
        }),
        ..chain(100, &["colibri"], &["a"], ("3", "2", "5000"))
    };
    let mut machine = Machine::new(0, Bounds::default());
    machine.configure(&[chain(1, &["myotis"], &["a"], ("3", "2", "5000")), colibri]);
    machine.availability(1, true);
    let balance = |address: char| format!(r#"["0x{}","latest"]"#, address.to_string().repeat(40));
    let first = machine.submit(read(1, "eth_getBalance", &balance('1')), None);
    let waiter = machine.submit(read(1, "eth_getBalance", &balance('2')), None);
    let third = machine.submit(read(100, "eth_getBalance", &balance('3')), None);
    let fourth = machine.submit(read(100, "eth_getBalance", &balance('4')), None);
    let ops = verified_ops(&mut machine);
    let owners: Vec<_> = ops
        .iter()
        .map(|(_, owner, verifier)| (*owner, *verifier))
        .collect();
    assert_eq!(
        owners,
        vec![
            (Some(first), "myotis"),
            (Some(third), "colibri"),
            (Some(fourth), "colibri"),
        ]
    );
    // The first read's answer passes chain 1's Myotis slot on to the
    // waiter, whose operation is its own.
    assert!(machine.complete(
        ops[0].0,
        Answer::Myotis(MyotisReply::Failure(MyotisClass::Error))
    ));
    let ops = verified_ops(&mut machine);
    let owners: Vec<_> = ops
        .iter()
        .map(|(_, owner, verifier)| (*owner, *verifier))
        .collect();
    assert_eq!(owners, vec![(Some(waiter), "myotis")]);
    assert!(machine.take_replies().iter().any(|r| r.id == first));
}

// ---------------------------------------------------------------------------
// quorum providers (freedom-browser #1097)

/// Endpoints with the providers main names for them.
fn grouped(read_order: &[&str], rpc: &[(&str, Option<u32>)]) -> ChainConfig {
    let mut config = chain(1, read_order, &[], ("3", "2", "5000"));
    config.rpc = rpc
        .iter()
        .map(|(endpoint, provider)| RpcEndpoint {
            endpoint: (*endpoint).to_owned(),
            user_configured: false,
            provider: *provider,
        })
        .collect();
    config
}

#[test]
fn the_quorum_asks_each_provider_once() {
    // a1 and a2 are one provider: its first endpoint is the member, and b
    // the second; a2 is never asked.
    let mut world = World::new(
        Bounds::default(),
        &[grouped(
            &["quorum"],
            &[("a1", Some(0)), ("a2", Some(0)), ("b", Some(1))],
        )],
    );
    let id = world.submit(read(1, "eth_blockNumber", "[]"), None);
    let asked: Vec<String> = world.rpcs().into_iter().map(|(_, _, e, _)| e).collect();
    assert_eq!(asked, ["a1", "b"]);
    for (io, ..) in world.rpcs() {
        world.answer(io, ok(r#""0x10""#));
    }
    assert_eq!(result(world.reply(id)), Some(r#""0x10""#));
}

#[test]
fn two_endpoints_of_one_provider_make_no_quorum_but_direct_fails_over_between_them() {
    let mut world = World::new(
        Bounds::default(),
        &[grouped(
            &["quorum", "direct"],
            &[("a1", Some(0)), ("a2", Some(0))],
        )],
    );
    let id = world.submit(read(1, "eth_blockNumber", "[]"), None);
    // The quorum is short of providers, so Direct asks a1, then its alias.
    let (io, _, endpoint, _) = world.rpcs()[0].clone();
    assert_eq!(endpoint, "a1");
    world.answer(io, Answer::Failed(Transport::Network));
    let (io, _, endpoint, _) = world.rpcs()[1].clone();
    assert_eq!(endpoint, "a2");
    world.answer(io, ok(r#""0x11""#));
    assert_eq!(result(world.reply(id)), Some(r#""0x11""#));
    assert_eq!(world.rpcs().len(), 2);

    // A quorum alone fails as today, its text the core's.
    let mut alone = World::new(
        Bounds::default(),
        &[grouped(&["quorum"], &[("a1", Some(0)), ("a2", Some(0))])],
    );
    let id = alone.submit(read(1, "eth_blockNumber", "[]"), None);
    assert!(alone.rpcs().is_empty());
    match &alone.reply(id).result {
        Err(ChainError::Thrown(thrown)) => {
            assert!(
                thrown
                    .message
                    .to_string_lossy()
                    .contains("RPC quorum needs 2 endpoints"),
                "{thrown:?}"
            )
        }
        other => panic!("{other:?}"),
    }
}

// ---------------------------------------------------------------------------
// revert-agreement

/// A node's error for a call that reverted.
fn reverted(code: i64, message: &str, data: &str) -> Answer {
    Answer::Rpc {
        status: 200,
        body: exact(format!(
            r#"{{"jsonrpc":"2.0","id":1,"error":{{"code":{code},"message":"{message}","data":"{data}"}}}}"#
        )),
    }
}

/// A read's result, or its error's origin, text, and code with its data.
type Said = Result<String, (Origin, String, String)>;

/// A call to a, b and c (and Direct's d), answered in this order by the
/// quorum's members; `None` leaves one running. The reply, if there is one,
/// and how many endpoints were asked.
fn quorum_call(
    quorum: (&str, &str, &str),
    method: &str,
    answers: Vec<Option<Answer>>,
) -> (Option<Said>, usize) {
    let mut world = World::new(
        Bounds::default(),
        &[chain(
            1,
            &["quorum", "direct"],
            &["a", "b", "c", "d"],
            quorum,
        )],
    );
    let id = world.submit(read(1, method, CALL), None);
    let members = world.rpcs();
    assert_eq!(members.len(), 3);
    for ((io, ..), answer) in members.iter().zip(answers) {
        if let Some(answer) = answer {
            world.answer(*io, answer);
        }
    }
    let reply = world.replied(id).then(|| match &world.reply(id).result {
        Ok(Success::Read { result, .. }) => Ok(result.as_deref().unwrap().to_owned()),
        Err(ChainError::Thrown(thrown)) => Err((
            thrown.origin,
            thrown.message.to_string_lossy(),
            format!(
                "{} {}",
                thrown.code().unwrap(),
                thrown.prop("data").and_then(Prop::json).unwrap()
            ),
        )),
        other => panic!("{other:?}"),
    });
    (reply, world.rpcs().len())
}

#[test]
fn providers_that_report_the_same_revert_agree() {
    const TWO: (&str, &str, &str) = ("3", "2", "5000");
    let boom = || reverted(3, "execution reverted: BOOM", "0x08c379a0");
    let down = || Answer::Failed(Transport::Network);
    let error = |origin, text: &str| Err((origin, text.to_owned(), r#"3 "0x08c379a0""#.to_owned()));
    // Two of three: the contract's answer, and nobody else is asked, whatever
    // the third says.
    for third in [None, Some(ok("\"0x01\"")), Some(down())] {
        let (reply, asked) = quorum_call(TWO, "eth_call", vec![Some(boom()), Some(boom()), third]);
        let want = error(Origin::Node, "execution reverted: BOOM");
        assert_eq!((reply, asked), (Some(want), 3));
    }
    // An estimate runs the call, too. A text only one of them gave isn't
    // passed on.
    let other = reverted(3, "reverted, see https://evil.example", "0x08C379A0");
    let answers = vec![Some(boom()), None, Some(other)];
    let (reply, asked) = quorum_call(TWO, "eth_estimateGas", answers);
    let want = error(Origin::Core, "execution reverted");
    assert_eq!((reply, asked), (Some(want), 3));
    // After a failure, the members still running can make it.
    let answers = vec![Some(boom()), Some(down()), None];
    assert_eq!(quorum_call(TWO, "eth_call", answers), (None, 3));
    let answers = vec![Some(boom()), Some(down()), Some(boom())];
    let want = error(Origin::Node, "execution reverted: BOOM");
    assert_eq!(quorum_call(TWO, "eth_call", answers), (Some(want), 3));
    // Agreement on a result is as good as before.
    let answers = vec![Some(boom()), Some(ok("\"0x01\"")), Some(ok("\"0x01\""))];
    let (reply, asked) = quorum_call(TWO, "eth_call", answers);
    assert_eq!((reply, asked), (Some(Ok("\"0x01\"".into())), 3));
}

#[test]
fn other_errors_and_too_few_reverts_agree_on_nothing() {
    let boom = || Some(reverted(3, "execution reverted", "0x08c379a0"));
    let same = |answer: fn() -> Answer| vec![Some(answer()), Some(answer()), Some(answer())];
    for (what, m, method, answers) in [
        (
            "other data",
            "2",
            "eth_call",
            vec![
                boom(),
                Some(reverted(3, "execution reverted", "0x08c379a1")),
                Some(reverted(-32000, "execution reverted", "0x08c379a0")),
            ],
        ),
        ("two of the three needed", "3", "eth_call", {
            vec![boom(), boom(), Some(node_error(-32000, "header not found"))]
        }),
        // One endpoint's word settles nothing.
        ("m = 1", "1", "eth_call", vec![boom(), boom(), boom()]),
        // Not a call.
        (
            "a balance",
            "2",
            "eth_getBalance",
            vec![boom(), boom(), boom()],
        ),
        // The nodes' own trouble, however alike.
        ("no evidence", "2", "eth_call", {
            same(|| node_error(-32000, "execution reverted"))
        }),
        ("a rate limit", "2", "eth_call", {
            same(|| node_error(-32005, "limit exceeded"))
        }),
        ("a rate limit with bytes", "2", "eth_call", {
            same(|| reverted(-32005, "limit exceeded", "0x"))
        }),
        ("a missing block with its hash", "2", "eth_call", {
            same(|| reverted(-32001, "unknown block", &format!("0x{}", "ab".repeat(32))))
        }),
        ("a gas cap", "2", "eth_estimateGas", {
            same(|| reverted(-32000, "gas required exceeds allowance", "0x"))
        }),
        ("a proxy's error", "2", "eth_call", {
            same(|| Answer::Rpc {
                status: 200,
                body: exact(r#"{"error":{"code":3,"message":"upstream unavailable"}}"#.into()),
            })
        }),
        ("an internal error", "2", "eth_call", {
            same(|| reverted(-32603, "internal error", "0x08c379a0"))
        }),
        ("no connection", "2", "eth_call", {
            same(|| Answer::Failed(Transport::Network))
        }),
    ] {
        // Direct asks its own endpoint, d.
        let (reply, asked) = quorum_call(("3", m, "5000"), method, answers);
        assert_eq!((reply, asked), (None, 4), "{what}");
    }
}

#[test]
fn what_the_members_said_is_the_error_when_nobody_answers() {
    const POOR: &str = "insufficient funds for gas * price + value";
    let down = || Answer::Failed(Transport::Network);
    let thrown = |sources: &[&'static str], endpoints: &[&'static str], answers: Vec<Answer>| {
        let mut world = World::new(
            Bounds::default(),
            &[chain(1, sources, endpoints, ("3", "2", "5000"))],
        );
        let id = world.submit(read(1, "eth_estimateGas", CALL), None);
        for (at, answer) in answers.into_iter().enumerate() {
            let io = world.rpcs()[at].0;
            world.answer(io, answer);
        }
        match &world.reply(id).result {
            Err(ChainError::Thrown(thrown)) => (
                thrown.message.to_string_lossy(),
                thrown.code().unwrap_or("none").to_owned(),
            ),
            other => panic!("{other:?}"),
        }
    };
    let poor = || node_error(-32000, POOR);
    let said = |text: &str, code: &str| (text.to_owned(), code.to_owned());
    let every: &[&'static str] = &["quorum", "direct"];
    // Direct has nobody left to ask, or doesn't come next.
    for sources in [every, &["quorum"]] {
        let answers = vec![poor(), poor(), poor()];
        assert_eq!(
            thrown(sources, &["a", "b", "c"], answers),
            said(POOR, "-32000")
        );
    }
    // The last one in the registry's order that said something, whoever was
    // first.
    let answers = vec![node_error(-32000, "one"), node_error(-32005, "two"), down()];
    assert_eq!(
        thrown(every, &["a", "b", "c"], answers),
        said("two", "-32005")
    );
    // What Direct's own endpoint says goes first, as before.
    let answers = vec![poor(), poor(), poor(), node_error(-32001, "no block")];
    assert_eq!(
        thrown(every, &["a", "b", "c", "d"], answers),
        said("no block", "-32001")
    );
    // Without a word from anyone, or with answers that differ, it is the
    // report.
    let (text, code) = thrown(every, &["a", "b", "c"], vec![down(), down(), down()]);
    assert!(text.starts_with("All chain sources failed"), "{text}");
    assert_eq!(code, "none");
    let answers = vec![ok("\"0x01\""), poor(), ok("\"0x02\"")];
    let (text, _) = thrown(&["quorum"], &["a", "b", "c"], answers);
    assert!(text.starts_with("All chain sources failed"), "{text}");
    let answers = vec![poor(), ok("\"0x01\""), poor()];
    let (text, _) = thrown(&["quorum"], &["a", "b", "c"], answers);
    assert!(text.starts_with("All chain sources failed"), "{text}");
    // Nor is it one that would fill the request's memory, that says nothing,
    // or that is one endpoint's word for what the contract did.
    let long = "x".repeat(1_100);
    let broken = || Answer::Rpc {
        status: 200,
        body: exact(r#"{"jsonrpc":"2.0","id":1,"error":true}"#.to_owned()),
    };
    let with_data = |data: &str| Answer::Rpc {
        status: 200,
        body: exact(format!(
            r#"{{"jsonrpc":"2.0","id":1,"error":{{"code":-32000,"message":"no","data":{data}}}}}"#
        )),
    };
    let others = || {
        [
            node_error(-32000, &long),
            broken(),
            node_error(3, "no"),
            node_error(-32000, "missing Revert data"),
            // Escaped, it isn't the hex that providers can agree on.
            with_data(r#""0x08c379\u00610""#),
            with_data("{}"),
        ]
    };
    for other in others() {
        let answers = vec![down(), down(), other];
        let (text, code) = thrown(every, &["a", "b", "c"], answers);
        assert!(text.starts_with("All chain sources failed"), "{text}");
        assert_eq!(code, "none");
    }
    for other in others() {
        let answers = vec![poor(), poor(), other];
        assert_eq!(
            thrown(every, &["a", "b", "c"], answers),
            said(POOR, "-32000")
        );
    }
}

/// Only a call has a reason that is about the call. A receipt's wait would
/// take one endpoint's "method not found" for the end of it.
#[test]
fn what_the_members_said_of_another_read_stays_the_report() {
    for (method, params) in [
        ("eth_getTransactionReceipt", r#"["0xabc"]"#),
        ("eth_getBalance", r#"["0xabc","latest"]"#),
    ] {
        let mut world = World::new(
            Bounds::default(),
            &[chain(
                1,
                &["quorum", "direct"],
                &["a", "b", "c"],
                ("3", "2", "5000"),
            )],
        );
        let id = world.submit(read(1, method, params), None);
        for at in 0..3 {
            let io = world.rpcs()[at].0;
            world.answer(io, node_error(-32601, "the method does not exist"));
        }
        match &world.reply(id).result {
            Err(ChainError::Thrown(thrown)) => assert_eq!(thrown.code(), None, "{method}"),
            other => panic!("{other:?}"),
        }
    }
}

#[test]
fn a_revert_after_the_verification_timer_agrees_with_none() {
    // A page's read gives the quorum 2 s, and Direct its members' 5.
    for (second, agreed) in [(1_999, true), (2_001, false)] {
        let mut world = World::new(
            Bounds::default(),
            &[chain(
                1,
                &["quorum", "direct"],
                &["a", "b", "c"],
                ("3", "2", "5000"),
            )],
        );
        let id = world.submit(interactive("eth_call", CALL, "https://a.example"), None);
        let members = world.rpcs();
        let boom = || reverted(3, "execution reverted", "0x08c379a0");
        world.answer(members[0].0, boom());
        world.run(second);
        world.answer(members[1].0, boom());
        assert_eq!(world.replied(id), agreed, "{second}");
        world.answer(members[2].0, ok("\"0x01\""));
        let want = (!agreed).then_some("\"0x01\"");
        assert_eq!(result(world.reply(id)), want, "{second}");
    }
}

#[test]
fn reverts_that_can_no_longer_agree_are_let_go() {
    // Three of three needed, and one is down: each of the others' errors is
    // let go as it comes, so the second has room.
    let bounds = Bounds {
        request_bytes: standing(&["quorum", "direct"], CALL) + 9_000,
        ..Bounds::default()
    };
    let mut world = World::new(
        bounds,
        &[chain(
            1,
            &["quorum", "direct"],
            &["a", "b", "c", "d"],
            ("3", "3", "5000"),
        )],
    );
    let id = world.submit(read(1, "eth_call", CALL), None);
    let members = world.rpcs();
    world.answer(members[0].0, Answer::Failed(Transport::Network));
    for (member, digit) in members[1..].iter().zip(["a", "b"]) {
        let data = format!("0x{}", digit.repeat(3_000));
        world.answer(member.0, reverted(3, "execution reverted", &data));
    }
    assert!(!world.replied(id), "{:?}", protocol(world.reply(id)));
    world.answer(world.rpcs()[3].0, ok("\"0x01\""));
    assert_eq!(result(world.reply(id)), Some("\"0x01\""));
}

#[test]
fn two_endpoints_of_one_provider_dont_agree_on_a_revert() {
    let mut world = World::new(
        Bounds::default(),
        &[grouped(
            &["quorum", "direct"],
            &[("a1", Some(0)), ("a2", Some(0)), ("b", Some(1))],
        )],
    );
    let id = world.submit(read(1, "eth_call", CALL), None);
    let boom = || reverted(3, "execution reverted", "0x08c379a0");
    // a1 and b are asked; b is down, so a2 comes with Direct, whose answer
    // is one endpoint's.
    let members = world.rpcs();
    world.answer(members[0].0, boom());
    world.answer(members[1].0, Answer::Failed(Transport::Network));
    let (io, _, endpoint, _) = world.rpcs()[2].clone();
    assert_eq!(endpoint, "a2");
    assert!(!world.replied(id));
    world.answer(io, ok("\"0x01\""));
    assert_eq!(result(world.reply(id)), Some("\"0x01\""));
}

// ---------------------------------------------------------------------------
// The Ant profile's answer cap (main's #1650)

/// A numeric scan of 4,097 blocks: wide enough for the truncation check.
const SCAN: &str = r#"[{"fromBlock":"0x0","toBlock":"0x1000"}]"#;
/// Logs only in its last 1,000 blocks: suspect, so it is checked.
const TAIL_LOGS: &str = r#"[{"blockNumber":"0xfff"}]"#;
/// The refusal of a result over the profile's 4 MiB.
const OVERSIZED: &str = "response size exceeds 4194304 bytes; narrow the block range";

fn ant_scan(chain_id: u64, params: &str) -> Call {
    Call::Read {
        chain_id,
        method: "eth_getLogs".into(),
        params: params.into(),
        options: ReadOptions::ant_scan(),
    }
}

/// Each RPC request's `max_bytes`, in order.
fn max_bytes(world: &World) -> Vec<usize> {
    world
        .requests
        .iter()
        .filter_map(|(_, _, request, _)| match request {
            Request::Rpc { max_bytes, .. } => Some(*max_bytes),
            _ => None,
        })
        .collect()
}

/// The reply's error: its message and its own properties' JSON.
fn thrown(reply: &Reply) -> (String, Vec<(&'static str, Option<String>)>) {
    match &reply.result {
        Err(ChainError::Thrown(error)) => (
            error.message.to_string_lossy(),
            error
                .props
                .iter()
                .map(|(key, value)| (*key, value.json().map(str::to_owned)))
                .collect(),
        ),
        other => panic!("{other:?}"),
    }
}

fn oversized_props() -> Vec<(&'static str, Option<String>)> {
    vec![
        ("name", Some(r#""OversizedResponseError""#.to_owned())),
        ("code", Some("-32005".to_owned())),
    ]
}

/// An Ant scan's requests carry main's 4 MiB (main's #1650): main stops
/// reading a body the moment it passes it, as main's `readBoundedJson` does,
/// and the exchange is the endpoint's failure, as on main: the coded
/// response-size refusal Ant halves its window on, ranked as the request's,
/// so through Direct the request ends at its first endpoint. It serves no
/// span and teaches no range cap or cooldown, so the next scan asks the same
/// endpoint the same span. Any other read keeps the bounds' 18 MiB and
/// today's `too_large`, a source failure.
#[test]
fn an_ant_scan_over_4_mib_is_a_coded_refusal_of_the_request() {
    let mut world = World::new(
        Bounds::default(),
        &[chain(1, &["direct"], &["a", "b"], ("2", "2", "5000"))],
    );
    let id = world.submit(ant_scan(1, SCAN), None);
    assert_eq!(max_bytes(&world), [4 * 1024 * 1024]);
    world.answer(world.rpcs()[0].0, Answer::Failed(Transport::TooLarge));
    assert_eq!(
        thrown(world.reply(id)),
        (OVERSIZED.to_owned(), oversized_props())
    );
    // One try: the other endpoint isn't asked.
    assert_eq!(world.rpcs().len(), 1);
    // The endpoint's failure, as on main: it serves no span, and nothing is
    // learned, no cap, no cooldown.
    let learned = |world: &World| world.machine.state_tables().log_range.clone();
    assert!(learned(&world).is_empty());
    let again = world.submit(ant_scan(1, SCAN), None);
    let rpcs = world.rpcs();
    assert_eq!(rpcs.len(), 2);
    assert_eq!(rpcs[1].2, "a");
    // A body delivered over the cap anyway: the same, unread.
    world.answer(
        rpcs[1].0,
        ok(&format!(r#"["{}"]"#, "a".repeat(4 * 1024 * 1024))),
    );
    assert_eq!(
        thrown(world.reply(again)),
        (OVERSIZED.to_owned(), oversized_props())
    );
    assert_eq!(world.rpcs().len(), 2);
    assert!(learned(&world).is_empty());
    // Another read keeps the bounds' cap and today's text, a source
    // failure: each endpoint is asked.
    let call = world.submit(read(1, "eth_call", CALL), None);
    world.answer(world.rpcs()[2].0, Answer::Failed(Transport::TooLarge));
    world.answer(world.rpcs()[3].0, Answer::Failed(Transport::TooLarge));
    assert_eq!(max_bytes(&world)[2..], [18 * 1024 * 1024; 2]);
    assert_eq!(thrown(world.reply(call)).0, "The RPC answer is too large");
}

/// Through the quorum, members whose bodies pass the cap end the request
/// with the refusal, and Direct after it isn't asked, as on main.
#[test]
fn an_ant_scans_quorum_over_4_mib_doesnt_go_on_to_direct() {
    let mut world = World::new(
        Bounds::default(),
        &[chain(
            1,
            &["quorum", "direct"],
            &["a", "b", "c"],
            ("3", "2", "5000"),
        )],
    );
    let id = world.submit(ant_scan(1, SCAN), None);
    let members = world.rpcs();
    assert_eq!(members.len(), 3);
    for (io, ..) in &members {
        if !world.replied(id) {
            world.answer(*io, Answer::Failed(Transport::TooLarge));
        }
    }
    assert_eq!(
        thrown(world.reply(id)),
        (OVERSIZED.to_owned(), oversized_props())
    );
    assert_eq!(world.rpcs().len(), 3, "Direct isn't asked");
}

/// A quorum scan whose agreed answer is suspect, then its truncation
/// check's members answered `probe`: the reply.
fn checked_scan(probe: [Answer; 3]) -> Reply {
    let mut world = World::new(
        Bounds::default(),
        &[chain(1, &["quorum"], &["a", "b", "c"], ("3", "2", "5000"))],
    );
    let id = world.submit(ant_scan(1, SCAN), None);
    let members = world.rpcs();
    assert_eq!(members.len(), 3);
    world.answer(members[0].0, ok(TAIL_LOGS));
    world.answer(members[1].0, ok(TAIL_LOGS));
    // The check asks the blocks before, of three members.
    let checks: Vec<_> = world.rpcs().into_iter().skip(3).collect();
    assert_eq!(checks.len(), 3, "{checks:?}");
    for ((io, ..), answer) in checks.iter().zip(probe) {
        if !world.replied(id) {
            world.answer(*io, answer);
        }
    }
    world.run(10_000);
    world.reply(id).clone()
}

fn truncated(reply: &Reply) -> bool {
    matches!(
        &reply.result,
        Err(ChainError::Thrown(error)) if error.class == fc_chain::machine::ErrorClass::TruncatedLogs
    )
}

/// The truncation check, fail closed (main's #1650): an answer over the
/// cap says the blocks before hold logs. Through the quorum it is a vote,
/// which takes m members as an answer does, and the same vote as any
/// non-empty log list; only an empty list says there are none.
#[test]
fn an_oversized_truncation_check_is_a_vote_for_earlier_logs() {
    let empty = || ok("[]");
    let logs = || ok(r#"[{"blockNumber":"0x10"}]"#);
    let over = || Answer::Failed(Transport::TooLarge);
    // One oversized member against an m-agreeing quorum of empty lists:
    // the answer stands.
    let reply = checked_scan([over(), empty(), empty()]);
    assert_eq!(result(&reply), Some(TAIL_LOGS), "{reply:?}");
    // The check asks only whether the blocks before hold logs: two
    // different non-empty lists agree that they do.
    let other_logs = || ok(r#"[{"blockNumber":"0x20"},{"blockNumber":"0x21"}]"#);
    assert!(truncated(&checked_scan([logs(), other_logs(), empty()])));
    // Oversized and a non-empty list group together: cut short.
    assert!(truncated(&checked_scan([over(), logs(), empty()])));
    assert!(truncated(&checked_scan([logs(), over(), empty()])));
    // m oversized members: cut short.
    assert!(truncated(&checked_scan([over(), over(), empty()])));
    // Empty lists: the answer stands.
    let reply = checked_scan([empty(), empty(), over()]);
    assert_eq!(result(&reply), Some(TAIL_LOGS), "{reply:?}");
    // One oversized member alone, the others failing: no quorum, and a
    // failed check accepts the answer, as before.
    let failed = || Answer::Failed(Transport::Network);
    let reply = checked_scan([over(), failed(), failed()]);
    assert_eq!(result(&reply), Some(TAIL_LOGS), "{reply:?}");
}

/// Through Direct, the checked endpoint's answer over the cap is earlier
/// logs: cut short.
#[test]
fn an_oversized_direct_truncation_check_cuts_the_answer_short() {
    let mut world = World::new(
        Bounds::default(),
        &[chain(1, &["direct"], &["a"], ("2", "2", "5000"))],
    );
    let id = world.submit(ant_scan(1, SCAN), None);
    world.answer(world.rpcs()[0].0, ok(TAIL_LOGS));
    let rpcs = world.rpcs();
    assert_eq!(rpcs.len(), 2, "the check asks the same endpoint");
    assert_eq!(rpcs[1].2, "a");
    world.answer(rpcs[1].0, Answer::Failed(Transport::TooLarge));
    assert!(truncated(world.reply(id)), "{:?}", world.reply(id));
    // The scan's and its probe's ids are as wide as main's.
    for (io, ..) in &rpcs {
        assert_eq!(rpc_id(&world, *io).len(), 13);
    }
}

/// The check's later rounds count votes the same way (main's #1650): with
/// k = 2, a first round's non-empty list and a second round's other
/// non-empty list are two votes for earlier logs; so are a first round's
/// answer over the cap and a second round's list. An empty list after one
/// oversized answer is no agreement, and the answer stands.
#[test]
fn a_truncation_checks_later_rounds_count_earlier_logs_alike() {
    let run = |first: Answer, second: Answer| {
        let mut world = World::new(
            Bounds::default(),
            &[chain(
                1,
                &["quorum"],
                &["a", "b", "c", "d"],
                ("2", "2", "5000"),
            )],
        );
        let id = world.submit(ant_scan(1, SCAN), None);
        let scan = world.rpcs();
        assert_eq!(scan.len(), 2);
        for (io, ..) in &scan {
            world.answer(*io, ok(TAIL_LOGS));
        }
        // The check's first round: a and b.
        let round: Vec<_> = world.rpcs().into_iter().skip(2).collect();
        assert_eq!(
            round.iter().map(|r| r.2.as_str()).collect::<Vec<_>>(),
            ["a", "b"]
        );
        world.answer(round[0].0, first);
        world.answer(round[1].0, Answer::Failed(Transport::Network));
        // Its second: c and d.
        let round: Vec<_> = world.rpcs().into_iter().skip(4).collect();
        assert_eq!(
            round.iter().map(|r| r.2.as_str()).collect::<Vec<_>>(),
            ["c", "d"]
        );
        world.answer(round[0].0, second);
        if !world.replied(id) {
            world.answer(round[1].0, Answer::Failed(Transport::Network));
        }
        world.run(10_000);
        world.reply(id).clone()
    };
    let logs = || ok(r#"[{"blockNumber":"0x10"}]"#);
    let other_logs = || ok(r#"[{"blockNumber":"0x20"},{"blockNumber":"0x21"}]"#);
    let over = || Answer::Failed(Transport::TooLarge);
    assert!(truncated(&run(logs(), other_logs())));
    assert!(truncated(&run(over(), logs())));
    assert!(truncated(&run(logs(), over())));
    let reply = run(over(), ok("[]"));
    assert_eq!(result(&reply), Some(TAIL_LOGS), "{reply:?}");
}

/// Logs spread over the scan: not suspect, so not checked.
const SPREAD_LOGS: &str = r#"[{"blockNumber":"0x10"},{"blockNumber":"0xfff"}]"#;
/// The range refusal a capped endpoint gives.
const HINT: &str = "query exceeds max block range 10000";

/// An answer over the profile's 4 MiB: main's `too_large`, sent the moment
/// the body passes the request's `max_bytes` (`past: true`), or 5 MiB of logs
/// delivered whole anyway (`past: false`), which the core refuses alike.
fn big(past: bool) -> Answer {
    if past {
        Answer::Failed(Transport::TooLarge)
    } else {
        ok(&format!(
            r#"[{{"blockNumber":"0x10","data":"0x{}"}}]"#,
            "00".repeat(5 * 512 * 1024)
        ))
    }
}

/// A fresh span (no quorum known to serve it), the quorum then Direct, k = 3
/// and m = 2: the members' answers in order, and the reply with the RPCs
/// made.
fn fresh_scan(answers: [Answer; 3]) -> (Reply, usize) {
    let mut world = World::new(
        Bounds::default(),
        &[chain(
            1,
            &["quorum", "direct"],
            &["a", "b", "c"],
            ("3", "2", "5000"),
        )],
    );
    let id = world.submit(ant_scan(1, SCAN), None);
    let members = world.rpcs();
    assert_eq!(members.len(), 3);
    for ((io, ..), answer) in members.iter().zip(answers) {
        if !world.replied(id) && world.cancelled(*io).is_none() {
            world.answer(*io, answer);
        }
    }
    world.run(60_000);
    (world.reply(id).clone(), world.rpcs().len())
}

/// The endpoints cooling down, in configuration order.
fn cooling(world: &World) -> Vec<String> {
    world
        .machine
        .state_tables()
        .log_range
        .iter()
        .filter(|(_, entry)| entry.cool_until > 0)
        .filter_map(|(key, _)| key.split(' ').nth(1).map(str::to_owned))
        .collect()
}

/// A scan whose members answer in the order given, each unless the round
/// has cancelled it: `(endpoint index, answer)`. The reply and the RPCs.
fn scan_in_order(
    k_m: (&str, &str),
    endpoints: &[&str],
    filter: &str,
    order: Vec<(usize, Answer)>,
) -> (World, Reply, usize) {
    let mut world = World::new(
        Bounds::default(),
        &[chain(
            1,
            &["quorum", "direct"],
            endpoints,
            (k_m.0, k_m.1, "5000"),
        )],
    );
    let id = world.submit(ant_scan(1, filter), None);
    let members = world.rpcs();
    for (at, answer) in order {
        let io = members[at].0;
        if !world.replied(id) && world.cancelled(io).is_none() {
            world.answer(io, answer);
        }
    }
    world.run(60_000);
    let reply = world.reply(id).clone();
    let rpcs = world.rpcs().len();
    (world, reply, rpcs)
}

/// Every order of three answers.
fn orders<T: Clone>(three: [T; 3]) -> Vec<Vec<(usize, T)>> {
    let mut all = Vec::new();
    for a in 0..3 {
        for b in 0..3 {
            for c in 0..3 {
                if a != b && b != c && a != c {
                    all.push(
                        [a, b, c]
                            .into_iter()
                            .map(|at| (at, three[at].clone()))
                            .collect(),
                    );
                }
            }
        }
    }
    all
}

/// Plays a request to its reply: each RPC from the `from`th on, as it comes
/// and unless cancelled, answered by `answer` for its endpoint. The reply,
/// and the endpoints asked for it in order.
fn played_from(
    world: &mut World,
    id: u64,
    from: usize,
    answer: impl Fn(&str) -> Answer,
) -> (Reply, Vec<String>) {
    let mut done = from;
    while !world.replied(id) {
        let rpcs = world.rpcs();
        let Some((io, _, endpoint, _)) = rpcs.get(done).cloned() else {
            world.run(world.machine.now() + 60_000);
            break;
        };
        done += 1;
        if world.cancelled(io).is_none() {
            world.answer(io, answer(&endpoint));
        }
    }
    let asked = world.rpcs().into_iter().skip(from).map(|r| r.2).collect();
    (world.reply(id).clone(), asked)
}

/// The same from the first RPC.
fn played(world: &mut World, id: u64, answer: impl Fn(&str) -> Answer) -> (Reply, Vec<String>) {
    played_from(world, id, 0, answer)
}

/// The invariant: for the same endpoint events in the same order, a body
/// crossing 4 MiB included, the core's answer to Ant is main's #1650's.
/// Codex's first case (core #771): on a fresh span, a stale `[]`, then two
/// answers over the cap, each the endpoint's failure as on main: Direct
/// reuses the `[]`, as main does (freedom-browser #1653). With the `[]` last,
/// main's round ends before it, and the request ends with the refusal.
/// Answers agreeing under the cap are served, as on main.
#[test]
fn a_stale_empty_list_beside_two_answers_over_the_cap() {
    for past in [false, true] {
        let (reply, rpcs) = fresh_scan([ok("[]"), big(past), big(past)]);
        assert_eq!(result(&reply), Some("[]"), "{past}: {reply:?}");
        assert_eq!(rpcs, 3, "{past}: Direct reuses, and asks no one");
        let (reply, rpcs) = fresh_scan([big(past), big(past), ok("[]")]);
        assert_eq!(
            thrown(&reply),
            (OVERSIZED.to_owned(), oversized_props()),
            "{past}"
        );
        assert_eq!(rpcs, 3, "{past}: Direct isn't asked");
        for answers in [
            [ok(SPREAD_LOGS), ok(SPREAD_LOGS), big(past)],
            [big(past), ok(SPREAD_LOGS), ok(SPREAD_LOGS)],
        ] {
            let (reply, _) = fresh_scan(answers);
            assert_eq!(result(&reply), Some(SPREAD_LOGS), "{past}: {reply:?}");
        }
        let (reply, _) = fresh_scan([ok("[]"), big(past), ok("[]")]);
        assert_eq!(result(&reply), Some("[]"), "{past}: {reply:?}");
    }
}

/// Codex's second case (core #771): a fresh span of 0x4001 blocks, k = 3
/// and m = 2. a has a stale `[]`, b refuses the range, and c's answer is
/// over the cap, the endpoint's failure as on main. As main does, the core
/// reuses the `[]` in the four orders where it comes before the round ends,
/// and refuses in the two with it last (freedom-browser #1653), with c's
/// refusal, which ranks over b's hint.
#[test]
fn a_stale_empty_list_a_range_hint_and_one_answer_over_the_cap() {
    const WIDE: &str = r#"[{"fromBlock":"0x0","toBlock":"0x4000"}]"#;
    for past in [false, true] {
        let answers = [ok("[]"), node_error(-32005, HINT), big(past)];
        for order in orders(answers) {
            let seen: Vec<usize> = order.iter().map(|(at, _)| *at).collect();
            let (_, reply, rpcs) = scan_in_order(("3", "2"), &["a", "b", "c"], WIDE, order);
            if seen.last() == Some(&0) {
                let message = thrown(&reply).0;
                assert_eq!(message, OVERSIZED, "{past} {seen:?}");
                assert!(fc_chain::ant_shrinks_log_scan_on(
                    &message.encode_utf16().collect::<Vec<u16>>()
                ));
            } else {
                assert_eq!(result(&reply), Some("[]"), "{past} {seen:?}: {reply:?}");
            }
            assert_eq!(rpcs, 3, "{past} {seen:?}: Direct asks no one");
        }
        // Two agreeing on `[]` are served, as on main, in every order.
        for order in orders([ok("[]"), ok("[]"), big(past)]) {
            let seen: Vec<usize> = order.iter().map(|(at, _)| *at).collect();
            let (_, reply, _) = scan_in_order(("3", "2"), &["a", "b", "c"], SCAN, order);
            assert_eq!(result(&reply), Some("[]"), "{past} {seen:?}: {reply:?}");
        }
        // At m = 3, Direct reuses the `[]` beside the answer over the cap,
        // either way round, as main does.
        let order = |first: Answer, second: Answer| {
            vec![
                (0, first),
                (1, second),
                (2, Answer::Failed(Transport::Network)),
                (3, Answer::Failed(Transport::Network)),
            ]
        };
        let endpoints = ["a", "b", "c", "d"];
        for (first, second) in [(big(past), ok("[]")), (ok("[]"), big(past))] {
            let (_, reply, rpcs) =
                scan_in_order(("4", "3"), &endpoints, SCAN, order(first, second));
            assert_eq!(result(&reply), Some("[]"), "{past}: {reply:?}");
            assert_eq!(rpcs, 4, "{past}: Direct reuses, and asks no one");
        }
    }
}

/// An answer over the cap is the endpoint's failure, as on main: with the
/// others hanging, the round waits on them, and the first to time out ends
/// it, the rest cut, not cooled, as on main.
#[test]
fn members_out_after_an_answer_over_the_cap_end_as_on_main() {
    for past in [false, true] {
        let mut world = World::new(
            Bounds::default(),
            &[chain(
                1,
                &["quorum", "direct"],
                &["a", "b", "c"],
                ("3", "2", "5000"),
            )],
        );
        let id = world.submit(ant_scan(1, SCAN), None);
        let members = world.rpcs();
        world.answer(members[0].0, big(past));
        world.run(fc_chain::LOG_SCAN_QUORUM_TIMEOUT_MS - 1);
        assert!(!world.replied(id));
        world.run(fc_chain::LOG_SCAN_QUORUM_TIMEOUT_MS);
        assert_eq!(
            thrown(world.reply(id)),
            (OVERSIZED.to_owned(), oversized_props())
        );
        assert_eq!(world.rpcs().len(), 3, "Direct asks no one");
        assert_eq!(cooling(&world), ["b"], "{past}");

        let mut world = World::new(
            Bounds::default(),
            &[chain(
                1,
                &["quorum", "direct"],
                &["a", "b", "c", "d"],
                ("4", "2", "5000"),
            )],
        );
        let id = world.submit(ant_scan(1, SCAN), None);
        let members = world.rpcs();
        world.answer(members[0].0, big(past));
        world.answer(members[1].0, big(past));
        assert!(!world.replied(id), "c and d may still agree");
        world.run(fc_chain::LOG_SCAN_QUORUM_TIMEOUT_MS);
        assert_eq!(
            thrown(world.reply(id)),
            (OVERSIZED.to_owned(), oversized_props())
        );
        assert_eq!(cooling(&world), ["c"], "{past}");
    }
}

/// The request's error is main's: the first ranked as the request's. A
/// result-count refusal before answers over the cap is the one Ant gets,
/// and narrows on as well.
#[test]
fn the_request_keeps_its_first_error_of_the_requests_rank() {
    for past in [false, true] {
        let mut world = World::new(
            Bounds::default(),
            &[chain(
                1,
                &["quorum", "direct"],
                &["a", "b", "c", "d"],
                ("4", "2", "5000"),
            )],
        );
        // a and b serve the span.
        let first = world.submit(ant_scan(1, SCAN), None);
        let (reply, _) = played(&mut world, first, |_| ok("[]"));
        assert_eq!(result(&reply), Some("[]"));
        let from = world.rpcs().len();
        let id = world.submit(ant_scan(1, SCAN), None);
        let (reply, asked) = played_from(&mut world, id, from, |endpoint| match endpoint {
            "a" => node_error(-32602, "query returned more than 10000 results"),
            "b" => big(past),
            _ => Answer::Failed(Transport::Network),
        });
        assert_eq!(
            thrown(&reply).0,
            "query returned more than 10000 results",
            "{past}"
        );
        assert_eq!(asked, ["a", "b", "c", "d"], "{past}: Direct isn't asked");
        let from = world.rpcs().len();
        world.run(world.machine.now() + 60_000);
        let id = world.submit(ant_scan(1, SCAN), None);
        let (reply, _) = played_from(&mut world, id, from, |endpoint| match endpoint {
            "a" => node_error(-32602, "query returned more than 10000 results"),
            _ => big(past),
        });
        assert_eq!(
            thrown(&reply).0,
            "query returned more than 10000 results",
            "{past}"
        );
    }
}

/// Codex's third case (core #771): k = 3, m = 2, the quorum then Direct.
/// Over 65,536 blocks a answers a stale `[]`, b names its 10,000-block cap
/// and c's answer is over the cap, the endpoint's failure as on main. Direct
/// reuses a's `[]` at once, as main does: a named limit shared with main.
/// Before #1650, with c's answer read, Ant halved and narrowed until a and b
/// agreed.
#[test]
fn a_wide_scan_reuses_the_stale_empty_list_as_on_main() {
    let wide = |to: &str| format!(r#"[{{"fromBlock":"0x0","toBlock":"{to}"}}]"#);
    for past in [false, true] {
        let mut world = World::new(
            Bounds::default(),
            &[chain(
                1,
                &["quorum", "direct"],
                &["a", "b", "c"],
                ("3", "2", "5000"),
            )],
        );
        let id = world.submit(ant_scan(1, &wide("0xffff")), None);
        let (reply, asked) = played(&mut world, id, |endpoint| match endpoint {
            "a" => ok("[]"),
            "b" => node_error(-32005, HINT),
            _ => big(past),
        });
        assert_eq!(result(&reply), Some("[]"), "{past}: {reply:?}");
        assert_eq!(
            asked,
            ["a", "b", "c"],
            "{past}: Direct reuses, and asks no one"
        );
    }
}

/// A junk body over the cap is unread, and the endpoint's failure, as on
/// main: with a correct `[]` first and one endpoint offline, Direct reuses
/// the `[]` on a fresh span, request after request, as main does, and so
/// beside a body main stopped at the cap, over many blocks or one. A
/// one-block answer over 4 MiB gets main's refusal too: Ant v0.5.81 halves
/// only a window wider than one block, so it returns that error from its
/// scan, keeps its progress and retries later.
#[test]
fn a_junk_body_over_the_cap_is_the_endpoints_failure() {
    let junk = || Answer::Rpc {
        status: 200,
        body: exact("x".repeat(5 * 1024 * 1024)),
    };
    let mut world = World::new(
        Bounds::default(),
        &[chain(
            1,
            &["quorum", "direct"],
            &["a", "b", "c"],
            ("3", "2", "5000"),
        )],
    );
    for _ in 0..2 {
        let from = world.rpcs().len();
        let id = world.submit(ant_scan(1, SCAN), None);
        let (reply, _) = played_from(&mut world, id, from, |endpoint| match endpoint {
            "a" => ok("[]"),
            "b" => Answer::Failed(Transport::Network),
            _ => junk(),
        });
        assert_eq!(result(&reply), Some("[]"), "{reply:?}");
        world.run(world.machine.now() + 60_000);
    }
    let answers = || [ok("[]"), Answer::Failed(Transport::Network), big(true)];
    let (reply, rpcs) = fresh_scan(answers());
    assert_eq!(result(&reply), Some("[]"), "{reply:?}");
    assert_eq!(rpcs, 3, "Direct reuses, and asks no one");
    // One block.
    const BLOCK: &str = r#"[{"fromBlock":"0x5","toBlock":"0x5"}]"#;
    let order = answers().into_iter().enumerate().collect();
    let (world, reply, _) = scan_in_order(("3", "2"), &["a", "b", "c"], BLOCK, order);
    assert_eq!(result(&reply), Some("[]"), "{reply:?}");
    assert_eq!(cooling(&world), ["b"]);
    let order = vec![(0, big(false)), (1, big(false))];
    let (_, reply, _) = scan_in_order(("3", "2"), &["a", "b", "c"], BLOCK, order);
    assert_eq!(thrown(&reply), (OVERSIZED.to_owned(), oversized_props()));
}

/// Codex's fourth review of core #771, R4.1: narrowing after an answer over
/// the cap. k = 3, m = 2, a fresh span of 32,768 blocks: a sends logs over
/// the cap, one at block 0x10; b and c name caps of 10,000 and 100 blocks.
/// Before #1650 Direct served a's answer. Now it is refused, as on main, and
/// Ant halves.
/// - Over 16,384 blocks a throttles and c, cut before it named its cap, is
///   asked too, as on main; Ant is told b's cap.
/// - Over 8,192 blocks only b can serve the span, and its stale `[]` is
///   served, as on main: a named limit shared with main, whose narrowing
///   loses the log at 0x10 the same way.
#[test]
fn narrowing_after_an_answer_over_the_cap_serves_mains_answer() {
    let wide = |to: &str| format!(r#"[{{"fromBlock":"0x0","toBlock":"{to}"}}]"#);
    for past in [false, true] {
        let mut world = World::new(
            Bounds::default(),
            &[chain(
                1,
                &["quorum", "direct"],
                &["a", "b", "c"],
                ("3", "2", "5000"),
            )],
        );
        let id = world.submit(ant_scan(1, &wide("0x7fff")), None);
        let (reply, asked) = played(&mut world, id, |endpoint| match endpoint {
            "a" => big(past),
            "b" => node_error(-32005, HINT),
            _ => node_error(-32005, "query exceeds max block range 100"),
        });
        assert_eq!(
            thrown(&reply),
            (OVERSIZED.to_owned(), oversized_props()),
            "{past}"
        );
        assert_eq!(asked, ["a", "b", "c"], "{past}");
        let from = world.rpcs().len();
        let id = world.submit(ant_scan(1, &wide("0x3fff")), None);
        let (reply, asked) = played_from(&mut world, id, from, |endpoint| match endpoint {
            "a" => node_error(-32005, "rate limit exceeded"),
            _ => node_error(-32005, "query exceeds max block range 100"),
        });
        assert_eq!(thrown(&reply).0, HINT, "{past}: {reply:?}");
        assert_eq!(asked, ["a", "c"], "{past}");
        let from = world.rpcs().len();
        let id = world.submit(ant_scan(1, &wide("0x1fff")), None);
        let (reply, asked) = played_from(&mut world, id, from, |_| ok("[]"));
        assert_eq!(asked, ["b"], "{past}");
        assert_eq!(result(&reply), Some("[]"), "{past}: {reply:?}");
    }
}

/// Codex's fifth review of core #771: k = 3, m = 2, a fresh span of 32,768
/// blocks. a's answer is over the cap, b names its 10,000-block cap, and c
/// would answer HTTP 503 late. As on main, a's failure and b's cap end the
/// round: c is cut, not cooled. Over 16,384 blocks a throttles and c sends
/// the logs, which hold every log a's answer held: Direct serves them, as
/// main does.
#[test]
fn a_late_failure_doesnt_lose_the_logs_of_an_answer_over_the_cap() {
    let wide = |to: &str| format!(r#"[{{"fromBlock":"0x0","toBlock":"{to}"}}]"#);
    for past in [false, true] {
        let mut world = World::new(
            Bounds::default(),
            &[chain(
                1,
                &["quorum", "direct"],
                &["a", "b", "c"],
                ("3", "2", "5000"),
            )],
        );
        let id = world.submit(ant_scan(1, &wide("0x7fff")), None);
        let (reply, asked) = played(&mut world, id, |endpoint| match endpoint {
            "a" => big(past),
            "b" => node_error(-32005, HINT),
            _ => Answer::Rpc {
                status: 503,
                body: exact("Service Unavailable".to_owned()),
            },
        });
        assert_eq!(
            thrown(&reply),
            (OVERSIZED.to_owned(), oversized_props()),
            "{past}"
        );
        assert_eq!(asked, ["a", "b", "c"], "{past}");
        assert_eq!(cooling(&world), Vec::<String>::new(), "{past}: c is cut");
        let from = world.rpcs().len();
        let id = world.submit(ant_scan(1, &wide("0x3fff")), None);
        let (reply, asked) = played_from(&mut world, id, from, |endpoint| match endpoint {
            "a" => node_error(-32005, "rate limit exceeded"),
            _ => ok(SPREAD_LOGS),
        });
        assert_eq!(asked, ["a", "c"], "{past}");
        assert_eq!(result(&reply), Some(SPREAD_LOGS), "{past}: {reply:?}");
    }
}

/// Logs at `blocks`, padded together past the result cap: an answer over
/// 4 MiB that is read, with those blocks and counts.
fn big_with(blocks: &[u64]) -> Answer {
    let pad = "00".repeat(5 * 1024 * 1024 / 2 / blocks.len());
    let logs: Vec<String> = blocks
        .iter()
        .map(|block| format!(r#"{{"blockNumber":"0x{block:x}","data":"0x{pad}"}}"#))
        .collect();
    ok(&format!("[{}]", logs.join(",")))
}

/// Codex's sixth and eighth reviews of core #771: R6. k = 3, m = 2, a fresh
/// span of 32,768 blocks: a answers a small list with logs at blocks 0x10
/// and 0x20, b names its 10,000-block cap, and c's answer is over the cap,
/// the endpoint's failure as on main. Direct reuses a's list at once, as
/// main does.
#[test]
fn a_list_with_logs_is_reused_after_an_answer_over_the_cap() {
    let list = r#"[{"blockNumber":"0x10"},{"blockNumber":"0x20"}]"#;
    for past in [true, false] {
        let (_, reply, rpcs) = scan_in_order(
            ("3", "2"),
            &["a", "b", "c"],
            r#"[{"fromBlock":"0x0","toBlock":"0x7fff"}]"#,
            vec![(0, ok(list)), (1, node_error(-32005, HINT)), (2, big(past))],
        );
        assert_eq!(result(&reply), Some(list), "{past}: {reply:?}");
        assert_eq!(rpcs, 3, "{past}: Direct reuses, and asks no one");
    }
}

/// Codex's ninth review of core #771: R9. A fresh span of 32,768 blocks,
/// k = 3, m = 2, four providers. b and c name 10,000-block caps, then a's
/// answer is over the cap, read, with logs at blocks 0x10 and 0x17; d isn't
/// asked yet. As on main, a's answer is its failure: the request is refused,
/// and Ant halves. Over 16,384 blocks a throttles and d sends both logs: as
/// on main, Direct serves d's list. A narrower request where b and c agree
/// on a list without the log at 0x10, or on `[]`, is served their answer, as
/// on main: a named limit shared with it.
#[test]
fn a_narrower_quorum_after_an_answer_over_the_cap_is_mains() {
    let wide = |to: &str| format!(r#"[{{"fromBlock":"0x0","toBlock":"{to}"}}]"#);
    let both = r#"[{"blockNumber":"0x10"},{"blockNumber":"0x17"}]"#;
    let newest = r#"[{"blockNumber":"0x17"}]"#;
    for narrowed in [newest, "[]"] {
        let mut world = World::new(
            Bounds::default(),
            &[chain(
                1,
                &["quorum", "direct"],
                &["a", "b", "c", "d"],
                ("3", "2", "5000"),
            )],
        );
        let id = world.submit(ant_scan(1, &wide("0x7fff")), None);
        let members = world.rpcs();
        world.answer(members[1].0, node_error(-32005, HINT));
        world.answer(members[2].0, node_error(-32005, HINT));
        world.answer(members[0].0, big_with(&[0x10, 0x17]));
        world.run(world.machine.now() + 10_000);
        assert_eq!(
            thrown(world.reply(id)),
            (OVERSIZED.to_owned(), oversized_props())
        );
        let from = world.rpcs().len();
        let id = world.submit(ant_scan(1, &wide("0x3fff")), None);
        let (reply, asked) = played_from(&mut world, id, from, |endpoint| match endpoint {
            "a" => node_error(-32005, "rate limit exceeded"),
            _ => ok(both),
        });
        assert_eq!(asked, ["a", "d"]);
        assert_eq!(result(&reply), Some(both), "{reply:?}");
        // b and c agree without the log at 0x10: served, as on main.
        let from = world.rpcs().len();
        let id = world.submit(ant_scan(1, &wide("0x1fff")), None);
        let members: Vec<_> = world.rpcs().into_iter().skip(from).collect();
        assert_eq!(
            members.iter().map(|m| m.2.as_str()).collect::<Vec<_>>(),
            ["b", "c", "d"]
        );
        world.answer(members[0].0, ok(narrowed));
        world.answer(members[1].0, ok(narrowed));
        let reply = world.reply(id);
        assert_eq!(result(reply), Some(narrowed), "{reply:?}");
    }
}

/// Codex's eighth review of core #771, its first case: a fresh span of
/// 32,768 blocks, k = 4, m = 3. a answers a list under the cap with two
/// logs at block 0x10, b names its cap, c sends the newest logs over the
/// cap (one at 0x10), and d is offline. Direct reuses a's list: served at
/// once, as both references serve it.
#[test]
fn a_fuller_list_is_reused_beside_a_newer_one_over_the_cap() {
    let a = r#"[{"blockNumber":"0x10","logIndex":"0x0"},{"blockNumber":"0x10","logIndex":"0x1"},{"blockNumber":"0x20","logIndex":"0x0"}]"#;
    let order = vec![
        (0, ok(a)),
        (1, node_error(-32005, HINT)),
        (2, big_with(&[0x10, 0x20])),
        (3, Answer::Failed(Transport::Network)),
    ];
    let (_, reply, rpcs) = scan_in_order(
        ("4", "3"),
        &["a", "b", "c", "d"],
        r#"[{"fromBlock":"0x0","toBlock":"0x7fff"}]"#,
        order,
    );
    assert_eq!(result(&reply), Some(a), "{reply:?}");
    assert_eq!(rpcs, 4, "Direct reuses, and asks no one");
}

/// Codex's seventh review of core #771: a cutoff inside a block. R4.1's
/// shape: a's answer over the cap is read, with two logs at block 0x10 and
/// one at 0x20; b and c name caps of 10,000 and 100 blocks. The core refuses
/// it, as main does. Over 8,192 blocks b's answer has every block but only
/// the newer log at 0x10: it is served, as on main, a named limit shared with
/// it. b's complete answer is served too.
#[test]
fn a_cutoff_inside_a_block_is_served_as_on_main() {
    let wide = |to: &str| format!(r#"[{{"fromBlock":"0x0","toBlock":"{to}"}}]"#);
    let both = r#"[{"blockNumber":"0x10","logIndex":"0x0"},{"blockNumber":"0x10","logIndex":"0x1"},{"blockNumber":"0x20","logIndex":"0x0"}]"#;
    let newest =
        r#"[{"blockNumber":"0x10","logIndex":"0x1"},{"blockNumber":"0x20","logIndex":"0x0"}]"#;
    for answer in [newest, both] {
        let mut world = World::new(
            Bounds::default(),
            &[chain(
                1,
                &["quorum", "direct"],
                &["a", "b", "c"],
                ("3", "2", "5000"),
            )],
        );
        let id = world.submit(ant_scan(1, &wide("0x7fff")), None);
        let (reply, _) = played(&mut world, id, |endpoint| match endpoint {
            "a" => big_with(&[0x10, 0x10, 0x20]),
            "b" => node_error(-32005, HINT),
            _ => node_error(-32005, "query exceeds max block range 100"),
        });
        assert_eq!(thrown(&reply), (OVERSIZED.to_owned(), oversized_props()));
        let from = world.rpcs().len();
        let id = world.submit(ant_scan(1, &wide("0x3fff")), None);
        let (reply, _) = played_from(&mut world, id, from, |endpoint| match endpoint {
            "a" => node_error(-32005, "rate limit exceeded"),
            _ => node_error(-32005, "query exceeds max block range 100"),
        });
        assert_eq!(thrown(&reply).0, HINT, "{reply:?}");
        let from = world.rpcs().len();
        let id = world.submit(ant_scan(1, &wide("0x1fff")), None);
        let (reply, asked) = played_from(&mut world, id, from, |_| ok(answer));
        assert_eq!(asked, ["b"]);
        assert_eq!(result(&reply), Some(answer), "{reply:?}");
    }
}

/// Codex's eighth review of core #771, R8.1's counts. A fresh span of 32,768
/// blocks, k = 3, m = 2: b's newest logs over the cap (one at block 0x10)
/// come first, then c's list with both logs at 0x10, then a's stale `[]`.
/// a and c have both served the span, so it stays the quorum's, and the
/// request ends with b's refusal, as on main. Over 16,384 blocks, b and c
/// capped, a's lone list with one log at 0x10 is served, as on main: a named
/// limit shared with it.
#[test]
fn a_short_list_after_a_refusal_is_served_as_on_main() {
    let wide = |to: &str| format!(r#"[{{"fromBlock":"0x0","toBlock":"{to}"}}]"#);
    let both =
        r#"[{"blockNumber":"0x10","logIndex":"0x0"},{"blockNumber":"0x10","logIndex":"0x1"}]"#;
    let mut world = World::new(
        Bounds::default(),
        &[chain(
            1,
            &["quorum", "direct"],
            &["a", "b", "c"],
            ("3", "2", "5000"),
        )],
    );
    let id = world.submit(ant_scan(1, &wide("0x7fff")), None);
    let members = world.rpcs();
    world.answer(members[1].0, big_with(&[0x10]));
    world.answer(members[2].0, ok(both));
    world.answer(members[0].0, ok("[]"));
    assert_eq!(
        thrown(world.reply(id)),
        (OVERSIZED.to_owned(), oversized_props())
    );
    let from = world.rpcs().len();
    let id = world.submit(ant_scan(1, &wide("0x3fff")), None);
    let (reply, asked) = played_from(&mut world, id, from, |endpoint| match endpoint {
        "a" => ok(r#"[{"blockNumber":"0x10","logIndex":"0x1"}]"#),
        _ => node_error(-32005, HINT),
    });
    assert_eq!(asked, ["a", "b", "c"]);
    assert_eq!(
        result(&reply),
        Some(r#"[{"blockNumber":"0x10","logIndex":"0x1"}]"#),
        "{reply:?}"
    );
}

/// Codex's eighth review of core #771, R8.2: Direct alone, a growing head. A
/// wide scan's answer over the cap holds two logs at block 0x2708, and is
/// refused, as on main; a narrower one holds only the newer, and is served,
/// as on main. 7 m 45 s later, with the head 30 blocks higher, Ant's restart
/// reads the same answers: the same again.
#[test]
fn a_narrower_answer_near_the_head_is_served_as_on_main() {
    let mut world = World::new(
        Bounds::default(),
        &[chain(1, &["direct"], &["a", "b"], ("2", "2", "5000"))],
    );
    let cut = r#"[{"blockNumber":"0x2708","logIndex":"0x1"}]"#;
    let start = world.machine.now();
    for (at, head) in [(0, "0x270f"), (465_000, "0x272d")] {
        world.run(start + at);
        let from = world.rpcs().len();
        let filter = format!(r#"[{{"fromBlock":"0x0","toBlock":"{head}"}}]"#);
        let id = world.submit(ant_scan(1, &filter), None);
        let (reply, _) = played_from(&mut world, id, from, |_| big_with(&[0x2708, 0x2708]));
        assert_eq!(
            thrown(&reply),
            (OVERSIZED.to_owned(), oversized_props()),
            "{at}"
        );
        let from = world.rpcs().len();
        let filter = format!(r#"[{{"fromBlock":"0x2600","toBlock":"{head}"}}]"#);
        let id = world.submit(ant_scan(1, &filter), None);
        let (reply, _) = played_from(&mut world, id, from, |_| ok(cut));
        assert_eq!(result(&reply), Some(cut), "{at}: {reply:?}");
    }
}

/// Logs at `blocks`, small: one object each.
fn logs_at(blocks: &[u64]) -> String {
    let logs: Vec<String> = blocks
        .iter()
        .map(|block| format!(r#"{{"blockNumber":"0x{block:x}"}}"#))
        .collect();
    format!("[{}]", logs.join(","))
}

/// Answers the RPCs `id` made from the `from`th on in `order`, by endpoint,
/// each unless the round has cancelled it; the rest hang. The reply.
fn answer_in(world: &mut World, id: u64, from: usize, order: Vec<(&str, Answer)>) -> Reply {
    let rpcs: Vec<_> = world.rpcs().into_iter().skip(from).collect();
    for (endpoint, answer) in order {
        if world.replied(id) {
            break;
        }
        if let Some((io, ..)) = rpcs
            .iter()
            .find(|rpc| rpc.2 == endpoint && world.cancelled(rpc.0).is_none())
        {
            world.answer(*io, answer);
        }
    }
    world.run(world.machine.now() + 1_000);
    world.reply(id).clone()
}

/// Codex's tenth review of core #771, R10's opening: a fresh span of 32,700
/// blocks, k = 3, m = 2. Events every 500 blocks from block 16; the user's is
/// at 25,016. b's answer, over the cap, has the oldest 50; a and c agree on
/// the newest 10, the user's the oldest of them. The core serves their
/// answer at once, holding the user's log, as main does. b's older logs are lost, as on main: a named limit
/// shared with it.
#[test]
fn an_agreeing_quorum_beside_an_answer_over_the_cap_is_served_at_once() {
    let events: Vec<u64> = (0..60).map(|n| 16 + 500 * n).collect();
    let newest = logs_at(&events[events.len() - 10..]);
    assert!(newest.contains("0x61b8"), "25,016 is in");
    let mut world = World::new(
        Bounds::default(),
        &[chain(
            1,
            &["quorum", "direct"],
            &["a", "b", "c"],
            ("3", "2", "5000"),
        )],
    );
    let id = world.submit(
        ant_scan(1, r#"[{"fromBlock":"0x0","toBlock":"0x7fbb"}]"#),
        None,
    );
    let reply = answer_in(
        &mut world,
        id,
        0,
        vec![
            ("b", big_with(&events[..50])),
            ("a", ok(&newest)),
            ("c", ok(&newest)),
        ],
    );
    assert_eq!(result(&reply), Some(newest.as_str()), "{reply:?}");
    assert_eq!(world.rpcs().len(), 3, "nothing more asked");
}

/// Codex's eleventh review of core #771: an honest reorg at the tip. k = 3,
/// m = 2, the quorum then Direct: every provider's answer over a wide span is
/// 5 MiB, with a genuine event at its tip block. The core refuses it, as main
/// does, and Ant halves. A one-block reorg removes the tip event before Ant
/// reads the halves, and every provider sends the corrected halves. The core
/// serves both, as main does, and then Ant's rereads of its tail as the head
/// moves on, `[]` included: nothing an earlier request saw holds a later one
/// back, so the scan never stalls.
#[test]
fn an_honest_reorg_at_the_tip_serves_both_corrected_halves() {
    let mut world = World::new(
        Bounds::default(),
        &[chain(
            1,
            &["quorum", "direct"],
            &["a", "b", "c"],
            ("3", "2", "5000"),
        )],
    );
    let scan = |world: &mut World, filter: &str, answer: Answer| {
        let from = world.rpcs().len();
        let id = world.submit(ant_scan(1, filter), None);
        played_from(world, id, from, |_| answer.clone()).0
    };
    let reply = scan(
        &mut world,
        r#"[{"fromBlock":"0x0","toBlock":"0x270f"}]"#,
        big_with(&[0x10, 0x1400, 0x270f]),
    );
    assert_eq!(thrown(&reply), (OVERSIZED.to_owned(), oversized_props()));
    // The reorg: the event at 0x270f is gone.
    for (filter, logs) in [
        (
            r#"[{"fromBlock":"0x0","toBlock":"0x1387"}]"#,
            logs_at(&[0x10]),
        ),
        (
            r#"[{"fromBlock":"0x1388","toBlock":"0x270f"}]"#,
            logs_at(&[0x1400]),
        ),
    ] {
        let reply = scan(&mut world, filter, ok(&logs));
        assert_eq!(result(&reply), Some(logs.as_str()), "{filter}: {reply:?}");
    }
    let start = world.machine.now();
    for (at, filter) in [
        (15_000, r#"[{"fromBlock":"0x2310","toBlock":"0x2714"}]"#),
        (45_000, r#"[{"fromBlock":"0x2310","toBlock":"0x271e"}]"#),
        (465_000, r#"[{"fromBlock":"0x2370","toBlock":"0x276c"}]"#),
    ] {
        world.run(start + at);
        let reply = scan(&mut world, filter, ok("[]"));
        assert_eq!(result(&reply), Some("[]"), "{at}: {reply:?}");
    }
}

/// Main's transport, as main's `readBoundedJson` reads: the RPCs `id` made
/// from the `from`th on stream their endpoints' `bodies`, in the order of
/// `events`, each unless the round has cut it. At `(endpoint, Some(n))` its
/// body has `n` bytes in, and past its request's `max_bytes` main stops it
/// there with `too_large`; at `(endpoint, None)` its body ends, and main
/// delivers it.
fn streamed(
    world: &mut World,
    id: u64,
    from: usize,
    bodies: &[(&str, Answer)],
    events: &[(&str, Option<usize>)],
) {
    let members: Vec<(u64, String, usize)> = world
        .rpcs()
        .into_iter()
        .zip(max_bytes(world))
        .skip(from)
        .map(|((io, _, endpoint, _), max)| (io, endpoint, max))
        .collect();
    let mut ended: Vec<u64> = Vec::new();
    for (endpoint, at) in events {
        if world.replied(id) {
            break;
        }
        let Some((io, _, max)) = members
            .iter()
            .find(|(io, name, _)| name == endpoint && !ended.contains(io))
        else {
            continue;
        };
        if world.cancelled(*io).is_some() {
            continue;
        }
        match at {
            Some(n) if n > max => {
                world.answer(*io, Answer::Failed(Transport::TooLarge));
                ended.push(*io);
            }
            Some(_) => {}
            None => {
                let body = bodies
                    .iter()
                    .find(|(name, _)| name == endpoint)
                    .map(|(_, body)| body.clone())
                    .unwrap();
                world.answer(*io, body);
                ended.push(*io);
            }
        }
    }
    world.run(world.machine.now() + 1_000);
}

/// Just past the Ant profile's 4 MiB: where a body crosses it.
const CROSSING: Option<usize> = Some(4 * 1024 * 1024 + 1);

/// Codex's twelfth review of core #771: a body crossing 4 MiB is the
/// endpoint's failure at that moment, as main's `readBoundedJson` throws
/// it, with the other members still out. A fresh span of 1,000,000 blocks,
/// k = 3, m = 2, 5,000 logs evenly spread. b's and c's bodies, all 5,000,
/// pass 4 MiB before a's newest 1,000 is in, and would end after it. As main
/// does, the core cuts a at c's crossing, and the request ends with the
/// refusal, Direct unasked. Ant halves: each half's 2,500 logs are under the
/// cap, b and c agree on them, and every log is served, as main serves it.
/// 0.51.0 took b's and c's 5,000 at once.
#[test]
fn a_body_crossing_4_mib_ends_the_round_when_mains_does() {
    let blocks: Vec<u64> = (0..5_000).map(|n| 200 * n).collect();
    let newest = |inside: &[u64]| padded_logs(inside[inside.len() - 1_000..].iter().copied());
    let mut world = World::new(
        Bounds::default(),
        &[chain(
            1,
            &["quorum", "direct"],
            &["a", "b", "c"],
            ("3", "2", "5000"),
        )],
    );
    let id = world.submit(
        ant_scan(1, r#"[{"fromBlock":"0x0","toBlock":"0xf423f"}]"#),
        None,
    );
    let all = ok(&padded_logs(blocks.iter().copied()));
    streamed(
        &mut world,
        id,
        0,
        &[("a", ok(&newest(&blocks))), ("b", all.clone()), ("c", all)],
        &[
            ("b", CROSSING),
            ("c", CROSSING),
            ("a", None),
            ("b", None),
            ("c", None),
        ],
    );
    assert_eq!(
        thrown(world.reply(id)),
        (OVERSIZED.to_owned(), oversized_props())
    );
    assert!(world.cancelled(world.rpcs()[0].0).is_some(), "a is cut");
    assert_eq!(world.rpcs().len(), 3, "Direct isn't asked");
    for (filter, range) in [
        (r#"[{"fromBlock":"0x0","toBlock":"0x7a11f"}]"#, 0..500_000),
        (
            r#"[{"fromBlock":"0x7a120","toBlock":"0xf423f"}]"#,
            500_000..1_000_000,
        ),
    ] {
        let inside: Vec<u64> = blocks
            .iter()
            .copied()
            .filter(|b| range.contains(b))
            .collect();
        let complete = padded_logs(inside.iter().copied());
        let from = world.rpcs().len();
        let id = world.submit(ant_scan(1, filter), None);
        let (reply, _) = played_from(&mut world, id, from, |endpoint| match endpoint {
            "a" => ok(&newest(&inside)),
            _ => ok(&complete),
        });
        assert_eq!(result(&reply), Some(complete.as_str()), "{filter}");
    }
}

/// Codex's twelfth review of core #771, its first case, which the core now
/// answers as main does. A fresh span of 1,000,000 blocks, k = 3, m = 2,
/// every endpoint capped at 500,000 blocks: Ant is told the cap, and reads
/// the first half. There a answers a stale `[]` first, then b's and c's
/// 5,000 logs pass the cap: Direct reuses a's `[]`, as main does, losing
/// them, a named limit shared with main. Ant reads the second half next, and
/// b and c agree on its logs, the user's batch at block 510,000 among them:
/// served, as both references serve it.
#[test]
fn a_stale_empty_list_is_reused_and_the_second_half_read_as_on_main() {
    let mut world = World::new(
        Bounds::default(),
        &[chain(
            1,
            &["quorum", "direct"],
            &["a", "b", "c"],
            ("3", "2", "5000"),
        )],
    );
    let cap = "query exceeds max block range 500000";
    let id = world.submit(
        ant_scan(1, r#"[{"fromBlock":"0x0","toBlock":"0xf423f"}]"#),
        None,
    );
    let (reply, _) = played(&mut world, id, |_| node_error(-32005, cap));
    assert_eq!(thrown(&reply).0, cap, "{reply:?}");
    let from = world.rpcs().len();
    let id = world.submit(
        ant_scan(1, r#"[{"fromBlock":"0x0","toBlock":"0x7a11f"}]"#),
        None,
    );
    let over = ok(&padded_logs((0..5_000).map(|n| 100 * n)));
    streamed(
        &mut world,
        id,
        from,
        &[("a", ok("[]")), ("b", over.clone()), ("c", over)],
        &[("a", None), ("b", CROSSING), ("c", CROSSING)],
    );
    assert_eq!(result(world.reply(id)), Some("[]"), "{:?}", world.reply(id));
    assert_eq!(
        world.rpcs().len(),
        from + 3,
        "Direct reuses, and asks no one"
    );
    let logs = logs_at(&[510_000, 700_000]);
    let from = world.rpcs().len();
    let id = world.submit(
        ant_scan(1, r#"[{"fromBlock":"0x7a120","toBlock":"0xf423f"}]"#),
        None,
    );
    let (reply, _) = played_from(&mut world, id, from, |endpoint| match endpoint {
        "a" => ok("[]"),
        _ => ok(&logs),
    });
    assert_eq!(result(&reply), Some(logs.as_str()), "{reply:?}");
}

/// The JSON-RPC id of RPC `io`'s request body, as its text.
fn rpc_id(world: &World, io: u64) -> String {
    world
        .requests
        .iter()
        .find_map(|(id, _, request, _)| match request {
            Request::Rpc { body, .. } if *id == io => body
                .split("\"id\":")
                .nth(1)
                .and_then(|rest| rest.split(',').next())
                .map(str::to_owned),
            _ => None,
        })
        .unwrap()
}

/// An answer to RPC `io` that echoes its id, as endpoints do.
fn echoed(world: &World, io: u64, result: &str) -> Answer {
    Answer::Rpc {
        status: 200,
        body: exact(format!(
            r#"{{"jsonrpc":"2.0","id":{},"result":{result}}}"#,
            rpc_id(world, io)
        )),
    }
}

/// Codex's thirteenth review of core #771: endpoints echo the request's
/// JSON-RPC id, so its width counts toward the 4 MiB. Main's is
/// `Date.now()`, 13 digits, and so is an Ant scan's. A fresh span of
/// 1,000,000 blocks, k = 3, m = 2: a answers first with its newest logs, a
/// body of 4,194,295 bytes with an id of 1 and 4,194,307 with main's width,
/// so over the cap, as on main; b's and c's bodies cross 4 MiB. The request
/// ends with the refusal, Direct unasked, as on main. With an id of 1, a's
/// answer would be under the cap, and Direct would reuse it.
#[test]
fn an_ant_scans_rpc_id_is_as_wide_as_mains() {
    let mut world = World::new(
        Bounds::default(),
        &[chain(
            1,
            &["quorum", "direct"],
            &["a", "b", "c"],
            ("3", "2", "5000"),
        )],
    );
    let id = world.submit(
        ant_scan(1, r#"[{"fromBlock":"0x0","toBlock":"0xf423f"}]"#),
        None,
    );
    let members = world.rpcs();
    let frame = |id: &str, result: &str| {
        format!(r#"{{"jsonrpc":"2.0","id":{id},"result":{result}}}"#).len()
    };
    let log = |data: &str| format!(r#"[{{"blockNumber":"0x30d40","data":"0x{data}"}}]"#);
    let data = "0".repeat(4_194_295 - frame("1", &log("")));
    let newest = log(&data);
    assert_eq!(frame("1", &newest), 4_194_295);
    let answer = echoed(&world, members[0].0, &newest);
    let echoed_len = match &answer {
        Answer::Rpc { body, .. } => body.len(),
        other => panic!("{other:?}"),
    };
    world.answer(members[0].0, answer);
    for (io, ..) in &members[1..] {
        if !world.replied(id) {
            world.answer(*io, Answer::Failed(Transport::TooLarge));
        }
    }
    world.run(world.machine.now() + 1_000);
    assert_eq!(
        thrown(world.reply(id)),
        (OVERSIZED.to_owned(), oversized_props())
    );
    assert_eq!(world.rpcs().len(), 3, "Direct isn't asked");
    assert_eq!(echoed_len, 4_194_307);
    for (io, ..) in &members {
        assert_eq!(rpc_id(&world, *io).len(), 13);
    }
}

/// Logs at the given blocks, each padded to about 1 KiB.
fn padded_logs(blocks: impl Iterator<Item = u64>) -> String {
    let logs: Vec<String> = blocks
        .map(|block| {
            format!(
                r#"{{"blockNumber":"0x{block:x}","data":"0x{}"}}"#,
                "00".repeat(500)
            )
        })
        .collect();
    format!("[{}]", logs.join(","))
}

/// Codex's sixth review of core #771, R6 (B): Direct alone, 5,000 logs at
/// distinct blocks in 5 MiB are refused for their size, as on main; the
/// halved span's answer, with a log at every one of those blocks in it, is
/// served, as on main. So is one that leaves one out: a named limit shared
/// with main.
#[test]
fn a_retry_after_a_size_refusal_is_served_as_on_main() {
    let mut world = World::new(
        Bounds::default(),
        &[chain(1, &["direct"], &["a", "b"], ("2", "2", "5000"))],
    );
    let all = padded_logs((0..5_000).map(|n| 2 * n));
    assert!(all.len() > 4 * 1024 * 1024);
    let id = world.submit(
        ant_scan(1, r#"[{"fromBlock":"0x0","toBlock":"0x270f"}]"#),
        None,
    );
    world.answer(world.rpcs()[0].0, ok(&all));
    assert_eq!(
        thrown(world.reply(id)),
        (OVERSIZED.to_owned(), oversized_props())
    );
    let half = r#"[{"fromBlock":"0x0","toBlock":"0x1387"}]"#;
    let complete = padded_logs((0..2_500).map(|n| 2 * n));
    let id = world.submit(ant_scan(1, half), None);
    let rpcs = world.rpcs();
    world.answer(rpcs[rpcs.len() - 1].0, ok(&complete));
    assert_eq!(result(world.reply(id)), Some(complete.as_str()));
    let short = padded_logs((1..2_500).map(|n| 2 * n));
    let id = world.submit(ant_scan(1, half), None);
    let rpcs = world.rpcs();
    world.answer(rpcs[rpcs.len() - 1].0, ok(&short));
    assert_eq!(result(world.reply(id)), Some(short.as_str()));
}

/// Codex's fifth review of core #771, R5.2: an answer too large to read
/// doesn't strand a healthy provider. a sends the logs, b is offline and c
/// sends a body over the cap: Direct reuses a's list at once, as both
/// references do. At one block, c's body
/// is its failure, and a's answer is served too.
#[test]
fn an_answer_too_large_to_read_doesnt_strand_a_healthy_provider() {
    let world_of = || {
        World::new(
            Bounds::default(),
            &[chain(
                1,
                &["quorum", "direct"],
                &["a", "b", "c"],
                ("3", "2", "5000"),
            )],
        )
    };
    let mut world = world_of();
    let id = world.submit(ant_scan(1, SCAN), None);
    let (reply, _) = played(&mut world, id, |endpoint| match endpoint {
        "a" => ok(SPREAD_LOGS),
        "b" => Answer::Failed(Transport::Network),
        _ => Answer::Failed(Transport::TooLarge),
    });
    assert_eq!(result(&reply), Some(SPREAD_LOGS), "{reply:?}");
    let mut world = world_of();
    let id = world.submit(
        ant_scan(1, r#"[{"fromBlock":"0x10","toBlock":"0x10"}]"#),
        None,
    );
    let (reply, _) = played(&mut world, id, |endpoint| match endpoint {
        "a" => ok(r#"[{"blockNumber":"0x10"}]"#),
        "b" => Answer::Failed(Transport::Network),
        _ => Answer::Failed(Transport::TooLarge),
    });
    assert_eq!(
        result(&reply),
        Some(r#"[{"blockNumber":"0x10"}]"#),
        "{reply:?}"
    );
}

/// Codex's fourth review of core #771: an answer over the cap keeps no round
/// alive for a stale answer. A fresh span, k = 4 and m = 3: b refuses with a
/// result-count error, c's answer is over the cap (stopped at it, or
/// delivered whole), a would answer a stale `[]`, and d hangs. Main's #1650 counts c's
/// answer as a refusal: the others can't reach m, so its round ends there,
/// with b's error. The core's ends at the same point, a and d cut, and
/// Direct gets no fallback after c's answer: b's error, Direct unasked.
/// Before #1650, with c's answer read, the round waited for a and Direct
/// served its `[]`.
#[test]
fn an_answer_over_the_cap_keeps_no_round_alive_for_a_fallback() {
    for past in [true, false] {
        let order = vec![
            (
                1,
                node_error(-32602, "query returned more than 10000 results"),
            ),
            (2, big(past)),
            (0, ok("[]")),
        ];
        let (_, reply, rpcs) = scan_in_order(("4", "3"), &["a", "b", "c", "d"], SCAN, order);
        assert_eq!(
            thrown(&reply).0,
            "query returned more than 10000 results",
            "{past}: {reply:?}"
        );
        assert_eq!(rpcs, 4, "{past}: Direct asks no one");
    }
}

/// One block on a machine that has done the wider scan (Codex's fourth
/// review of core #771). Over 4,097 blocks a answers `[]`, b is offline and
/// main stops c's body at the cap: only a has served the span, and Direct
/// reuses its `[]`, as main does. At one block the same, request after
/// request.
#[test]
fn one_block_recovery_after_a_wider_scan() {
    let mut world = World::new(
        Bounds::default(),
        &[chain(
            1,
            &["quorum", "direct"],
            &["a", "b", "c"],
            ("3", "2", "5000"),
        )],
    );
    let answer = |endpoint: &str| match endpoint {
        "a" => ok("[]"),
        "b" => Answer::Failed(Transport::Network),
        _ => Answer::Failed(Transport::TooLarge),
    };
    let id = world.submit(ant_scan(1, SCAN), None);
    let (reply, _) = played(&mut world, id, answer);
    assert_eq!(result(&reply), Some("[]"), "{reply:?}");
    for wait in [0, 60_000] {
        world.run(world.machine.now() + wait);
        let from = world.rpcs().len();
        let id = world.submit(
            ant_scan(1, r#"[{"fromBlock":"0x5","toBlock":"0x5"}]"#),
            None,
        );
        let (reply, _) = played_from(&mut world, id, from, answer);
        assert_eq!(result(&reply), Some("[]"), "{wait}: {reply:?}");
    }
}

/// Answers over the cap across a scan's rounds (k = 2, m = 2), each the
/// endpoint's failure, as on main: one ends its round, which can't reach m,
/// cutting the member still out, which the next round asks again. The scan
/// runs to its last endpoint, and the request ends with the refusal, nothing
/// asked after it.
#[test]
fn answers_over_the_cap_end_each_round_as_on_main() {
    let world_of = || {
        World::new(
            Bounds::default(),
            &[chain(
                1,
                &["quorum", "direct"],
                &["a", "b", "c", "d", "e", "f"],
                ("2", "2", "5000"),
            )],
        )
    };
    let mut world = world_of();
    let id = world.submit(ant_scan(1, SCAN), None);
    let (reply, asked) = played(&mut world, id, |_| Answer::Failed(Transport::TooLarge));
    assert_eq!(thrown(&reply), (OVERSIZED.to_owned(), oversized_props()));
    assert_eq!(asked, ["a", "b", "b", "c", "c", "d", "d", "e", "e", "f"]);
    // Only a's and d's over the cap, the others failing.
    let mut world = world_of();
    let id = world.submit(ant_scan(1, SCAN), None);
    let (reply, asked) = played(&mut world, id, |endpoint| match endpoint {
        "a" | "d" => Answer::Failed(Transport::TooLarge),
        _ => Answer::Failed(Transport::Network),
    });
    assert_eq!(
        thrown(&reply),
        (OVERSIZED.to_owned(), oversized_props()),
        "{asked:?}"
    );
    assert_eq!(asked, ["a", "b", "b", "c", "c", "d", "d", "e", "e", "f"]);
    let after = world.rpcs().len();
    world.run(world.machine.now() + 60_000);
    assert_eq!(world.rpcs().len(), after, "nothing asked after the refusal");
}

/// The truncation check asks whether the blocks before hold logs for every
/// read, not only the Ant profile's (main's #1650): a default read's quorum
/// probe of two different non-empty lists cuts its answer short too. Its
/// answers keep the bounds' 18 MiB, so none is ever over a cap of its own.
#[test]
fn a_default_reads_truncation_check_groups_earlier_logs_alike() {
    let mut world = World::new(
        Bounds::default(),
        &[chain(1, &["quorum"], &["a", "b", "c"], ("3", "2", "5000"))],
    );
    let id = world.submit(read(1, "eth_getLogs", SCAN), None);
    assert!(max_bytes(&world).iter().all(|max| *max == 18 * 1024 * 1024));
    let members = world.rpcs();
    assert_eq!(rpc_id(&world, members[0].0), "1", "a counter, as before");
    world.answer(members[0].0, ok(TAIL_LOGS));
    world.answer(members[1].0, ok(TAIL_LOGS));
    let checks: Vec<_> = world.rpcs().into_iter().skip(3).collect();
    assert_eq!(checks.len(), 3, "{checks:?}");
    world.answer(checks[0].0, ok(r#"[{"blockNumber":"0x10"}]"#));
    world.answer(
        checks[1].0,
        ok(r#"[{"blockNumber":"0x20"},{"blockNumber":"0x21"}]"#),
    );
    world.run(10_000);
    assert!(truncated(world.reply(id)), "{:?}", world.reply(id));
}
