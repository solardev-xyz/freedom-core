//! Test buffers stand in for the contents of authenticated envelopes.
#![allow(clippy::unwrap_used, clippy::panic)]
use fc_evm::U256;
use fc_wallet_state::private_spends::{
    Error, Id, State,
    plans::{MAX_PLAN_BYTES, Plans, Snapshot, payment_id},
    review::{self, Approved, Current, Decision, Kind, MAX_AGE_MS, Refusal, Terms},
};

const SCOPE: Id = [1; 32];
const A: Id = [2; 32];
const B: Id = [3; 32];
const PACKET: &[u8] = b"adapter v1, destination and recovery data";
fn terms() -> Terms<'static> {
    Terms {
        kind: Kind::Transfer,
        chain: 11155111,
        sender: [6; 20],
        asset: [0; 20],
        recipient: b"recipient",
        input: U256::from_u64(100),
        amount: U256::from_u64(53),
        fee: U256::from_u64(1),
        change: U256::from_u64(46),
        created_ms: 500,
        expires_ms: 5_000_000,
    }
}
fn encode(t: &Terms<'_>, packet: &[u8]) -> Vec<u8> {
    let mut out = vec![0; t.encoded_len(packet).unwrap()];
    review::encode(t, packet, &mut out).unwrap();
    out
}
fn now(t: u64) -> Current {
    Current {
        session: [4; 32],
        ticks_ms: t,
        unix_ms: 500 + t,
    }
}
fn approve(plan: &[u8]) -> Approved {
    review::request(SCOPE, &[A], plan, now(10), |t, packet| {
        assert_eq!(t.recipient, b"recipient");
        assert_eq!(packet, PACKET);
        Decision::Approve
    })
    .unwrap()
}
fn blank<'a>() -> Plans<'a> {
    Plans::enroll(SCOPE, |_| true).unwrap()
}
fn seal(snapshot: Snapshot<'_>) -> Option<Vec<u8>> {
    let mut disk = vec![0; snapshot.encoded_len()];
    snapshot.encode(&mut disk).unwrap();
    Some(disk)
}
fn never(_: Snapshot<'_>) -> Option<Vec<u8>> {
    panic!("unexpected write")
}
fn no_send(_: &[u8]) {
    panic!("unexpected handoff")
}

#[test]
fn receipt_recovery_and_both_kinds_of_history_survive_reopening() {
    let first = encode(&terms(), PACKET);
    let id = payment_id(SCOPE, &[A], &first).unwrap();
    let (permit, mut disk) = approve(&first)
        .stage(blank(), &[A], &first, now(11), seal)
        .unwrap();
    let mut next = Vec::new();
    {
        let mut book = Plans::open(SCOPE, &disk).unwrap();
        let reply = permit
            .dispatch(&book, &disk, now(12), |packet| {
                assert_eq!(packet, PACKET);
                None::<Id> // reply lost
            })
            .unwrap();
        assert_eq!(reply, None);
        assert!(book.spends().unavailable(A).unwrap());
        assert!(matches!(
            review::history(&book).unwrap()[0].state,
            State::Uncertain
        ));
        book.observe(id, State::Submitted(A), |s| {
            next = seal(s).unwrap();
            true
        })
        .unwrap();
    }
    let book = Plans::open(SCOPE, &next).unwrap();
    assert!(matches!(
        review::history(&book).unwrap()[0].state,
        State::Submitted(A)
    ));
    let second = encode(
        &Terms {
            kind: Kind::Withdrawal,
            amount: U256::from_u64(99),
            change: U256::ZERO,
            ..terms()
        },
        b"adapter v2",
    );
    let withdrawal = review::request(SCOPE, &[B], &second, now(13), |t, bytes| {
        assert!(t.kind == Kind::Withdrawal && t.change.is_zero());
        assert_eq!(bytes, b"adapter v2");
        Decision::Approve
    })
    .unwrap();
    let (other, bytes) = withdrawal
        .stage(book, &[B], &second, now(14), seal)
        .unwrap();
    drop(other); // interrupted before transport
    let mut reopened = Plans::open(SCOPE, &bytes).unwrap();
    reopened
        .observe(id, State::Settled(B), |s| {
            disk = seal(s).unwrap();
            true
        })
        .unwrap();
    let book = Plans::open(SCOPE, &disk).unwrap();
    let rows = review::history(&book).unwrap();
    assert_eq!(rows.len(), 2);
    let old = rows.iter().find(|r| r.payment == id).unwrap();
    assert!(matches!(old.state, State::Settled(B)));
    assert_eq!(old.terms.amount, U256::from_u64(53));
    assert!(
        rows.iter()
            .any(|r| r.terms.kind == Kind::Withdrawal && r.state == State::Uncertain)
    );
    for input in [A, B] {
        assert!(book.spends().unavailable(input).unwrap());
    }
    assert!(matches!(
        approve(&first).stage(book, &[A], &first, now(15), never),
        Err(Refusal::Record(Error::Duplicate))
    ));
}

#[test]
fn changed_terms_packet_scope_and_inputs_cannot_spend_an_approval() {
    let plan = encode(&terms(), PACKET);
    for changed in [
        Terms {
            chain: 1,
            ..terms()
        },
        Terms {
            sender: [5; 20],
            ..terms()
        },
        Terms {
            asset: [3; 20],
            ..terms()
        },
        Terms {
            kind: Kind::Withdrawal,
            ..terms()
        },
        Terms {
            recipient: b"another",
            ..terms()
        },
        Terms {
            created_ms: 490,
            ..terms()
        },
        Terms {
            expires_ms: 900,
            ..terms()
        },
        Terms {
            amount: U256::from_u64(54),
            change: U256::from_u64(45),
            ..terms()
        },
        Terms {
            fee: U256::from_u64(2),
            input: U256::from_u64(101),
            ..terms()
        },
    ] {
        let bytes = encode(&changed, PACKET);
        assert!(matches!(
            approve(&plan).stage(blank(), &[A], &bytes, now(11), never),
            Err(Refusal::Record(Error::Mismatch))
        ));
    }
    let altered = encode(&terms(), b"other");
    assert!(
        approve(&plan)
            .stage(blank(), &[A], &altered, now(11), never)
            .is_err()
    );
    assert!(
        approve(&plan)
            .stage(blank(), &[B], &plan, now(11), never)
            .is_err()
    );
    assert!(
        approve(&plan)
            .stage(
                Plans::enroll(A, |_| true).unwrap(),
                &[A],
                &plan,
                now(11),
                never
            )
            .is_err()
    );
    assert!(matches!(
        review::request(SCOPE, &[A], &plan, now(10), |_, _| Decision::Decline),
        Err(Refusal::Declined)
    ));
}

#[test]
fn no_handoff_with_missing_different_or_already_observed_reservation() {
    let plan = encode(&terms(), PACKET);
    let id = payment_id(SCOPE, &[A], &plan).unwrap();
    let fresh = || {
        approve(&plan)
            .stage(blank(), &[A], &plan, now(11), seal)
            .unwrap()
    };
    let (p, b) = fresh();
    assert!(p.dispatch(&blank(), &b, now(12), no_send).is_err());
    let (p, b) = fresh();
    assert!(
        p.dispatch(
            &Plans::open(SCOPE, &b).unwrap(),
            b"wrong slot",
            now(12),
            no_send
        )
        .is_err()
    );
    for state in [State::Submitted(B), State::Settled(B)] {
        let (p, b) = fresh();
        let mut current = Plans::open(SCOPE, &b).unwrap();
        current.observe(id, state, |_| true).unwrap();
        assert!(p.dispatch(&current, &b, now(12), no_send).is_err());
    }
    for result in [None, Some(vec![])] {
        assert!(matches!(
            approve(&plan).stage(blank(), &[A], &plan, now(11), |_| result),
            Err(Refusal::Seal)
        ));
    }
}

#[test]
fn changed_session_backward_clock_and_exact_deadlines_refuse_after_review_and_write() {
    let plan = encode(&terms(), PACKET);
    for bad in [
        Current {
            session: [5; 32],
            ..now(12)
        },
        now(9),
        now(10 + MAX_AGE_MS),
        Current {
            unix_ms: 509,
            ..now(12)
        },
        Current {
            unix_ms: 5_000_000,
            ..now(12)
        },
    ] {
        let (p, b) = approve(&plan)
            .stage(blank(), &[A], &plan, now(11), seal)
            .unwrap();
        let opened = Plans::open(SCOPE, &b).unwrap();
        assert_eq!(
            p.dispatch(&opened, &b, Current { ..bad }, no_send),
            Err(Refusal::Stale)
        );
        assert!(matches!(
            approve(&plan).stage(blank(), &[A], &plan, bad, never),
            Err(Refusal::Stale)
        ));
    }
    for bad in [
        now(10),
        Current {
            unix_ms: 510,
            ..now(12)
        },
    ] {
        let (p, b) = approve(&plan)
            .stage(blank(), &[A], &plan, now(11), seal)
            .unwrap();
        assert_eq!(
            p.dispatch(&Plans::open(SCOPE, &b).unwrap(), &b, bad, no_send),
            Err(Refusal::Stale)
        );
    }
    let short = encode(
        &Terms {
            expires_ms: 520,
            ..terms()
        },
        PACKET,
    );
    for unix_ms in [499, 520] {
        assert!(matches!(
            review::request(
                SCOPE,
                &[A],
                &short,
                Current { unix_ms, ..now(12) },
                |_, _| panic!("unexpected review")
            ),
            Err(Refusal::Stale)
        ));
    }
    // A frozen wall clock cannot extend the quoted lifetime.
    let (p, b) = approve(&short)
        .stage(blank(), &[A], &short, now(11), seal)
        .unwrap();
    assert_eq!(
        p.dispatch(
            &Plans::open(SCOPE, &b).unwrap(),
            &b,
            Current {
                unix_ms: 511,
                ..now(20)
            },
            no_send
        ),
        Err(Refusal::Stale)
    );
}

#[test]
fn bounded_format_amounts_and_complete_history() {
    let t = terms();
    let plan = encode(&t, b"x");
    assert_eq!(&plan[..15], b"private-review\x01");
    for cut in 0..plan.len() {
        assert!(review::decode(&plan[..cut]).is_err());
    }
    let mut invalid = plan.clone();
    invalid[15] = 3;
    assert!(review::decode(&invalid).is_err());
    let mut invalid = plan.clone();
    invalid[14] = 2;
    assert!(review::decode(&invalid).is_err());
    let mut invalid = plan.clone();
    invalid[16 + 8 + 40 + 31] ^= 1;
    assert!(review::decode(&invalid).is_err());
    for t in [
        Terms {
            amount: U256::ZERO,
            change: U256::from_u64(99),
            ..terms()
        },
        Terms {
            amount: U256::MAX,
            ..terms()
        },
        Terms {
            change: U256::MAX,
            ..terms()
        },
        Terms {
            recipient: b"",
            ..terms()
        },
        Terms {
            recipient: &[4; 257],
            ..terms()
        },
        Terms {
            chain: 0,
            ..terms()
        },
        Terms {
            expires_ms: 500,
            ..terms()
        },
    ] {
        assert!(t.encoded_len(PACKET).is_err());
    }
    assert!(t.encoded_len(&[]).is_err());
    assert!(review::encode(&t, b"x", &mut []).is_err());
    let max = Terms {
        input: U256::MAX,
        amount: U256::MAX,
        fee: U256::ZERO,
        change: U256::ZERO,
        recipient: &[1; 256],
        ..terms()
    };
    let exact = MAX_PLAN_BYTES - max.encoded_len(b"x").unwrap() + 1;
    let full = encode(&max, &vec![1; exact]);
    assert_eq!(full.len(), MAX_PLAN_BYTES);
    assert_eq!(review::decode(&full).unwrap().0.amount, U256::MAX);
    assert!(max.encoded_len(&vec![1; exact + 1]).is_err());
    let mut book = blank();
    for (input, body) in [(A, plan.as_slice()), (B, b"old".as_slice())] {
        book.reserve(
            payment_id(SCOPE, &[input], body).unwrap(),
            &[input],
            body,
            |_| true,
        )
        .unwrap();
    }
    assert!(matches!(review::history(&book), Err(Error::Invalid)));
}
