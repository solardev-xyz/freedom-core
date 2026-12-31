//! The buffers stand in for plaintext immediately before sealing or after
//! authenticated decryption. No account material, signer or transport.
#![allow(clippy::unwrap_used, clippy::panic)]

use fc_wallet_state::private_spends::{
    Error, Id, MAX_INPUTS, Spends, State,
    plans::{MAX_BYTES, MAX_PLAN_BYTES, MAX_TOTAL_PLAN_BYTES, Plans, Snapshot, payment_id},
};

const SCOPE: Id = [1; 32];
const A: Id = [2; 32];
const B: Id = [3; 32];
const C: Id = [4; 32];
const FIRST: &[u8] = b"alice to bob, change 4";
const SECOND: &[u8] = b"alice to eve, change 6";

fn never(_: Snapshot<'_>) -> bool {
    panic!("unexpected write")
}

fn write(out: &mut Vec<u8>, snapshot: Snapshot<'_>) -> bool {
    out.resize(snapshot.encoded_len(), 0);
    snapshot.encode(out).unwrap();
    true
}

fn pair() -> (Vec<u8>, Id, Id) {
    let mut disk = Vec::new();
    let mut book = Plans::enroll(SCOPE, |s| write(&mut disk, s)).unwrap();
    let first = payment_id(SCOPE, &[A, B], FIRST).unwrap();
    let second = payment_id(SCOPE, &[C], SECOND).unwrap();
    book.reserve(first, &[B, A], FIRST, |s| write(&mut disk, s))
        .unwrap();
    book.reserve(second, &[C], SECOND, |s| write(&mut disk, s))
        .unwrap();
    (disk, first, second)
}

#[test]
fn plans_survive_out_of_order_settlement_and_restarts() {
    let (disk, first, second) = pair();
    let mut book = Plans::open(SCOPE, &disk).unwrap();
    assert_eq!(book.spends().unresolved().unwrap().count(), 2);
    assert_eq!(book.plan(first).unwrap(), Some(FIRST));
    assert_eq!(book.plan(second).unwrap(), Some(SECOND));
    assert!(book.plan(A).unwrap().is_none());
    let mut next = Vec::new();
    book.observe(first, State::Submitted(A), |s| write(&mut next, s))
        .unwrap();
    book.observe(second, State::Settled(B), |s| write(&mut next, s))
        .unwrap();
    let mut book = Plans::open(SCOPE, &next).unwrap();
    assert!(
        book.spends()
            .unresolved()
            .unwrap()
            .eq([(first, State::Submitted(A))])
    );
    book.observe(second, State::Settled(B), never).unwrap();
    assert_eq!(
        book.observe(second, State::Settled(C), never),
        Err(Error::Mismatch)
    );
    let mut final_bytes = Vec::new();
    book.observe(first, State::Settled(C), |s| write(&mut final_bytes, s))
        .unwrap();
    let mut book = Plans::open(SCOPE, &final_bytes).unwrap();
    assert_eq!(book.spends().unresolved().unwrap().count(), 0);
    let mut ids = [first, second];
    ids.sort();
    assert!(book.ids().unwrap().eq(ids));
    for input in [A, B, C] {
        assert!(book.spends().unavailable(input).unwrap());
    }
    assert_eq!(book.plan(first).unwrap(), Some(FIRST));
    assert_eq!(book.plan(second).unwrap(), Some(SECOND));
    assert_eq!(
        book.reserve(first, &[A, B], FIRST, never),
        Err(Error::Duplicate)
    );
    let other = payment_id(SCOPE, &[C], FIRST).unwrap();
    assert_eq!(
        book.reserve(other, &[C], FIRST, never),
        Err(Error::Unavailable)
    );
}

#[test]
fn approval_covers_exact_bytes_scope_and_the_complete_input_set() {
    let mut book = Plans::enroll(SCOPE, |_| true).unwrap();
    let approved = payment_id(SCOPE, &[A, B], FIRST).unwrap();
    for changed in [
        payment_id(A, &[A, B], FIRST).unwrap(),
        payment_id(SCOPE, &[A], FIRST).unwrap(),
        payment_id(SCOPE, &[A, C], FIRST).unwrap(),
        payment_id(SCOPE, &[A, B], SECOND).unwrap(),
    ] {
        assert_ne!(approved, changed);
        assert_eq!(
            book.reserve(changed, &[B, A], FIRST, never),
            Err(Error::Mismatch)
        );
    }
    for inputs in [&[][..], &[A, A], &[A; MAX_INPUTS + 1]] {
        assert_eq!(
            book.reserve(approved, inputs, FIRST, never),
            Err(Error::Invalid)
        );
    }
    for plan in [&[][..], &vec![0; MAX_PLAN_BYTES + 1]] {
        assert_eq!(payment_id(SCOPE, &[A], plan), Err(Error::Invalid));
    }
    assert!(!book.spends().unavailable(A).unwrap());
}

#[test]
fn rejects_partial_extra_swapped_or_changed_plans_and_wrong_format() {
    let (mut bytes, _, _) = pair();
    for end in 0..bytes.len() {
        assert!(Plans::open(SCOPE, &bytes[..end]).is_err());
    }
    assert!(matches!(Plans::open(A, &bytes), Err(Error::Scope)));
    assert!(Spends::open(SCOPE, &bytes).is_err());
    let mut bare = Vec::new();
    Spends::enroll(SCOPE, |s| {
        bare.extend(s);
        true
    })
    .unwrap();
    assert!(Plans::open(SCOPE, &bare).is_err());
    bytes.push(0);
    assert!(Plans::open(SCOPE, &bytes).is_err());
    bytes.pop();
    let mut changed = bytes.clone();
    *changed.last_mut().unwrap() ^= 1;
    assert!(matches!(Plans::open(SCOPE, &changed), Err(Error::Mismatch)));
    assert_eq!(FIRST.len(), SECOND.len());
    let cut = bytes.len() - SECOND.len();
    let (left, right) = bytes.split_at_mut(cut);
    let at = left.len() - 4 - FIRST.len();
    left[at..at + FIRST.len()].swap_with_slice(right);
    assert!(matches!(Plans::open(SCOPE, &bytes), Err(Error::Mismatch)));
    assert!(Plans::open(SCOPE, &vec![0; MAX_BYTES + 1]).is_err());
}

#[test]
fn commit_failure_never_reissues_authority_or_leaves_a_readable_instance() {
    let mut empty = Vec::new();
    let mut book = Plans::enroll(SCOPE, |s| write(&mut empty, s)).unwrap();
    let payment = payment_id(SCOPE, &[A], FIRST).unwrap();
    let mut candidate = Vec::new();
    assert_eq!(
        book.reserve(payment, &[A], FIRST, |s| {
            write(&mut candidate, s);
            false
        }),
        Err(Error::Reload)
    );
    assert!(matches!(book.ids(), Err(Error::Reload)));
    assert_eq!(book.plan(payment), Err(Error::Reload));
    assert_eq!(book.spends().unavailable(A), Err(Error::Reload));
    assert_eq!(
        book.reserve(payment, &[A], FIRST, never),
        Err(Error::Reload)
    );
    assert_eq!(
        book.observe(payment, State::Settled(C), never),
        Err(Error::Reload)
    );
    // The host alone resolves which complete version became durable.
    assert!(
        !Plans::open(SCOPE, &empty)
            .unwrap()
            .spends()
            .unavailable(A)
            .unwrap()
    );
    let mut recovered = Plans::open(SCOPE, &candidate).unwrap();
    assert_eq!(
        recovered.reserve(payment, &[A], FIRST, never),
        Err(Error::Duplicate)
    );
    assert!(
        std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _ = recovered.observe(payment, State::Settled(C), never);
        }))
        .is_err()
    );
    assert_eq!(recovered.plan(payment), Err(Error::Reload));
    assert!(recovered.spends().state(payment).is_err());
}

#[test]
fn output_requires_exact_space_and_empty_enrollment_is_durable() {
    let mut bytes = Vec::new();
    Plans::enroll(SCOPE, |s| {
        for n in [s.encoded_len() - 1, s.encoded_len() + 1] {
            let mut out = vec![3; n];
            assert_eq!(s.encode(&mut out), Err(Error::Invalid));
            assert_eq!(out, vec![3; n]);
        }
        write(&mut bytes, s)
    })
    .unwrap();
    assert!(Plans::open(SCOPE, &bytes).is_ok());
    assert!(matches!(
        Plans::enroll(SCOPE, |_| false),
        Err(Error::Reload)
    ));
}

#[test]
fn aggregate_limit_includes_settled_records() {
    let plan = vec![1; MAX_PLAN_BYTES];
    let mut book = Plans::enroll(SCOPE, |_| true).unwrap();
    let n = MAX_TOTAL_PLAN_BYTES / MAX_PLAN_BYTES;
    let mut disk = Vec::new();
    for i in 0..n {
        let inputs = [[i as u8; 32]];
        let id = payment_id(SCOPE, &inputs, &plan).unwrap();
        book.reserve(id, &inputs, &plan, |_| true).unwrap();
        book.observe(id, State::Settled(A), |s| i + 1 < n || write(&mut disk, s))
            .unwrap();
    }
    let mut recovered = Plans::open(SCOPE, &disk).unwrap();
    let inputs = [[0xff; 32]];
    let id = payment_id(SCOPE, &inputs, b"x").unwrap();
    let original = payment_id(SCOPE, &[[0; 32]], &plan).unwrap();
    for store in [&mut book, &mut recovered] {
        assert_eq!(
            store.reserve(original, &[[0; 32]], &plan, never),
            Err(Error::Duplicate)
        );
        assert_eq!(store.reserve(id, &inputs, b"x", never), Err(Error::Full));
        assert!(!store.spends().unavailable(inputs[0]).unwrap());
    }
}

#[test]
fn version_one_id_and_snapshot_have_stable_bytes() {
    // Independent Keccak vector over the domain, scope, count, sorted
    // inputs and Keccak of the 22 plan bytes.
    let id = payment_id(SCOPE, &[B, A], FIRST).unwrap();
    assert_eq!(
        fc_evm::to_hex(&id),
        "0x74660236633c117e7239bb1dac905102185159938a0e3e16d107e9a5c8f11112"
    );
    let second = payment_id(SCOPE, &[C], SECOND).unwrap();
    assert_eq!(
        fc_evm::to_hex(&second),
        "0x61b2663459ea5fe3fe63ce502c206f1128f551eba39bbef739371b4aa61910f0"
    );
    let mut expected = b"private-plans\x01".to_vec();
    expected.extend([0, 0, 0, 213]);
    expected.extend(b"private-spends\x01");
    expected.extend(SCOPE);
    expected.extend([0, 2]);
    // The second reservation sorts before the first in both sections.
    expected.extend(second);
    expected.push(1);
    expected.extend(C);
    expected.push(0);
    expected.extend(id);
    expected.push(2);
    expected.extend(A);
    expected.extend(B);
    expected.push(0);
    expected.extend([0, 0, 0, 22]);
    expected.extend(SECOND);
    expected.extend([0, 0, 0, 22]);
    expected.extend(FIRST);

    let mut disk = Vec::new();
    let mut book = Plans::enroll(SCOPE, |_| true).unwrap();
    book.reserve(id, &[A, B], FIRST, |_| true).unwrap();
    book.reserve(second, &[C], SECOND, |s| write(&mut disk, s))
        .unwrap();
    assert_eq!(disk, expected);
    assert_eq!(
        Plans::open(SCOPE, &expected).unwrap().plan(id).unwrap(),
        Some(FIRST)
    );
}

#[test]
fn rejects_an_overfull_import_even_if_every_plan_matches() {
    let plan = vec![1; MAX_PLAN_BYTES];
    let mut spends = Spends::enroll(SCOPE, |_| true).unwrap();
    let mut inner = Vec::new();
    let count = MAX_TOTAL_PLAN_BYTES / MAX_PLAN_BYTES + 1;
    for i in 0..count {
        let inputs = [[i as u8; 32]];
        let id = payment_id(SCOPE, &inputs, &plan).unwrap();
        spends
            .reserve(id, &inputs, |bytes| {
                if i + 1 == count {
                    inner.extend_from_slice(bytes);
                }
                true
            })
            .unwrap();
    }
    let mut disk = b"private-plans\x01".to_vec();
    disk.extend((inner.len() as u32).to_be_bytes());
    disk.extend(inner);
    for _ in 0..count {
        disk.extend((plan.len() as u32).to_be_bytes());
        disk.extend(&plan);
    }
    assert!(disk.len() <= MAX_BYTES);
    assert!(matches!(Plans::open(SCOPE, &disk), Err(Error::Invalid)));
}
