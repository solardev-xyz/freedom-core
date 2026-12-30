//! All identifiers stand for local test records. No signer, provider or clock.
#![allow(clippy::unwrap_used, clippy::panic)]

use fc_wallet_state::private_spends::{
    Error, Id, MAX_BYTES, MAX_INPUTS, MAX_PAYMENTS, Spends, State,
};

const SCOPE: Id = [1; 32];
const PAYMENT: Id = [2; 32];
const OTHER: Id = [3; 32];
const INPUT: Id = [4; 32];
const CHANGE: Id = [5; 32];
const HASH: Id = [6; 32];

fn never(_: &[u8]) -> bool {
    panic!("a refused or repeated operation tried to write")
}

fn reserved() -> Vec<u8> {
    let mut disk = Vec::new();
    Spends::new(SCOPE)
        .reserve(PAYMENT, &[INPUT, CHANGE], |data| {
            disk = data.to_vec();
            true
        })
        .unwrap();
    disk
}

#[test]
fn crash_before_or_after_handoff_is_the_same_until_observed() {
    let mut disk = reserved();
    let mut after = Spends::open(SCOPE, &disk).unwrap();
    assert!(matches!(after.state(PAYMENT), Ok(Some(State::Uncertain))));
    assert_eq!(after.unresolved().unwrap().count(), 1);
    assert_eq!(
        after.reserve(PAYMENT, &[OTHER], never),
        Err(Error::Duplicate)
    );
    for used in [INPUT, CHANGE] {
        assert_eq!(
            after.reserve(OTHER, &[HASH, used], never),
            Err(Error::Unavailable)
        );
        assert!(!after.unavailable(HASH).unwrap());
    }
    after
        .observe(PAYMENT, State::Settled(HASH), |data| {
            disk = data.to_vec();
            true
        })
        .unwrap();
    let mut final_state = Spends::open(SCOPE, &disk).unwrap();
    assert_eq!(final_state.unresolved().unwrap().count(), 0);
    assert!(matches!(
        final_state.state(PAYMENT),
        Ok(Some(State::Settled(HASH)))
    ));
    assert_eq!(
        final_state.reserve(OTHER, &[INPUT], never),
        Err(Error::Unavailable)
    );
    final_state
        .observe(PAYMENT, State::Settled(HASH), never)
        .unwrap();
    assert_eq!(
        final_state.observe(PAYMENT, State::Submitted(HASH), never),
        Err(Error::Mismatch)
    );
    assert_eq!(
        final_state.observe(PAYMENT, State::Settled(OTHER), never),
        Err(Error::Mismatch)
    );
}

#[test]
fn one_observed_hash_no_regression_and_independent_inputs() {
    let mut disk = reserved();
    let mut store = Spends::open(SCOPE, &disk).unwrap();
    store
        .observe(PAYMENT, State::Submitted(HASH), |bytes| {
            disk = bytes.to_vec();
            true
        })
        .unwrap();
    let mut reopened = Spends::open(SCOPE, &disk).unwrap();
    assert!(matches!(
        reopened.state(PAYMENT),
        Ok(Some(State::Submitted(HASH)))
    ));
    reopened
        .observe(PAYMENT, State::Submitted(HASH), never)
        .unwrap();
    for state in [
        State::Uncertain,
        State::Submitted(OTHER),
        State::Settled(OTHER),
    ] {
        assert_eq!(
            reopened.observe(PAYMENT, state, never),
            Err(Error::Mismatch)
        );
    }
    assert_eq!(
        reopened.observe(OTHER, State::Settled(HASH), never),
        Err(Error::Mismatch)
    );
    reopened
        .reserve(OTHER, &[OTHER], |bytes| {
            disk = bytes.to_vec();
            true
        })
        .unwrap();
    let mut held = Spends::open(SCOPE, &disk).unwrap();
    assert_eq!(held.unresolved().unwrap().count(), 2);
    held.observe(PAYMENT, State::Settled(HASH), |bytes| {
        disk = bytes.to_vec();
        true
    })
    .unwrap();
    let after = Spends::open(SCOPE, &disk).unwrap();
    assert!(after.unresolved().unwrap().map(|(id, _)| id).eq([OTHER]));
    assert!(after.unavailable(OTHER).unwrap());
}

#[test]
fn failed_write_requires_reload_whichever_version_survived() {
    for advanced in [true, false] {
        let mut disk = reserved();
        let mut store = Spends::open(SCOPE, &disk).unwrap();
        let result = store.reserve(OTHER, &[OTHER], |data| {
            if advanced {
                disk = data.to_vec();
            }
            false
        });
        assert_eq!(result, Err(Error::Reload));
        assert_eq!(store.unavailable(OTHER), Err(Error::Reload));
        assert!(matches!(store.state(PAYMENT), Err(Error::Reload)));
        assert!(matches!(store.unresolved(), Err(Error::Reload)));
        assert_eq!(store.reserve(OTHER, &[OTHER], never), Err(Error::Reload));
        assert_eq!(
            store.observe(PAYMENT, State::Settled(HASH), never),
            Err(Error::Reload)
        );
        let mut reopened = Spends::open(SCOPE, &disk).unwrap();
        assert_eq!(reopened.unavailable(OTHER), Ok(advanced));
        assert_eq!(
            reopened.observe(PAYMENT, State::Submitted(HASH), |_| false),
            Err(Error::Reload)
        );
        assert!(matches!(reopened.state(PAYMENT), Err(Error::Reload)));
    }
}

#[test]
fn invalid_inputs_scope_tags_and_partial_state_fail_closed() {
    let mut s = Spends::new(SCOPE);
    for ids in [&[][..], &[INPUT, INPUT], &[INPUT; MAX_INPUTS + 1]] {
        assert_eq!(s.reserve(PAYMENT, ids, never), Err(Error::Invalid));
    }
    let mut disk = reserved();
    assert!(matches!(Spends::open(OTHER, &disk), Err(Error::Scope)));
    for len in 0..disk.len() {
        assert!(Spends::open(SCOPE, &disk[..len]).is_err());
    }
    disk.push(0);
    assert!(Spends::open(SCOPE, &disk).is_err());
    disk.pop();
    *disk.last_mut().unwrap() = 3;
    assert!(Spends::open(SCOPE, &disk).is_err());
    disk[0] ^= 1;
    *disk.last_mut().unwrap() = 0;
    assert!(Spends::open(SCOPE, &disk).is_err());
    assert!(Spends::open(SCOPE, &vec![0; MAX_BYTES + 1]).is_err());
}

#[test]
fn replay_rejects_repeated_ids_and_overlapping_inputs() {
    let mut disk = reserved();
    Spends::open(SCOPE, &disk)
        .unwrap()
        .reserve(OTHER, &[HASH], |bytes| {
            disk = bytes.to_vec();
            true
        })
        .unwrap();
    let second = disk.len() - 66;
    let mut duplicate = disk.clone();
    duplicate[second..second + 32].copy_from_slice(&PAYMENT);
    assert!(matches!(
        Spends::open(SCOPE, &duplicate),
        Err(Error::Duplicate)
    ));
    disk[second + 33..second + 65].copy_from_slice(&CHANGE);
    assert!(matches!(
        Spends::open(SCOPE, &disk),
        Err(Error::Unavailable)
    ));
}

#[test]
fn largest_admitted_store_can_reopen_without_evicting_any_inputs() {
    let mut disk = Vec::new();
    let mut s = Spends::new(SCOPE);
    for n in 0..MAX_PAYMENTS {
        let mut id = [0; 32];
        id[0] = n as u8;
        let inputs = (0..MAX_INPUTS)
            .map(|i| {
                let mut input = id;
                input[1] = i as u8;
                input
            })
            .collect::<Vec<_>>();
        s.reserve(id, &inputs, |_| true).unwrap();
        s.observe(id, State::Submitted(id), |bytes| {
            disk = bytes.to_vec();
            true
        })
        .unwrap();
    }
    assert_eq!(disk.len(), MAX_BYTES);
    let mut restored = Spends::open(SCOPE, &disk).unwrap();
    assert_eq!(restored.unresolved().unwrap().count(), MAX_PAYMENTS);
    assert_eq!(restored.reserve(PAYMENT, &[HASH], never), Err(Error::Full));
}
