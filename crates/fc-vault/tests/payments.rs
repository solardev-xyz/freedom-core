//! A separate format. Existing identity files and their reference vectors
//! are unchanged.
#![allow(clippy::unwrap_used, clippy::panic)]

use fc_keys::Mnemonic;
use rand_core::{TryCryptoRng, TryRng};
use sha2::{Digest, Sha256};

// Deterministic entropy solely for the vector and error paths.
struct TestRng(Option<u8>);
impl TryRng for TestRng {
    type Error = std::io::Error;
    fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
        panic!("unexpected draw")
    }
    fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
        panic!("unexpected draw")
    }
    fn try_fill_bytes(&mut self, out: &mut [u8]) -> Result<(), Self::Error> {
        let n = self.0.take().ok_or(std::io::ErrorKind::Other)?;
        assert_eq!(out.len(), 44);
        out[..32].fill(n);
        out[32..].fill(n + 1);
        Ok(())
    }
}
impl TryCryptoRng for TestRng {}

use fc_vault::state::{
    Epoch, LockReason, Prepared, VaultState,
    payments::{Binding, Error, MAX_ENVELOPE, MAX_PLAINTEXT},
};

fn install(v: &mut VaultState, extra: &str) -> Epoch {
    let words = Mnemonic::from_entropy(&[0; 16])
        .unwrap()
        .with_passphrase(extra);
    v.install(v.ticket(), Prepared::new(words), 100, 0).unwrap()
}

fn binding() -> Binding {
    Binding {
        profile: [1; 32],
        scope: [2; 32],
    }
}

fn seal(v: &VaultState, e: Epoch) -> Vec<u8> {
    v.seal_payments(e, &binding(), b"approved plans", &mut TestRng(Some(3)))
        .unwrap()
}

#[test]
fn independent_vector_and_restart() {
    // Node crypto: pbkdf2Sync("abandon " x 11 + "about", "mnemonic",
    // 2048, 64, "sha512"), HMAC-SHA256(seed, domain || 1*32 || 2*32
    // || 3*32), createCipheriv("aes-256-gcm", key, 4*12), setAAD(domain).
    // SHA-256 of ciphertext and tag for BE32(14), "approved plans"
    // and 4078 zero bytes.
    let mut v = VaultState::new();
    let e = install(&mut v, "");
    let sealed = seal(&v, e);
    assert_eq!(sealed[0], 1);
    assert_eq!(sealed[1..33], [3; 32]);
    assert_eq!(sealed[33..45], [4; 12]);
    assert_eq!(
        hex::encode(Sha256::digest(&sealed[45..])),
        "c68ee732047f5fc54d4c395593321352bef0fd4a17bcef72f0ffcce7e78c3acc"
    );
    drop(v);
    let mut restarted = VaultState::new();
    let next = install(&mut restarted, "");
    let opened = restarted.open_payments(next, &binding(), &sealed).unwrap();
    assert_eq!(opened.as_bytes(), b"approved plans");
}

#[test]
fn rejects_other_profile_scope_and_bip39_passphrase() {
    let mut v = VaultState::new();
    let e = install(&mut v, "");
    let sealed = seal(&v, e);
    for other in [
        Binding {
            profile: [7; 32],
            ..binding()
        },
        Binding {
            scope: [7; 32],
            ..binding()
        },
    ] {
        assert_eq!(
            v.open_payments(e, &other, &sealed).err(),
            Some(Error::Invalid)
        );
    }
    let different = install(&mut v, "different");
    assert_eq!(
        v.open_payments(different, &binding(), &sealed).err(),
        Some(Error::Invalid)
    );
}

#[test]
fn bad_tag_prefix_body_and_lengths_refuse() {
    let mut v = VaultState::new();
    let e = install(&mut v, "");
    let mut sealed = seal(&v, e);
    let refuses = |file: &[u8]| {
        assert_eq!(
            v.open_payments(e, &binding(), file).err(),
            Some(Error::Invalid)
        )
    };
    for i in 0..sealed.len() {
        refuses(&sealed[..i]);
        sealed[i] ^= 1;
        refuses(&sealed);
        sealed[i] ^= 1;
    }
    sealed.push(0);
    refuses(&sealed);
    assert_eq!(
        v.open_payments(e, &binding(), &vec![1; MAX_ENVELOPE + 1])
            .err(),
        Some(Error::TooLarge)
    );
}

#[test]
fn caps_size_and_handles_randomness_failure() {
    let mut v = VaultState::new();
    let e = install(&mut v, "");
    let mut rng = TestRng(Some(1));
    assert_eq!(
        v.seal_payments(e, &binding(), &[], &mut rng),
        Err(Error::Invalid)
    );
    assert_eq!(
        v.seal_payments(e, &binding(), &vec![1; MAX_PLAINTEXT + 1], &mut rng),
        Err(Error::TooLarge)
    );
    assert_eq!(rng.0, Some(1));
    assert_eq!(
        v.seal_payments(e, &binding(), b"x", &mut TestRng(None)),
        Err(Error::Randomness)
    );
    let payload = vec![27; MAX_PLAINTEXT];
    let full = v.seal_payments(e, &binding(), &payload, &mut rng).unwrap();
    assert_eq!(full.len(), MAX_ENVELOPE);
    assert_eq!(
        v.open_payments(e, &binding(), &full).unwrap().as_bytes(),
        payload
    );
}

#[test]
fn manual_auto_and_reunlock_revoke_the_old_epoch() {
    let mut v = VaultState::new();
    let e = install(&mut v, "");
    let first = seal(&v, e);
    let second = v
        .seal_payments(e, &binding(), b"approved plans", &mut TestRng(Some(5)))
        .unwrap();
    assert_ne!(first[45..], second[45..]);
    // Authentication alone cannot distinguish the older file.
    for file in [&first, &second] {
        assert!(v.open_payments(e, &binding(), file).is_ok());
    }
    assert_eq!(v.auto_lock_deadline(), Some(100));
    assert_eq!(v.tick(100).unwrap().reason, LockReason::Auto);
    let revoked = |v: &VaultState, old| {
        assert_eq!(
            v.open_payments(old, &binding(), &first).err(),
            Some(Error::Revoked)
        );
        assert_eq!(
            v.seal_payments(old, &binding(), b"x", &mut TestRng(None)),
            Err(Error::Revoked)
        );
    };
    revoked(&v, e);
    let fresh = install(&mut v, "");
    revoked(&v, e);
    assert!(v.open_payments(fresh, &binding(), &first).is_ok());
    v.lock(LockReason::Manual);
    revoked(&v, fresh);
}

#[test]
fn bucket_boundaries_hide_small_length_changes() {
    let mut v = VaultState::new();
    let e = install(&mut v, "");
    for (draw, (n, buckets)) in (1u8..).zip([(1, 1u8), (67, 1), (177, 1), (4092, 1), (4093, 2)]) {
        let data = vec![42; n];
        let sealed = v
            .seal_payments(e, &binding(), &data, &mut TestRng(Some(draw)))
            .unwrap();
        assert_eq!(sealed.len(), 61 + usize::from(buckets) * 4096);
        assert_eq!(
            v.open_payments(e, &binding(), &sealed).unwrap().as_bytes(),
            data
        );
    }
}
