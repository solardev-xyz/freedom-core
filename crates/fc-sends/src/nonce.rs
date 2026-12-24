//! The nonce of a new payment (`nonce-reservations.js`, `reserve`).

/// The largest nonce taken: JavaScript's safe integers, which the journal's
/// lines are bound to.
pub const MAX_NONCE: u64 = (1 << 53) - 1;

/// An account's `pending` transaction count, from the text a node answered.
///
/// Only a quantity counts: `0x` and at least one hex digit. The reference
/// reads it with `BigInt`, which takes an empty text for zero (deviation
/// `pending-quantity`): a payment would then be signed at a nonce long used.
pub fn pending_count(answer: &str) -> Option<u64> {
    let digits = answer.strip_prefix("0x")?;
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let digits = digits.trim_start_matches('0');
    if digits.is_empty() {
        return Some(0);
    }
    u64::from_str_radix(digits, 16)
        .ok()
        .filter(|count| *count <= MAX_NONCE)
}

/// The nonce of a new payment: the account's `pending` count, but at least
/// one above every nonce a held payment of the account has. None past
/// [`MAX_NONCE`].
pub fn next(pending: u64, held: impl IntoIterator<Item = u64>) -> Option<u64> {
    let floor = held.into_iter().try_fold(0, |floor: u64, nonce| {
        Some(floor.max(nonce.checked_add(1)?))
    })?;
    Some(pending.max(floor)).filter(|nonce| *nonce <= MAX_NONCE)
}
