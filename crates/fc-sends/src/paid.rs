//! What a transaction pays, and to whom, for the history
//! (`page-core-sends.js`, `paymentContext`).

use fc_evm::U256;

/// `transfer(address,uint256)`.
const TRANSFER: [u8; 4] = [0xa9, 0x05, 0x9c, 0xbb];

/// What a transaction pays.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Paid {
    /// The token's contract, or none for the chain's own coin.
    pub token: Option<[u8; 20]>,
    pub to: [u8; 20],
    /// In the token's or the coin's smallest unit.
    pub amount: U256,
}

/// What a transaction to `to` with `value` and `data` pays: a token's
/// `transfer` names its recipient and amount itself. Anything else, a call
/// included, pays its `value` to `to`.
pub fn paid(to: &[u8; 20], value: &U256, data: &[u8]) -> Paid {
    transfer(data).map_or(
        Paid {
            token: None,
            to: *to,
            amount: *value,
        },
        |(recipient, amount)| Paid {
            token: Some(*to),
            to: recipient,
            amount,
        },
    )
}

/// A `transfer` call's recipient and amount. As in the reference, bytes after
/// the two arguments don't matter, nor what the recipient's word has before
/// its address.
fn transfer(data: &[u8]) -> Option<([u8; 20], U256)> {
    let args = data.strip_prefix(&TRANSFER)?;
    let recipient = args.get(12..32)?.try_into().ok()?;
    Some((recipient, U256::from_be_slice(args.get(32..64)?)?))
}
