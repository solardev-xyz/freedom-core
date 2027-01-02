//! What a transaction pays, and to whom, for the history
//! (`page-core-sends.js`, `paymentContext`), and what a Safe's execution pays
//! (design 0025, "The row").

use fc_evm::U256;

/// `transfer(address,uint256)`.
const TRANSFER: [u8; 4] = [0xa9, 0x05, 0x9c, 0xbb];

/// `execTransaction(address,uint256,bytes,uint8,uint256,uint256,uint256,
/// address,address,bytes)`.
const EXEC_TRANSACTION: [u8; 4] = [0x6a, 0x76, 0x12, 0x02];

/// Its arguments' head: a word for each of its ten.
const EXEC_HEAD: usize = 10 * 32;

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

/// What a Safe's execution pays: the call its executor's transaction carries,
/// `execTransaction(to, value, data, …)`, read as [`paid`] reads any. None
/// for `data` that isn't such a call: one without the whole head of its ten
/// arguments, or whose `data` argument isn't a word past that head and
/// within the calldata, so that no payment is read from a call cut short
/// or from words that are other arguments. As for a `transfer`, what an
/// address's word has before the address doesn't matter, nor do the other
/// arguments' values.
pub fn executed(data: &[u8]) -> Option<Paid> {
    let args = data.strip_prefix(&EXEC_TRANSACTION)?;
    if args.len() < EXEC_HEAD {
        return None;
    }
    let to = args.get(12..32)?.try_into().ok()?;
    let value = U256::from_be_slice(args.get(32..64)?)?;
    let offset = position(args.get(64..96)?)?;
    if offset < EXEC_HEAD || offset % 32 != 0 {
        return None;
    }
    let start = offset.checked_add(32)?;
    let length = position(args.get(offset..start)?)?;
    let inner = args.get(start..start.checked_add(length)?)?;
    Some(paid(&to, &value, inner))
}

/// A `transfer` call's recipient and amount. As in the reference, bytes after
/// the two arguments don't matter, nor what the recipient's word has before
/// its address.
fn transfer(data: &[u8]) -> Option<([u8; 20], U256)> {
    let args = data.strip_prefix(&TRANSFER)?;
    let recipient = args.get(12..32)?.try_into().ok()?;
    Some((recipient, U256::from_be_slice(args.get(32..64)?)?))
}

/// An offset or a length in the arguments: a word that holds a `usize`.
fn position(word: &[u8]) -> Option<usize> {
    let (high, low) = word.split_at_checked(24)?;
    if high.iter().any(|byte| *byte != 0) {
        return None;
    }
    usize::try_from(u64::from_be_bytes(low.try_into().ok()?)).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn word(value: u64) -> [u8; 32] {
        let mut word = [0u8; 32];
        word[24..].copy_from_slice(&value.to_be_bytes());
        word
    }

    fn address(byte: u8) -> [u8; 32] {
        let mut word = [0u8; 32];
        word[12..].fill(byte);
        word
    }

    /// `execTransaction(to, value, data, 0, 0, 0, 0, 0x0, 0x0, signatures)`,
    /// as a Safe's executor sends it, with its `data` at `offset`.
    fn execution(to: u8, value: u64, data: &[u8], offset: u64) -> Vec<u8> {
        let mut call = EXEC_TRANSACTION.to_vec();
        call.extend(address(to));
        call.extend(word(value));
        call.extend(word(offset));
        for _ in 0..6 {
            call.extend([0u8; 32]);
        }
        call.extend(word(320 + 32 + data.len().div_ceil(32) as u64 * 32));
        call.extend(word(data.len() as u64));
        call.extend(data);
        call.resize(call.len() + (32 - data.len() % 32) % 32, 0);
        call.extend(word(65));
        call.extend([0x11; 65]);
        call
    }

    fn transfer_of(to: u8, amount: u64) -> Vec<u8> {
        let mut data = TRANSFER.to_vec();
        data.extend(address(to));
        data.extend(word(amount));
        data
    }

    #[test]
    fn an_execution_pays_what_its_call_pays() {
        let coins = executed(&execution(0xab, 5, &[], 320)).unwrap();
        assert_eq!(
            coins,
            Paid {
                token: None,
                to: [0xab; 20],
                amount: U256::from_u64(5)
            }
        );
        let token = executed(&execution(0xcd, 0, &transfer_of(0xab, 7), 320)).unwrap();
        assert_eq!(
            token,
            Paid {
                token: Some([0xcd; 20]),
                to: [0xab; 20],
                amount: U256::from_u64(7)
            }
        );
        // A call that is no transfer pays its value to its contract.
        let call = executed(&execution(0xcd, 3, &[0xde, 0xad, 0xbe, 0xef], 320)).unwrap();
        assert_eq!((call.token, call.to), (None, [0xcd; 20]));
        assert_eq!(call.amount, U256::from_u64(3));
    }

    #[test]
    fn only_an_execution_whose_call_is_within_it_pays() {
        let good = execution(0xab, 5, &transfer_of(0xab, 7), 320);
        assert!(executed(&good).is_some());
        // Another selector, or too short to hold its call.
        assert_eq!(executed(&transfer_of(0xab, 7)), None);
        assert_eq!(executed(&good[..100]), None);
        assert_eq!(executed(&good[..4 + 320 + 32 + 10]), None);
        // Cut short: the selector and four words, `(to, 5, 96, 0)`, whose
        // last would read as an empty call paying 5.
        let mut short = EXEC_TRANSACTION.to_vec();
        for word in [address(0xab), word(5), word(96), word(0)] {
            short.extend(word);
        }
        assert_eq!(executed(&short), None);
        // A `data` argument among the head's words, or not on a word.
        for offset in [0, 96, 288, 321, 330] {
            assert_eq!(executed(&execution(0xab, 5, &[], offset)), None, "{offset}");
        }
        // An offset or a length past the arguments, or past any `usize`.
        for offset in [good.len() as u64, u64::MAX, 1 << 40] {
            assert_eq!(executed(&execution(0xab, 5, &[], offset)), None, "{offset}");
        }
        let mut huge = good.clone();
        huge[4 + 64] = 1;
        assert_eq!(executed(&huge), None);
        let mut long = good.clone();
        long[4 + 320 + 24..4 + 320 + 32].copy_from_slice(&u64::MAX.to_be_bytes());
        assert_eq!(executed(&long), None);
    }
}
