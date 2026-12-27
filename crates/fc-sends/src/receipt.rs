//! A transaction's receipt, as the history shows it before the block is final
//! (`transaction-service.js`, `getTransactionStatus`). One node's word is
//! enough for that, and no payment ends by it: [`crate::labels`] do that.

use fc_evm::U256;
use fc_json::JsValue;

/// A transaction that is in a block.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Mined {
    pub succeeded: bool,
    /// In decimal, as the history has them. None where the receipt has none.
    pub gas_used: Option<String>,
    pub gas_price: Option<String>,
}

/// Whether `receipt` is the one of the transaction `hash`, and of a block. The
/// reference takes any (deviation `receipt-of`), and one node's mistake would
/// show a payment as failed that may still go through.
pub fn is_of(receipt: &JsValue, hash: &str) -> bool {
    let named = receipt.get("transactionHash").and_then(JsValue::as_str);
    named.is_some_and(|named| named.eq_ignore_ascii_case(hash))
        && receipt.get("blockNumber").and_then(quantity).is_some()
}

/// What `receipt` says, the result of `eth_getTransactionReceipt`. None if
/// there is none, or it can't be read.
///
/// One without a status can't be read: the reference takes it for a failed
/// payment (deviation `receipt-status`), and a user who is told that pays
/// again.
pub fn mined(receipt: &JsValue) -> Option<Mined> {
    let gas = |name| match receipt.get(name) {
        None | Some(JsValue::Null) => Some(None),
        Some(value) => quantity(value).map(|gas| Some(gas.to_decimal())),
    };
    Some(Mined {
        succeeded: quantity(receipt.get("status")?)? == U256::from_u64(1),
        gas_used: gas("gasUsed")?,
        gas_price: gas("effectiveGasPrice")?,
    })
}

fn quantity(value: &JsValue) -> Option<U256> {
    U256::parse_hex(value.as_str()?.strip_prefix("0x")?)
}
