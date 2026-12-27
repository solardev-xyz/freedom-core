//! Why a send failed: for the app a reason of a closed list, for the journal
//! the reference's class (`refusalClass`), and for a page the reference's
//! text (`toSendError`), which sites read.

use fc_chain::RefusalReason;

/// Why a payment wasn't sent. The app has its own text for each.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Reason {
    /// The account can't pay the amount and the fee.
    InsufficientFunds,
    /// The nonce is used, or out of order.
    Nonce,
    /// The fees are too low for the network now, or can't be right.
    Fees,
    /// The gas limit is too low, or above a block's.
    Gas,
    /// No node could be asked.
    Provider,
    /// The transaction is larger than a node takes.
    TooLarge,
    /// The payment couldn't be written down, so it wasn't sent.
    Storage,
    /// Too many payments wait to be confirmed: no room for another, or for
    /// another try of this one.
    Full,
    Other,
}

impl Reason {
    /// Its name on the wire.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::InsufficientFunds => "insufficient_funds",
            Self::Nonce => "nonce",
            Self::Fees => "fees",
            Self::Gas => "gas",
            Self::Provider => "provider",
            Self::TooLarge => "too_large",
            Self::Storage => "storage",
            Self::Full => "full",
            Self::Other => "other",
        }
    }
}

impl From<RefusalReason> for Reason {
    fn from(refusal: RefusalReason) -> Self {
        use RefusalReason as R;
        match refusal {
            R::InsufficientFunds => Self::InsufficientFunds,
            R::NonceTooLow => Self::Nonce,
            R::ReplacementUnderpriced
            | R::Underpriced
            | R::FeeCapBelowBaseFee
            | R::TipAboveFeeCap => Self::Fees,
            R::IntrinsicGasTooLow | R::ExceedsBlockGasLimit => Self::Gas,
            R::OversizedData => Self::TooLarge,
            R::InvalidSender | R::InvalidChainId | R::TransactionTypeNotSupported => Self::Other,
        }
    }
}

/// A refusal's `reason_class` in the journal: the reference's, one of
/// `REFUSAL_CLASSES`.
pub fn class(refusal: RefusalReason) -> &'static str {
    use RefusalReason as R;
    match refusal {
        R::InsufficientFunds => "insufficient funds",
        R::NonceTooLow => "nonce too low",
        R::ReplacementUnderpriced => "replacement transaction underpriced",
        R::Underpriced => "transaction underpriced",
        R::IntrinsicGasTooLow => "intrinsic gas too low",
        R::ExceedsBlockGasLimit => "exceeds block gas limit",
        R::FeeCapBelowBaseFee => "max fee per gas less than block base fee",
        R::TipAboveFeeCap => "max priority fee per gas higher than max fee per gas",
        R::InvalidSender => "invalid sender",
        R::InvalidChainId => "invalid chain id",
        R::OversizedData => "oversized data",
        R::TransactionTypeNotSupported => "transaction type not supported",
    }
}

/// Whether a higher fee answers a refusal of this class (`FEE_REFUSALS`).
pub fn is_over_fees(class: &str) -> bool {
    matches!(
        class,
        "transaction underpriced"
            | "replacement transaction underpriced"
            | "max fee per gas less than block base fee"
    )
}

/// What a page hears of a send that failed with `message` (`toSendError`).
/// `server`: the failure is a server's (`SERVER_ERROR`), not a node's.
pub fn page_text(message: &str, server: bool) -> String {
    let lower = message.to_lowercase();
    let has = |parts: &[&str]| parts.iter().any(|part| lower.contains(part));
    if has(&["insufficient funds"]) {
        "Insufficient funds for transaction".to_owned()
    } else if has(&[
        "nonce too low",
        "nonce too high",
        "invalid nonce",
        "nonce has already been used",
        "replacement transaction underpriced",
    ]) {
        "Transaction nonce error. Please try again.".to_owned()
    } else if has(&[
        "priority fee",
        "priorityfee",
        "maxfeepergas",
        "maxpriorityfeepergas",
        "fee cap",
        "base fee",
    ]) {
        "Transaction fee data is invalid. Please refresh and try again.".to_owned()
    } else if has(&["gas"]) {
        "Gas estimation error. The transaction may fail.".to_owned()
    } else if server
        || ["SERVER_ERROR", "403", "429"]
            .iter()
            .any(|part| message.contains(part))
        || has(&["invalid numeric value"])
    {
        "RPC provider temporarily unavailable. Please try again.".to_owned()
    } else {
        format!("Transaction failed: {message}")
    }
}
