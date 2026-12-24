//! A replacement's fees (`transaction-service.js`, `replacementFeesFor` and
//! `replacementFees`).
//!
//! A replacement pays the same at the same nonce, so only one of the two can
//! be mined. Nodes take it only if every fee is at least 10% higher.

use fc_evm::U256;

/// A transaction's fees, by its type.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Fees {
    /// Type 0.
    Legacy { gas_price: U256 },
    /// Type 2.
    Dynamic { max_fee: U256, tip: U256 },
}

/// Why a replacement's fees aren't taken.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refused {
    /// One isn't 10% higher, the type is another, or the most it pays is
    /// nothing (`INTENT_FEE_TOO_LOW`).
    TooLow,
    /// The tip is above the most it pays.
    TipAboveMaximum,
}

impl Refused {
    /// The reference's text.
    pub fn message(self) -> &'static str {
        match self {
            Self::TooLow => "A replacement must raise the fee by at least 10%.",
            Self::TipAboveMaximum => "Invalid transaction fees: priority fee exceeds maximum fee",
        }
    }
}

/// `ceil(value × 1.1)`, what nodes ask of a replacement. None past 2^256.
fn raised(value: &U256) -> Option<U256> {
    let mut tenth = [0u8; 32];
    let mut rest = 0u16;
    for (digit, byte) in tenth.iter_mut().zip(value.to_be_bytes()) {
        let part = rest * 256 + u16::from(byte);
        // At most (9 × 256 + 255) / 10 = 255.
        *digit = u8::try_from(part / 10).ok()?;
        rest = part % 10;
    }
    let tenth = U256::from_be_slice(&tenth)?;
    value
        .checked_add(&tenth)?
        .checked_add(&U256::from_u64(u64::from(rest > 0)))
}

fn high_enough(new: &U256, old: &U256) -> bool {
    raised(old).is_some_and(|floor| *new >= floor)
}

/// Whether `new` may replace a transaction that pays `old`. A tip of zero may
/// stay zero. The most it pays must be more than nothing, so a replacement
/// always differs from what it replaces.
pub fn check(old: &Fees, new: &Fees) -> Result<(), Refused> {
    match (old, new) {
        (Fees::Legacy { gas_price: old }, Fees::Legacy { gas_price: new }) => {
            if new.is_zero() || !high_enough(new, old) {
                return Err(Refused::TooLow);
            }
        }
        (
            Fees::Dynamic {
                max_fee: old_max,
                tip: old_tip,
            },
            Fees::Dynamic { max_fee, tip },
        ) => {
            if max_fee.is_zero() || !high_enough(max_fee, old_max) || !high_enough(tip, old_tip) {
                return Err(Refused::TooLow);
            }
            if tip > max_fee {
                return Err(Refused::TipAboveMaximum);
            }
        }
        _ => return Err(Refused::TooLow),
    }
    Ok(())
}

/// What to offer for replacing a transaction that pays `old`: every fee
/// raised, and at least today's `quote` where there is one. An original sent
/// at nothing, with no quote, is offered 1 wei. None if a fee can't be raised
/// any more.
pub fn offer(old: &Fees, quote: Option<&Fees>) -> Option<Fees> {
    let at_least = |old: &U256, today: Option<U256>| {
        let floor = raised(old)?;
        Some(today.map_or(floor, |today| today.max(floor)))
    };
    let positive = |fee: U256| fee.max(U256::from_u64(1));
    // What a gas price is compared with: today's, or the most of a type 2.
    let most = quote.map(|quote| match quote {
        Fees::Legacy { gas_price } => *gas_price,
        Fees::Dynamic { max_fee, .. } => *max_fee,
    });
    Some(match old {
        Fees::Legacy { gas_price } => Fees::Legacy {
            gas_price: positive(at_least(gas_price, most)?),
        },
        Fees::Dynamic { max_fee, tip } => {
            let today = match quote {
                Some(Fees::Dynamic { tip, .. }) => Some(*tip),
                _ => None,
            };
            let tip = at_least(tip, today)?;
            Fees::Dynamic {
                max_fee: positive(at_least(max_fee, most)?).max(tip),
                tip,
            }
        }
    })
}
