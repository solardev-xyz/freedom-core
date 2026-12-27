//! Where a held payment stands and what may be done with it (`intent-ipc.js`,
//! `attentionOf`, `replacementOffer` and `listHeldIntents`;
//! `held-payments.js`, `waitingPaymentBehind`).

use crate::failure;

/// How a handoff ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Outcome {
    Sent,
    Uncertain,
    Rejected,
    NotSent,
}

/// A handoff of this run.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Handoff<'a> {
    /// None while it is under way. One whose end couldn't be written is
    /// [`Outcome::Uncertain`].
    pub outcome: Option<Outcome>,
    /// A refusal's class ([`failure::class`]).
    pub class: Option<&'a str>,
}

/// What the tracker's last pass saw.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Seen {
    /// One of its transactions is on chain.
    Included,
    /// Verified evidence shows none is.
    Absent,
    Unknown,
    /// It can't be read any more.
    Unverifiable,
}

/// A held payment that couldn't be confirmed for a day.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Unconfirmed {
    /// Its nonce is verifiably used, so none of its transactions can still
    /// be mined and the user may close it.
    pub closable: bool,
}

/// What is known of a held payment.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Held<'a> {
    /// Its [`telling`] handoff, if this run had one.
    pub last: Option<Handoff<'a>>,
    /// Its handoffs in every run.
    pub handoffs: u64,
    /// One of its handoffs may have gone out, a refused one included.
    pub possibly_sent: bool,
    /// A handoff before the last may be out: it ended as sent or uncertain,
    /// or its end isn't known.
    pub earlier_out: bool,
    pub seen: Option<Seen>,
    /// The history has a receipt of it.
    pub receipt: bool,
    pub unconfirmed: Option<Unconfirmed>,
    /// The journal would void it (0005, "Void, the one exception").
    pub voidable: bool,
    /// The account that signed it is one the wallet still has.
    pub signable: bool,
}

/// Where a held payment stands.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Attention {
    /// A handoff is under way.
    Sending,
    Sent,
    /// It may be out.
    Uncertain,
    Refused,
    /// It never left.
    NotSent,
    /// An earlier run sent it, and it isn't on chain.
    Absent,
    /// An earlier run may have sent it.
    Pending,
}

impl Attention {
    /// The reference's name.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Sending => "sending",
            Self::Sent => "sent",
            Self::Uncertain => "uncertain",
            Self::Refused => "refused",
            Self::NotSent => "not-sent",
            Self::Absent => "absent",
            Self::Pending => "pending",
        }
    }
}

/// What the user may do with a held payment.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct May {
    /// Hand the same bytes over once more.
    pub again: bool,
    /// Sign the same payment with higher fees.
    pub replace: bool,
    /// Give it up: it never left.
    pub discard: bool,
    /// Close it by hand.
    pub close: bool,
}

/// A held payment as the list shows it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Standing {
    pub attention: Attention,
    /// On chain, though not final yet: it no longer waits for the user.
    pub mined: bool,
    pub may: May,
    /// A later payment of the account would wait behind it.
    pub gap: bool,
}

/// Which of a payment's `handoffs` of this run, in their order, says where it
/// stands: the last one, or the last that a node refused if that one never
/// left, as "not sent" says that nothing left this phone. The reference takes
/// the last one always (deviation `earlier-refusal`).
pub fn telling<'a>(handoffs: &[Handoff<'a>]) -> Option<Handoff<'a>> {
    let last = handoffs.last()?;
    let ended = |handoff: &&Handoff, outcome| handoff.outcome == Some(outcome);
    let refused = handoffs.iter().rfind(|h| ended(h, Outcome::Rejected));
    let telling = refused.filter(|_| ended(&last, Outcome::NotSent));
    Some(*telling.unwrap_or(last))
}

fn attention(held: &Held) -> Attention {
    if let Some(last) = &held.last {
        return match last.outcome {
            None => Attention::Sending,
            Some(Outcome::Sent) => Attention::Sent,
            Some(Outcome::Uncertain) => Attention::Uncertain,
            // What became of the last try says nothing of an earlier one. The
            // reference shows only the last (deviation `earlier-handoff`),
            // and a user who reads "not sent" pays again.
            Some(Outcome::Rejected | Outcome::NotSent) if held.earlier_out => Attention::Uncertain,
            Some(Outcome::Rejected) => Attention::Refused,
            Some(Outcome::NotSent) => Attention::NotSent,
        };
    }
    if held.handoffs == 0 || !held.possibly_sent {
        Attention::NotSent
    } else if held.seen == Some(Seen::Absent) {
        Attention::Absent
    } else {
        Attention::Pending
    }
}

/// Where `held` stands and what may be done with it.
pub fn standing(held: &Held) -> Standing {
    let attention = attention(held);
    // A payment nothing could confirm waits for the user whatever a receipt
    // said, as nothing verified that receipt.
    let mined = held.unconfirmed.is_none() && (held.receipt || held.seen == Some(Seen::Included));
    let used = held.unconfirmed.is_some_and(|u| u.closable);
    let higher_fee_helps = match attention {
        Attention::Refused => held
            .last
            .and_then(|last| last.class)
            .is_some_and(failure::is_over_fees),
        Attention::Uncertain | Attention::Pending | Attention::Absent => true,
        Attention::Sending | Attention::Sent | Attention::NotSent => false,
    };
    let idle = attention != Attention::Sending && !mined;
    Standing {
        attention,
        mined,
        may: May {
            again: idle && !used,
            replace: idle && !used && held.signable && higher_fee_helps,
            discard: idle && !used && held.voidable,
            close: idle && used,
        },
        gap: !mined
            && !used
            && matches!(
                attention,
                Attention::Refused | Attention::NotSent | Attention::Absent | Attention::Pending
            ),
    }
}
