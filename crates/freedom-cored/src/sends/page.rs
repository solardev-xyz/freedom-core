//! A page's payment (design 0022, "Pages"): what its request, which is
//! [`crate::eip1193`]'s, and the payments tell each other. Each message is
//! answered in the same step of the loop.

use fc_eip1193::sign::Shown;
use fc_eip1193::{Answer, send};
use fc_protocol::message::{CallerKind, Context, PageContext};
use serde_json::{Map, Value, json};

use super::{Account, Approved, Start, TURN_MS, Yes};
use crate::vault::Vault;

/// From a page's request.
pub enum FromPage {
    /// Nothing is left to ask.
    Pay(Box<Page>),
    /// The page is still there and its payment still allowed.
    Sign(u64),
    /// The request has ended, or asks the user after all.
    Ended(u64),
}

/// To a page's request.
pub enum ToPage {
    /// Its payment has its nonce: the last look, within `left_ms`.
    Look {
        id: u64,
        left_ms: u64,
    },
    Answer {
        id: u64,
        answer: Answer,
    },
    /// Main cancelled the request while its Ledger signed (design 0025):
    /// 0001's `cancelled`.
    Cancelled {
        id: u64,
    },
}

/// What lets a page's payment go on.
pub enum Payment {
    /// The user's yes.
    Approved(send::Prepared),
    /// The site's rule.
    Ruled(Box<send::Rule>),
}

/// A page's payment, as the payments get it.
pub struct Page {
    pub id: u64,
    pub context: Context,
    pub account: Account,
    /// How long it may wait for its turns, the site's and the account's, by
    /// the vault's clock.
    pub until: u64,
    pub start: Start,
}

impl Page {
    /// `payment` of page request `id`, approved at `approved_at` if the user
    /// was asked. Or the answer where the account it is from isn't the one the
    /// page was shown any more, or the yes has expired meanwhile.
    pub fn of(
        id: u64,
        page: &PageContext,
        payment: &Payment,
        approved_at: Option<u64>,
        vault: &Vault,
    ) -> Result<Page, Answer> {
        let (index, shown, tx, approved) = match payment {
            Payment::Approved(approved) => (
                approved.account(),
                approved.shown(),
                Some(approved.tx().to_owned()),
                Some(Approved {
                    handle: approved.handle().to_owned(),
                    payload: approved.payload(),
                }),
            ),
            Payment::Ruled(rule) => (rule.account(), rule.prepare().shown(), rule.tx(), None),
        };
        // A Ledger's on desktop under the switch (design 0025, "A Ledger's
        // send"): no rule answers a device's send.
        let ledger = matches!(payment, Payment::Approved(approved) if approved.ledger());
        let Shown::Address(sender) = shown else {
            return Err(Answer::account_gone());
        };
        let device = ledger.then_some(fc_eip1193::sign::Device::Ledger);
        if !vault.eip1193_approver(index, shown, device) {
            return Err(Answer::account_gone());
        }
        let kind = if ledger { "ledger" } else { "vault" };
        let tx: Option<Map<String, Value>> = tx.and_then(|tx| serde_json::from_str(&tx).ok());
        let chain_id = tx
            .as_ref()
            .and_then(|tx| tx.get("chain_id")?.as_str()?.parse().ok());
        let (Some(tx), Some(chain_id)) = (tx, chain_id) else {
            return Err(Answer::unsent("Transaction failed"));
        };
        let now = vault.approval_ms();
        let until = approved_at.unwrap_or(now).saturating_add(TURN_MS);
        if until <= now {
            return Err(Answer::unsent(&super::expired().text));
        }
        Ok(Page {
            id,
            context: Context {
                caller: CallerKind::Page,
                page: Some(page.clone()),
            },
            account: (chain_id, fc_evm::to_hex(&sender)),
            until,
            start: Start {
                index,
                expect: json!({ "address": fc_evm::checksum_address(&sender), "kind": kind }),
                tx,
                yes: match approved {
                    Some(approved) => Yes::Page { approved, until },
                    None => Yes::Rule,
                },
                asset: None,
                row: Box::default(),
                ledger,
                look: false,
            },
        })
    }
}
