//! Replays vectors/sends.json, which the reference's own modules answered
//! (design 0022, SND-1 and SND-5).

#![allow(clippy::unwrap_used, clippy::panic)]

use std::path::PathBuf;

use fc_chain::RefusalReason;
use fc_evm::{U256, parse_address, parse_bytes};
use fc_sends::failure::{self, Reason};
use fc_sends::fees::{self, Fees};
use fc_sends::nonce;
use fc_sends::paid::paid;
use fc_sends::receipt::mined;
use fc_sends::waiting::{self, Attention, Handoff, Held, Outcome, Seen, Unconfirmed};
use serde_json::Value;

fn vectors() -> Value {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../vectors/sends.json");
    serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
}

fn cases<'a>(vectors: &'a Value, path: &str) -> &'a [Value] {
    let cases = vectors.pointer(path).unwrap().as_array().unwrap();
    assert!(!cases.is_empty(), "{path}");
    cases
}

fn text<'a>(case: &'a Value, member: &str) -> &'a str {
    case[member].as_str().unwrap()
}

fn amount(value: &Value) -> U256 {
    U256::parse_decimal(value.as_str().unwrap()).unwrap()
}

#[test]
fn a_nonce_is_read_as_a_quantity_only() {
    let vectors = vectors();
    for case in cases(&vectors, "/nonces/pending") {
        let read = nonce::pending_count(text(case, "answer"));
        if case["deviation"] == "pending-quantity" {
            assert!(case["nonce"].is_u64(), "{case}");
            assert_eq!(read, None, "{case}");
        } else {
            assert_eq!(read, case["nonce"].as_u64(), "{case}");
        }
    }
}

#[test]
fn a_receipt_says_what_became_of_it() {
    let vectors = vectors();
    let (mut says, mut differs) = (0, 0);
    for case in cases(&vectors, "/receipts") {
        let read = mined(&fc_json::parse(&case["receipt"].to_string()).unwrap());
        if case["deviation"] == "receipt-status" {
            assert_eq!(case["mined"]["succeeded"], false, "{case}");
            assert_eq!(read, None, "{case}");
            differs += 1;
            continue;
        }
        let read = read.map(|mined| {
            serde_json::json!({
                "succeeded": mined.succeeded, "gasUsed": mined.gas_used, "gasPrice": mined.gas_price,
            })
        });
        assert_eq!(
            read,
            Some(case["mined"].clone()).filter(Value::is_object),
            "{case}"
        );
        says += u32::from(read.is_some());
    }
    assert_eq!((says, differs), (7, 1));
}

#[test]
fn a_new_payment_goes_past_every_held_one() {
    let vectors = vectors();
    for case in cases(&vectors, "/nonces/reserved") {
        let held = case["held"].as_array().unwrap().iter();
        let next = nonce::next(
            case["pending"].as_u64().unwrap(),
            held.map(|n| n.as_u64().unwrap()),
        );
        assert_eq!(next, case["nonce"].as_u64(), "{case}");
    }
    // Past what a journal's line can say there is none.
    assert_eq!(nonce::next(nonce::MAX_NONCE, []), Some(nonce::MAX_NONCE));
    assert_eq!(nonce::next(0, [nonce::MAX_NONCE]), None);
    assert_eq!(nonce::next(0, [u64::MAX]), None);
}

fn fees_of(value: &Value) -> Fees {
    match value.get("gasPrice") {
        Some(price) => Fees::Legacy {
            gas_price: amount(price),
        },
        None => Fees::Dynamic {
            max_fee: amount(&value["maxFeePerGas"]),
            tip: amount(&value["maxPriorityFeePerGas"]),
        },
    }
}

#[test]
fn a_replacement_raises_every_fee() {
    let vectors = vectors();
    for case in cases(&vectors, "/fees/checks") {
        let new = fees_of(&case["fees"]);
        match (
            fees::check(&fees_of(&case["old"]), &new),
            &case["answer"]["error"],
        ) {
            (Ok(()), Value::Null) => assert_eq!(fees_of(&case["answer"]["ok"]), new, "{case}"),
            (Err(refused), error) => {
                assert_eq!(refused.message(), text(error, "message"), "{case}");
                let low = error.get("code").is_some_and(|c| c == "INTENT_FEE_TOO_LOW");
                assert_eq!(refused == fees::Refused::TooLow, low, "{case}");
            }
            (Ok(()), error) => panic!("taken, but the reference refuses: {error} {case}"),
        }
    }
}

#[test]
fn what_is_offered_is_taken() {
    let vectors = vectors();
    for case in cases(&vectors, "/fees/offers") {
        let old = fees_of(&case["old"]);
        let quote = (!case["quote"].is_null()).then(|| fees_of(&case["quote"]));
        let offer = fees::offer(&old, quote.as_ref()).unwrap();
        assert_eq!(offer, fees_of(&case["offer"]), "{case}");
        assert_eq!(fees::check(&old, &offer), Ok(()), "{case}");
    }
    // A fee that can't go 10% higher has no replacement.
    let most = Fees::Legacy {
        gas_price: U256::MAX,
    };
    assert_eq!(fees::offer(&most, None), None);
    assert_eq!(fees::check(&most, &most), Err(fees::Refused::TooLow));
}

const REFUSALS: [(RefusalReason, Reason); 12] = [
    (RefusalReason::InsufficientFunds, Reason::InsufficientFunds),
    (RefusalReason::NonceTooLow, Reason::Nonce),
    (RefusalReason::ReplacementUnderpriced, Reason::Fees),
    (RefusalReason::Underpriced, Reason::Fees),
    (RefusalReason::IntrinsicGasTooLow, Reason::Gas),
    (RefusalReason::ExceedsBlockGasLimit, Reason::Gas),
    (RefusalReason::FeeCapBelowBaseFee, Reason::Fees),
    (RefusalReason::TipAboveFeeCap, Reason::Fees),
    (RefusalReason::InvalidSender, Reason::Other),
    (RefusalReason::InvalidChainId, Reason::Other),
    (RefusalReason::OversizedData, Reason::TooLarge),
    (RefusalReason::TransactionTypeNotSupported, Reason::Other),
];

#[test]
fn a_page_hears_the_references_text() {
    let vectors = vectors();
    let mut classes = Vec::new();
    for case in cases(&vectors, "/failures") {
        let message = text(case, "message");
        assert_eq!(failure::page_text(message, false), text(case, "page"));
        assert_eq!(failure::page_text(message, true), text(case, "page_server"));
        if case["class"].as_str() == Some(message) {
            classes.push(message);
        }
    }
    // Every class the reference writes is one of the core's refusals.
    let ours: Vec<&str> = REFUSALS.iter().map(|(r, _)| failure::class(*r)).collect();
    assert_eq!(ours, classes);
    for (refusal, reason) in REFUSALS {
        assert_eq!(Reason::from(refusal), reason, "{refusal:?}");
    }
}

#[test]
fn a_transfer_pays_its_recipient() {
    let vectors = vectors();
    for case in cases(&vectors, "/paid") {
        let to = parse_address(text(case, "to")).unwrap_or_else(|_| {
            // Mixed case that is no checksum.
            parse_address(&text(case, "to").to_lowercase()).unwrap()
        });
        let data = parse_bytes(text(case, "data"), "data").unwrap();
        let paid = paid(&to, &amount(&case["value"]), &data);
        let address = |value: &Value| {
            value
                .as_str()
                .map(|text| parse_address(&text.to_lowercase()).unwrap())
        };
        assert_eq!(paid.token, address(&case["asset"]), "{case}");
        assert_eq!(Some(paid.to), address(&case["to_address"]), "{case}");
        assert_eq!(paid.amount, amount(&case["amount"]), "{case}");
    }
}

fn handoff(value: &Value) -> Option<Handoff<'_>> {
    (!value.is_null()).then(|| Handoff {
        outcome: value["outcome"].as_str().map(|outcome| match outcome {
            "sent" => Outcome::Sent,
            "uncertain" => Outcome::Uncertain,
            "rejected" => Outcome::Rejected,
            "not_sent" => Outcome::NotSent,
            other => panic!("{other}"),
        }),
        class: value["class"].as_str(),
    })
}

fn held(case: &Value) -> Held<'_> {
    let held = &case["held"];
    let before = held["before"].as_array().unwrap();
    let last = handoff(&held["last"]);
    let run: Vec<Handoff> = before.iter().filter_map(handoff).chain(last).collect();
    let handoffs = held["handoffs"].as_u64().unwrap();
    let possibly_sent = held["possibly_sent"].as_bool().unwrap();
    let this_run = before.len() as u64 + u64::from(last.is_some());
    Held {
        last: waiting::telling(&run),
        handoffs,
        possibly_sent,
        earlier_out: before
            .iter()
            .filter_map(handoff)
            .any(|earlier| !matches!(earlier.outcome, Some(Outcome::Rejected | Outcome::NotSent)))
            || (handoffs > this_run && possibly_sent),
        seen: held["seen"].as_str().map(|seen| match seen {
            "included" => Seen::Included,
            "absent" => Seen::Absent,
            "unknown" => Seen::Unknown,
            "unverifiable" => Seen::Unverifiable,
            other => panic!("{other}"),
        }),
        receipt: held["receipt"].as_bool().unwrap(),
        unconfirmed: held["unconfirmed"]["closable"]
            .as_bool()
            .map(|closable| Unconfirmed { closable }),
        voidable: false,
        signable: held["signable"].as_bool().unwrap(),
    }
}

#[test]
fn a_held_payment_stands_as_the_reference_shows_it() {
    let vectors = vectors();
    let (mut deviations, mut refusals) = (0, 0);
    for case in cases(&vectors, "/waiting") {
        let standing = waiting::standing(&held(case));
        if case["deviation"] == "earlier-refusal" {
            refusals += 1;
            // This try never left, and a node refused the one before.
            assert_eq!(case["attention"], "not-sent", "{case}");
            assert_eq!(standing.attention, Attention::Refused, "{case}");
            let fees = case["held"]["before"][0]["class"] == "transaction underpriced";
            assert_eq!((standing.may.replace, standing.gap), (fees, true), "{case}");
            assert!(standing.may.again, "{case}");
            continue;
        }
        if case["deviation"] == "earlier-handoff" {
            deviations += 1;
            // An earlier try may be out: neither refused nor unsent.
            assert_eq!(standing.attention, Attention::Uncertain, "{case}");
            assert!(standing.may.again && standing.may.replace, "{case}");
            assert!(!standing.gap, "{case}");
            continue;
        }
        assert_eq!(
            standing.attention.as_str(),
            text(case, "attention"),
            "{case}"
        );
        assert_eq!(standing.mined, case["mined"], "{case}");
        assert_eq!(standing.gap, case["gap"], "{case}");
        let offered = |action: &str| {
            let actions = case["actions"].as_array().unwrap();
            actions.iter().any(|offered| offered == action)
        };
        assert_eq!(standing.may.again, offered("resend"), "{case}");
        assert_eq!(standing.may.replace, offered("replace"), "{case}");
        assert_eq!(standing.may.close, offered("close"), "{case}");
        assert!(!standing.may.discard, "{case}");
    }
    assert_eq!((deviations, refusals), (10, 2));
}

/// The journal says whether a payment never left, and the list only where
/// nothing else is under way.
#[test]
fn only_what_never_left_can_be_discarded() {
    let vectors = vectors();
    for case in cases(&vectors, "/waiting") {
        let standing = waiting::standing(&Held {
            voidable: true,
            ..held(case)
        });
        assert_eq!(standing.may.discard, standing.may.again, "{case}");
    }
}
