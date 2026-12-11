//! An address's primary name on an EVM chain other than 1 (design 0004,
//! Reverse on any EVM chain): the chain's own reverse, then the default
//! reverse (ENSIP-19), then the Ethereum reverse, the first that names
//! someone; a claim is shown only if the address lookup for the chain
//! gives this address. Driven through Myotis, so each reverse and each
//! forward read is one record operation whose method and coin type the
//! test sees. The replay vectors (`deviation-evm-reverse-*`) hold the same
//! rule against the patched reference, through the quorum, Myotis and
//! Direct.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use fc_naming::abi::{self, Token};
use fc_naming::jsjson::JsValue;
use fc_naming::session::ens::{Answer, Config, Request, Thrown, Verified, VerifiedOp};
use fc_naming::session::exec::Effect;
use fc_naming::session::machine::Machine;
use fc_naming::session::random::Mulberry32;

const GNOSIS: f64 = 100.0;
const CHAIN: u64 = 0x8000_0000 + 100;
const DEFAULT: u64 = 0x8000_0000;
const ETHEREUM: u64 = 60;

/// The address looked up, as the machine normalizes it.
const ACCOUNT: &str = "0xabababababababababababababababababababab";
const OTHER: &str = "0xcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd";

fn machine() -> Machine {
    let config = Config {
        rpc: vec!["https://a.rpc.example".into()],
        direct: None,
        order: vec!["myotis".into()],
        prefer_verified: false,
        providers: Default::default(),
        quorum: JsValue::Null,
        myotis_enabled: true,
        prover: None,
        tezos: Vec::new(),
        bounds: fc_naming::session::bounds::Bounds::default(),
    };
    let mut machine = Machine::new(0, config, Box::new(Mulberry32::new(7)));
    machine.availability(true);
    machine
}

/// What a world says to one operation.
#[derive(Clone)]
enum Says {
    /// A reverse record operation that finds this name (`ok`), or an
    /// address record operation that finds this address.
    Found(&'static str),
    /// `ReverseAddressMismatch(name, 0x)`, the proven revert.
    Mismatch(&'static str),
    /// A failed operation.
    Fails,
}

/// One operation the machine asked: `reverse`, `addr` or `call` (a NameNFT
/// contract call), and its coin type (0 for a call).
type Asked = (&'static str, u64);

fn record(status: &str, member: Option<(&str, &str)>, block: f64) -> JsValue {
    let mut fields = vec![
        ("verified".into(), JsValue::Bool(false)),
        ("blockNumber".into(), JsValue::Number(block)),
        ("status".into(), JsValue::string(status)),
    ];
    if let Some((key, value)) = member {
        fields.push((key.into(), JsValue::string(value)));
    }
    JsValue::Object(fields)
}

fn mismatch(name: &str) -> Vec<u8> {
    let mut data = vec![0xef, 0x9c, 0x03, 0xce];
    data.extend(abi::encode(&[
        Token::Dynamic(name.as_bytes()),
        Token::Dynamic(&[]),
    ]));
    data
}

/// Answers `machine`'s operations from `reverses` and `forwards` (by coin
/// type; absent: no record) until `caller` is answered. Each answer's
/// `blockNumber` counts the operations so far, so a result's trust names
/// the read it came from. NameNFT calls get an empty string.
fn drive(
    machine: &mut Machine,
    caller: u64,
    reverses: &[(u64, Says)],
    forwards: &[(u64, Says)],
) -> (Vec<Asked>, Result<JsValue, Thrown>) {
    let mut asked = Vec::new();
    for _ in 0..32 {
        machine.poll();
        for emitted in machine.take_effects() {
            let Effect::Request {
                id,
                request: Request::Verified(op),
                ..
            } = emitted.effect
            else {
                continue;
            };
            #[allow(clippy::cast_precision_loss)]
            let block = asked.len() as f64 + 1.0;
            let answer = match op {
                VerifiedOp::MyotisRecord {
                    method, coin_type, ..
                } => {
                    let table = if method == "reverse" {
                        asked.push(("reverse", coin_type));
                        reverses
                    } else {
                        asked.push(("addr", coin_type));
                        forwards
                    };
                    let key = if method == "reverse" {
                        "name"
                    } else {
                        "addressHex"
                    };
                    match table.iter().find(|(coin, _)| *coin == coin_type) {
                        Some((_, Says::Found(value))) => {
                            Verified::Result(record("ok", Some((key, value)), block))
                        }
                        Some((_, Says::Mismatch(name))) => Verified::Revert(mismatch(name)),
                        Some((_, Says::Fails)) => Verified::Failure("unavailable".into()),
                        None => Verified::Result(record("noRecord", None, block)),
                    }
                }
                VerifiedOp::MyotisCall { .. } => {
                    asked.push(("call", 0));
                    let empty = abi::encode(&[Token::Dynamic(&[])]);
                    Verified::Result(JsValue::Object(vec![
                        (
                            "resultHex".into(),
                            JsValue::string(format!("0x{}", hex::encode(empty))),
                        ),
                        ("optimisticBlockNumber".into(), JsValue::Number(block)),
                    ]))
                }
            };
            machine.complete(id, Answer::Verified(answer));
        }
        machine.poll();
        if let Some(reply) = machine
            .take_replies()
            .into_iter()
            .find(|r| r.caller == caller)
        {
            return (asked, reply.outcome);
        }
    }
    panic!("no reply; asked {asked:?}");
}

/// Looks `ACCOUNT`'s primary name up on `chain`.
fn lookup(
    chain: f64,
    reverses: &[(u64, Says)],
    forwards: &[(u64, Says)],
) -> (Vec<Asked>, Result<JsValue, Thrown>) {
    lookup_of(ACCOUNT, chain, reverses, forwards)
}

/// Looks `address`'s primary name up on `chain`.
fn lookup_of(
    address: &str,
    chain: f64,
    reverses: &[(u64, Says)],
    forwards: &[(u64, Says)],
) -> (Vec<Asked>, Result<JsValue, Thrown>) {
    let mut machine = machine();
    let caller = machine.resolve_reverse(address, chain);
    drive(&mut machine, caller, reverses, forwards)
}

fn settled(outcome: Result<JsValue, Thrown>) -> JsValue {
    outcome.expect("a result")
}

fn field<'a>(value: &'a JsValue, key: &str) -> Option<&'a str> {
    value.get(key).and_then(JsValue::as_str)
}

/// The block of the read whose trust a result carries.
fn trust_block(value: &JsValue) -> Option<f64> {
    match value.get("trust").and_then(|t| t.get("block")) {
        Some(JsValue::Number(block)) => Some(*block),
        _ => None,
    }
}

fn reverse(coin: u64) -> Asked {
    ("reverse", coin)
}

fn addr(coin: u64) -> Asked {
    ("addr", coin)
}

/// The claimed name sets only its Ethereum address, to `ACCOUNT`.
const FORWARD_ETHEREUM: &[(u64, Says)] = &[(ETHEREUM, Says::Found(ACCOUNT))];

/// The user's case: a primary name set on mainnet alone, whose name sets
/// only its Ethereum address. Three reverses, then the three address
/// records of the address lookup on Gnosis.
#[test]
fn a_mainnet_primary_name_resolves_back_on_another_chain() {
    let (asked, outcome) = lookup(
        GNOSIS,
        &[(ETHEREUM, Says::Found("vitalik.eth"))],
        FORWARD_ETHEREUM,
    );
    assert_eq!(
        asked,
        vec![
            reverse(CHAIN),
            reverse(DEFAULT),
            reverse(ETHEREUM),
            addr(CHAIN),
            addr(DEFAULT),
            addr(ETHEREUM),
        ]
    );
    let result = settled(outcome);
    assert_eq!(result.get("success"), Some(&JsValue::Bool(true)));
    assert_eq!(field(&result, "name"), Some("vitalik.eth"));
    assert_eq!(field(&result, "address"), Some(ACCOUNT));
    assert_eq!(field(&result, "record"), Some("ethereum"));
    // The last read's trust (every read is verified): the forward check's.
    assert_eq!(trust_block(&result), Some(6.0));
    let keys: Vec<&str> = match &result {
        JsValue::Object(members) => members.iter().map(|(k, _)| k.as_str()).collect(),
        _ => Vec::new(),
    };
    assert_eq!(
        keys,
        vec!["success", "address", "name", "system", "record", "trust"]
    );
}

/// A name the chain's own reverse verified is shown at once: the Universal
/// Resolver checked its chain record, which the address lookup takes first.
#[test]
fn the_chains_own_reverse_is_shown_in_one_read() {
    let (asked, outcome) = lookup(
        GNOSIS,
        &[
            (CHAIN, Says::Found("vitalik.eth")),
            (DEFAULT, Says::Found("other.eth")),
            (ETHEREUM, Says::Found("other.eth")),
        ],
        &[],
    );
    assert_eq!(asked, vec![reverse(CHAIN)]);
    let result = settled(outcome);
    assert_eq!(field(&result, "name"), Some("vitalik.eth"));
    assert_eq!(field(&result, "record"), Some("chain"));
    assert_eq!(trust_block(&result), Some(1.0));
}

/// The default reverse's name, whose chain record is empty and whose
/// default record is this address.
#[test]
fn the_default_reverse_is_checked_by_the_address_lookup() {
    let (asked, outcome) = lookup(
        GNOSIS,
        &[
            (DEFAULT, Says::Found("vitalik.eth")),
            (ETHEREUM, Says::Found("other.eth")),
        ],
        &[
            (DEFAULT, Says::Found(ACCOUNT)),
            (ETHEREUM, Says::Found(OTHER)),
        ],
    );
    assert_eq!(
        asked,
        vec![reverse(CHAIN), reverse(DEFAULT), addr(CHAIN), addr(DEFAULT)]
    );
    let result = settled(outcome);
    assert_eq!(field(&result, "record"), Some("default"));
    assert_eq!(trust_block(&result), Some(4.0));
}

/// Mainnet's name sets another address for Gnosis, where a send to it goes:
/// it isn't this address's name there.
#[test]
fn a_name_that_resolves_elsewhere_on_the_chain_is_unverified() {
    let (asked, outcome) = lookup(
        GNOSIS,
        &[(ETHEREUM, Says::Found("vitalik.eth"))],
        &[
            (CHAIN, Says::Found(OTHER)),
            (ETHEREUM, Says::Found(ACCOUNT)),
        ],
    );
    assert_eq!(
        asked,
        vec![
            reverse(CHAIN),
            reverse(DEFAULT),
            reverse(ETHEREUM),
            addr(CHAIN)
        ]
    );
    let result = settled(outcome);
    assert_eq!(field(&result, "reason"), Some("UNVERIFIED"));
    assert_eq!(field(&result, "claimedName"), Some("vitalik.eth"));
    assert_eq!(
        field(&result, "error"),
        Some(
            "Reverse record for 0xabababababababababababababababababababab does not forward-verify"
        )
    );
    assert_eq!(result.get("record"), None);
}

/// A claim that fails its check stops the lookup: the chain's reverse
/// names someone whose chain record is another address, and the default
/// and Ethereum reverses, which name someone else, aren't read.
#[test]
fn a_claim_that_fails_stops_the_lookup() {
    let reverses = [
        (CHAIN, Says::Mismatch("vitalik.eth")),
        (DEFAULT, Says::Found("other.eth")),
        (ETHEREUM, Says::Found("other.eth")),
    ];
    let (asked, outcome) = lookup(GNOSIS, &reverses, &[(CHAIN, Says::Found(OTHER))]);
    assert_eq!(asked, vec![reverse(CHAIN), addr(CHAIN)]);
    let result = settled(outcome);
    assert_eq!(field(&result, "reason"), Some("UNVERIFIED"));
    assert_eq!(field(&result, "claimedName"), Some("vitalik.eth"));
    // The default reverse's claim stops it too.
    let reverses = [
        (DEFAULT, Says::Mismatch("vitalik.eth")),
        (ETHEREUM, Says::Found("other.eth")),
    ];
    let (asked, outcome) = lookup(GNOSIS, &reverses, &[]);
    assert_eq!(
        asked,
        vec![
            reverse(CHAIN),
            reverse(DEFAULT),
            addr(CHAIN),
            addr(DEFAULT),
            addr(ETHEREUM)
        ]
    );
    assert_eq!(field(&settled(outcome), "reason"), Some("UNVERIFIED"));
}

/// The chain's reverse claims a name whose chain record is empty, so the
/// Universal Resolver reports a mismatch; the address lookup gives this
/// address through the Ethereum record, so the name is shown.
#[test]
fn a_mismatched_claim_that_resolves_back_is_shown() {
    let (asked, outcome) = lookup(
        GNOSIS,
        &[(CHAIN, Says::Mismatch("vitalik.eth"))],
        FORWARD_ETHEREUM,
    );
    assert_eq!(
        asked,
        vec![reverse(CHAIN), addr(CHAIN), addr(DEFAULT), addr(ETHEREUM)]
    );
    let result = settled(outcome);
    assert_eq!(field(&result, "name"), Some("vitalik.eth"));
    assert_eq!(field(&result, "record"), Some("chain"));
}

/// No name anywhere: NO_REVERSE after three reverses, and the Ethereum
/// reverse calls no WNS or GNS contract off chain 1.
#[test]
fn nothing_set_is_no_reverse_after_three_reverses() {
    let (asked, outcome) = lookup(GNOSIS, &[], &[]);
    assert_eq!(
        asked,
        vec![reverse(CHAIN), reverse(DEFAULT), reverse(ETHEREUM)]
    );
    let result = settled(outcome);
    assert_eq!(field(&result, "reason"), Some("NO_REVERSE"));
    assert_eq!(trust_block(&result), Some(3.0));
}

/// Chain 1 is unchanged: one reverse, then WNS and GNS, and no `record`.
#[test]
fn chain_1_is_unchanged() {
    let (asked, outcome) = lookup(1.0, &[], &[]);
    assert_eq!(asked, vec![reverse(ETHEREUM), ("call", 0), ("call", 0)]);
    assert_eq!(field(&settled(outcome), "reason"), Some("NO_REVERSE"));
    let (asked, outcome) = lookup(1.0, &[(ETHEREUM, Says::Found("vitalik.eth"))], &[]);
    assert_eq!(asked, vec![reverse(ETHEREUM)]);
    let result = settled(outcome);
    assert_eq!(field(&result, "name"), Some("vitalik.eth"));
    assert_eq!(result.get("record"), None);
    // A mismatch stays UNVERIFIED, with no forward read.
    let (asked, outcome) = lookup(1.0, &[(ETHEREUM, Says::Mismatch("vitalik.eth"))], &[]);
    assert_eq!(asked, vec![reverse(ETHEREUM)]);
    assert_eq!(field(&settled(outcome), "reason"), Some("UNVERIFIED"));
}

/// An unnormalized claim, and a WNS one, are UNVERIFIED without a forward
/// read, and stop the lookup.
#[test]
fn unnormalized_and_namenft_claims_make_no_forward_read() {
    let reverses = [
        (DEFAULT, Says::Mismatch("vitaIik.eth")),
        (ETHEREUM, Says::Found("vitalik.eth")),
    ];
    let (asked, outcome) = lookup(GNOSIS, &reverses, FORWARD_ETHEREUM);
    assert_eq!(asked, vec![reverse(CHAIN), reverse(DEFAULT)]);
    let result = settled(outcome);
    assert_eq!(field(&result, "claimedName"), Some("vitaIik.eth"));
    assert_eq!(field(&result, "unverifiedCause"), Some("unnormalized"));
    // A name the default reverse verified is checked the same way.
    let reverses = [
        (DEFAULT, Says::Found("vitaIik.eth")),
        (ETHEREUM, Says::Found("vitalik.eth")),
    ];
    let (asked, outcome) = lookup(GNOSIS, &reverses, FORWARD_ETHEREUM);
    assert_eq!(asked, vec![reverse(CHAIN), reverse(DEFAULT)]);
    assert_eq!(
        field(&settled(outcome), "unverifiedCause"),
        Some("unnormalized")
    );
    let (asked, outcome) = lookup(GNOSIS, &[(DEFAULT, Says::Mismatch("alice.wei"))], &[]);
    assert_eq!(asked, vec![reverse(CHAIN), reverse(DEFAULT)]);
    let result = settled(outcome);
    assert_eq!(field(&result, "reason"), Some("UNVERIFIED"));
    assert_eq!(field(&result, "claimedName"), Some("alice.wei"));
    assert_eq!(result.get("unverifiedCause"), None);
}

/// A failed read ends the lookup, a reverse or a forward one alike, and
/// nothing is cached: the next lookup reads again.
#[test]
fn a_failed_read_ends_the_lookup_uncached() {
    let (asked, outcome) = lookup(GNOSIS, &[(DEFAULT, Says::Fails)], &[]);
    assert_eq!(asked, vec![reverse(CHAIN), reverse(DEFAULT)]);
    assert!(outcome.is_err(), "{outcome:?}");
    let mut machine = machine();
    let reverses = [(ETHEREUM, Says::Found("vitalik.eth"))];
    let caller = machine.resolve_reverse(ACCOUNT, GNOSIS);
    let (asked, outcome) = drive(&mut machine, caller, &reverses, &[(DEFAULT, Says::Fails)]);
    assert_eq!(asked.len(), 5);
    assert!(outcome.is_err(), "{outcome:?}");
    let caller = machine.resolve_reverse(ACCOUNT, GNOSIS);
    let (asked, outcome) = drive(&mut machine, caller, &reverses, FORWARD_ETHEREUM);
    assert_eq!(asked.len(), 6);
    assert_eq!(field(&settled(outcome), "record"), Some("ethereum"));
}

/// Each chain keeps its own cache entry: Gnosis answers again from its own,
/// with no operation, and chain 1 reads its own.
#[test]
fn each_chain_keeps_its_own_cache_entry() {
    let mut machine = machine();
    let reverses = [(ETHEREUM, Says::Found("vitalik.eth"))];
    let caller = machine.resolve_reverse(ACCOUNT, GNOSIS);
    let (asked, first) = drive(&mut machine, caller, &reverses, FORWARD_ETHEREUM);
    assert_eq!(asked.len(), 6);
    let caller = machine.resolve_reverse(ACCOUNT, 1.0);
    let (asked, mainnet) = drive(&mut machine, caller, &reverses, FORWARD_ETHEREUM);
    assert_eq!(asked, vec![reverse(ETHEREUM)]);
    assert_eq!(settled(mainnet).get("record"), None);
    let caller = machine.resolve_reverse(ACCOUNT, GNOSIS);
    let (asked, again) = drive(&mut machine, caller, &reverses, FORWARD_ETHEREUM);
    assert!(asked.is_empty(), "{asked:?}");
    assert_eq!(settled(again), settled(first));
    // The forward check cached no address: the name's own lookup on Gnosis
    // reads again.
    let caller = machine.resolve_address("vitalik.eth", GNOSIS);
    let (asked, address) = drive(&mut machine, caller, &[], FORWARD_ETHEREUM);
    assert_eq!(asked, vec![addr(CHAIN), addr(DEFAULT), addr(ETHEREUM)]);
    assert_eq!(field(&settled(address), "record"), Some("ethereum"));
}

const ZERO: &str = "0x0000000000000000000000000000000000000000";

/// The zero address (#643 round 1): the chain's reverse names someone whose
/// chain record is an explicit zero, which the Universal Resolver verifies.
/// The address lookup counts a zero record as none, so it never gives the
/// zero address: the name is checked like any claim, and is UNVERIFIED.
/// Chain 1 keeps the reference's answer.
#[test]
fn the_zero_address_has_no_shortcut() {
    let (asked, outcome) = lookup_of(
        ZERO,
        GNOSIS,
        &[(CHAIN, Says::Found("vitalik.eth"))],
        &[(CHAIN, Says::Found(ZERO)), (ETHEREUM, Says::Found(ZERO))],
    );
    assert_eq!(
        asked,
        vec![reverse(CHAIN), addr(CHAIN), addr(DEFAULT), addr(ETHEREUM)]
    );
    let result = settled(outcome);
    assert_eq!(field(&result, "reason"), Some("UNVERIFIED"));
    assert_eq!(field(&result, "claimedName"), Some("vitalik.eth"));
    let (asked, outcome) = lookup_of(ZERO, 1.0, &[(ETHEREUM, Says::Found("vitalik.eth"))], &[]);
    assert_eq!(asked, vec![reverse(ETHEREUM)]);
    assert_eq!(field(&settled(outcome), "name"), Some("vitalik.eth"));
}

/// A WNS name the chain's reverse verified: the address lookup gives a
/// NameNFT name no address off chain 1, so it is UNVERIFIED, with no
/// forward read.
#[test]
fn a_namenft_name_has_no_shortcut() {
    let (asked, outcome) = lookup(
        GNOSIS,
        &[
            (CHAIN, Says::Found("alice.wei")),
            (DEFAULT, Says::Found("vitalik.eth")),
        ],
        FORWARD_ETHEREUM,
    );
    assert_eq!(asked, vec![reverse(CHAIN)]);
    let result = settled(outcome);
    assert_eq!(field(&result, "reason"), Some("UNVERIFIED"));
    assert_eq!(field(&result, "claimedName"), Some("alice.wei"));
}
