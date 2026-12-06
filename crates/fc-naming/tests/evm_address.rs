//! An ENS name's address on an EVM chain other than 1 (design 0004,
//! Address on any EVM chain): the chain's own record (ENSIP-11), then the
//! default EVM record (ENSIP-19), then the Ethereum address, the first one
//! set. Driven through Myotis, so each read is one record operation whose
//! coin type the test sees. The replay vectors (`deviation-evm-fallback-*`)
//! hold the same rule against the patched reference, through the quorum,
//! Myotis and Direct.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use fc_naming::jsjson::JsValue;
use fc_naming::session::ens::{Answer, Config, Request, Thrown, Verified, VerifiedOp};
use fc_naming::session::exec::Effect;
use fc_naming::session::machine::Machine;
use fc_naming::session::random::Mulberry32;

const GNOSIS: f64 = 100.0;
const CHAIN: u64 = 0x8000_0000 + 100;
const DEFAULT: u64 = 0x8000_0000;
const ETHEREUM: u64 = 60;

fn machine() -> Machine {
    let config = Config {
        rpc: vec!["https://a.rpc.example".into()],
        direct: None,
        order: vec!["myotis".into()],
        prefer_verified: false,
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

fn record(address: Option<&str>) -> JsValue {
    let mut fields = vec![
        ("verified".into(), JsValue::Bool(false)),
        ("blockNumber".into(), JsValue::Null),
    ];
    match address {
        Some(address) => {
            fields.push(("status".into(), JsValue::string("ok")));
            fields.push(("addressHex".into(), JsValue::string(address)));
        }
        None => fields.push(("status".into(), JsValue::string("noRecord"))),
    }
    JsValue::Object(fields)
}

/// Looks `name` up on `chain`, answering each record operation from
/// `records` by its coin type (absent: no record). The coin types asked, in
/// order, and the result.
fn lookup(chain: f64, records: &[(u64, &str)]) -> (Vec<u64>, JsValue) {
    let (asked, outcome) = lookup_outcome(chain, records, &[]);
    (asked, outcome.expect("a result"))
}

/// [`lookup`], where the operations for the coin types in `reverts` prove
/// that revert, and the outcome may be an error.
fn lookup_outcome(
    chain: f64,
    records: &[(u64, &str)],
    reverts: &[(u64, Vec<u8>)],
) -> (Vec<u64>, Result<JsValue, Thrown>) {
    let mut machine = machine();
    let caller = machine.resolve_address("vitalik.eth", chain);
    let mut asked = Vec::new();
    for _ in 0..16 {
        machine.poll();
        for emitted in machine.take_effects() {
            if let Effect::Request {
                id,
                request:
                    Request::Verified(VerifiedOp::MyotisRecord {
                        method, coin_type, ..
                    }),
                ..
            } = emitted.effect
            {
                assert_eq!(method, "addr");
                asked.push(coin_type);
                if let Some((_, data)) = reverts.iter().find(|(coin, _)| *coin == coin_type) {
                    machine.complete(id, Answer::Verified(Verified::Revert(data.clone())));
                    continue;
                }
                let address = records
                    .iter()
                    .find(|(coin, _)| *coin == coin_type)
                    .map(|(_, address)| *address);
                machine.complete(id, Answer::Verified(Verified::Result(record(address))));
            }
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

fn field<'a>(value: &'a JsValue, key: &str) -> Option<&'a str> {
    value.get(key).and_then(JsValue::as_str)
}

const CHAIN_ADDRESS: &str = "0xefefefefefefefefefefefefefefefefefefefef";
const DEFAULT_ADDRESS: &str = "0xcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd";
const ETHEREUM_ADDRESS: &str = "0xabababababababababababababababababababab";

#[test]
fn the_chains_own_record_wins_in_one_read() {
    let (asked, result) = lookup(
        GNOSIS,
        &[
            (CHAIN, CHAIN_ADDRESS),
            (DEFAULT, DEFAULT_ADDRESS),
            (ETHEREUM, ETHEREUM_ADDRESS),
        ],
    );
    assert_eq!(asked, vec![CHAIN]);
    assert_eq!(field(&result, "record"), Some("chain"));
    assert_eq!(
        field(&result, "address"),
        Some("0xeFEfeFEfeFeFEFEFEfefeFeFefEfEfEfeFEFEFEf")
    );
}

#[test]
fn the_default_record_comes_before_the_ethereum_address() {
    let (asked, result) = lookup(
        GNOSIS,
        &[(DEFAULT, DEFAULT_ADDRESS), (ETHEREUM, ETHEREUM_ADDRESS)],
    );
    assert_eq!(asked, vec![CHAIN, DEFAULT]);
    assert_eq!(field(&result, "record"), Some("default"));
    assert_eq!(
        field(&result, "address"),
        Some("0xCdCDCdCdcdcdcdCdcDcDCdcDcDCdCdcdCdcDCDcD")
    );
}

/// The user's report: on Gnosis, a name that sets only its Ethereum
/// address sends there.
#[test]
fn only_the_ethereum_address_set_gives_it() {
    let (asked, result) = lookup(GNOSIS, &[(ETHEREUM, ETHEREUM_ADDRESS)]);
    assert_eq!(asked, vec![CHAIN, DEFAULT, ETHEREUM]);
    assert_eq!(result.get("success"), Some(&JsValue::Bool(true)));
    assert_eq!(field(&result, "record"), Some("ethereum"));
    assert_eq!(
        field(&result, "address"),
        Some("0xABaBaBaBABabABabAbAbABAbABabababaBaBABaB")
    );
    assert_eq!(
        result.get("trust").and_then(|t| field(t, "method")),
        Some("myotis")
    );
}

#[test]
fn nothing_set_is_no_address_after_all_three() {
    let (asked, result) = lookup(GNOSIS, &[]);
    assert_eq!(asked, vec![CHAIN, DEFAULT, ETHEREUM]);
    assert_eq!(field(&result, "reason"), Some("NO_ADDRESS"));
    assert_eq!(result.get("record"), None);
}

/// A record that isn't an address is an error, not a record to skip: the
/// next one isn't read.
#[test]
fn a_record_that_isnt_an_address_stops_the_lookup() {
    let (asked, result) = lookup(GNOSIS, &[(DEFAULT, "0x0102"), (ETHEREUM, ETHEREUM_ADDRESS)]);
    assert_eq!(asked, vec![CHAIN, DEFAULT]);
    assert_eq!(field(&result, "reason"), Some("RESOLUTION_ERROR"));
    assert_eq!(field(&result, "error"), Some("Invalid EVM address record"));
}

/// Chain 1 is unchanged: Ether's record alone, and no `record` member.
#[test]
fn chain_1_reads_the_ethereum_address_alone() {
    let (asked, result) = lookup(
        1.0,
        &[(DEFAULT, DEFAULT_ADDRESS), (ETHEREUM, ETHEREUM_ADDRESS)],
    );
    assert_eq!(asked, vec![ETHEREUM]);
    assert_eq!(result.get("record"), None);
    assert_eq!(
        field(&result, "address"),
        Some("0xABaBaBaBABabABabAbAbABAbABabababaBaBABaB")
    );
    let (asked, result) = lookup(1.0, &[(DEFAULT, DEFAULT_ADDRESS)]);
    assert_eq!(asked, vec![ETHEREUM]);
    assert_eq!(field(&result, "reason"), Some("NO_ADDRESS"));
}

/// The Universal Resolver's revert for a resolver without
/// `addr(bytes32,uint256)`: `ResolverError` with no data.
fn lacks_multicoin() -> Vec<u8> {
    let mut data = vec![0x95, 0xc0, 0xc7, 0x52];
    data.extend_from_slice(&[0; 31]);
    data.push(0x20);
    data.extend_from_slice(&[0; 32]);
    data
}

/// A resolver from before multicoin records: the chain's and the default
/// read revert, which is no record, and the Ethereum address answers.
#[test]
fn a_resolver_without_multicoin_records_gives_the_ethereum_address() {
    let (asked, outcome) = lookup_outcome(
        GNOSIS,
        &[(ETHEREUM, ETHEREUM_ADDRESS)],
        &[(CHAIN, lacks_multicoin()), (DEFAULT, lacks_multicoin())],
    );
    let result = outcome.expect("a result");
    assert_eq!(asked, vec![CHAIN, DEFAULT, ETHEREUM]);
    assert_eq!(field(&result, "record"), Some("ethereum"));
    // Any other revert on the chain's read still ends the lookup there.
    let mut other = lacks_multicoin();
    other[67] = 1;
    let (asked, outcome) =
        lookup_outcome(GNOSIS, &[(ETHEREUM, ETHEREUM_ADDRESS)], &[(CHAIN, other)]);
    assert_eq!(asked, vec![CHAIN]);
    assert!(outcome.is_err(), "{outcome:?}");
    // On the Ethereum read, and on chain 1, the same revert is an error.
    let (asked, outcome) = lookup_outcome(
        GNOSIS,
        &[],
        &[
            (CHAIN, lacks_multicoin()),
            (DEFAULT, lacks_multicoin()),
            (ETHEREUM, lacks_multicoin()),
        ],
    );
    assert_eq!(asked, vec![CHAIN, DEFAULT, ETHEREUM]);
    assert!(outcome.is_err(), "{outcome:?}");
    let (asked, outcome) = lookup_outcome(1.0, &[], &[(ETHEREUM, lacks_multicoin())]);
    assert_eq!(asked, vec![ETHEREUM]);
    assert!(outcome.is_err(), "{outcome:?}");
}
