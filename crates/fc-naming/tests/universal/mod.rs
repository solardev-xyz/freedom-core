//! The Universal Resolver as a test plays it behind Myotis' proven calls:
//! what a call asks, and the answers it can give. The replay vectors hold
//! real calls and answers; this is for the tests that script their own.
//! Used by fc-naming's tests and by freedom-cored's.

#![allow(
    dead_code,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::missing_panics_doc
)]

use fc_naming::abi::{self, Kind, Token, Value};
use fc_naming::ur;

/// What a call asks of the contract it goes to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Asked {
    /// `resolve(name, addr(node, coin type))`, or `addr(node)` for 60.
    Addr(String, u64),
    /// `resolve(name, contenthash(node))`.
    Contenthash(String),
    /// `reverse(address, coin type)`.
    Reverse([u8; 20], u64),
    /// Not to the Universal Resolver: a NameNFT contract's.
    NameNft,
}

fn coin_type(word: &[u8]) -> u64 {
    assert_eq!(word[..24], [0; 24], "a coin type over 64 bits");
    u64::from_be_bytes(word[24..32].try_into().unwrap())
}

/// `vitalik.eth` from its DNS form.
fn dotted(mut dns: &[u8]) -> String {
    let mut labels = Vec::new();
    while dns[0] != 0 {
        let (label, rest) = dns[1..].split_at(usize::from(dns[0]));
        labels.push(String::from_utf8(label.to_vec()).unwrap());
        dns = rest;
    }
    labels.join(".")
}

pub fn asked(to: &[u8; 20], data: &[u8]) -> Asked {
    if *to != ur::UNIVERSAL_RESOLVER {
        return Asked::NameNft;
    }
    let selector: [u8; 4] = data[..4].try_into().unwrap();
    if selector == ur::REVERSE {
        let fields = abi::decode(&[Kind::Bytes, Kind::Uint256], &data[4..]).unwrap();
        let [Ok(Value::Bytes(address)), Ok(Value::Uint256(coin))] = fields.as_slice() else {
            panic!("not a reverse call: {fields:?}");
        };
        return Asked::Reverse(address.as_slice().try_into().unwrap(), coin_type(coin));
    }
    assert_eq!(selector, ur::RESOLVE, "an unknown call");
    let fields = abi::decode(&[Kind::Bytes, Kind::Bytes], &data[4..]).unwrap();
    let [Ok(Value::Bytes(name)), Ok(Value::Bytes(call))] = fields.as_slice() else {
        panic!("not a resolve call: {fields:?}");
    };
    let name = dotted(name);
    let node = fc_naming::namehash(&name).unwrap();
    assert_eq!(call[4..36], node, "another name's node");
    match <[u8; 4]>::try_from(&call[..4]).unwrap() {
        ur::ADDR => Asked::Addr(name, 60),
        ur::ADDR_MULTICOIN => Asked::Addr(name, coin_type(&call[36..68])),
        ur::CONTENTHASH => Asked::Contenthash(name),
        other => panic!("an unknown record: {other:02x?}"),
    }
}

/// `resolve`'s answer: what the resolver returned, and its address.
fn resolved(returned: &[u8]) -> Vec<u8> {
    let resolver = abi::word_from_address(&[0x22; 20]);
    abi::encode(&[Token::Dynamic(returned), Token::Word(resolver)])
}

/// The answer to a [`Asked::Addr`] for `coin`: `address`, or no record where
/// it is empty.
pub fn address_record(coin: u64, address: &[u8]) -> Vec<u8> {
    if coin == 60 {
        let address = <[u8; 20]>::try_from(address).unwrap_or_default();
        return resolved(&abi::encode(&[Token::Word(abi::word_from_address(
            &address,
        ))]));
    }
    resolved(&abi::encode(&[Token::Dynamic(address)]))
}

/// The answer to a [`Asked::Contenthash`].
pub fn contenthash_record(contenthash: &[u8]) -> Vec<u8> {
    resolved(&abi::encode(&[Token::Dynamic(contenthash)]))
}

/// The answer to a [`Asked::Reverse`]: a primary name the resolver checked,
/// or none where it is empty.
pub fn primary_name(name: &str) -> Vec<u8> {
    let resolver = Token::Word(abi::word_from_address(&[0x22; 20]));
    let reverse = Token::Word(abi::word_from_address(&[0x33; 20]));
    abi::encode(&[Token::Dynamic(name.as_bytes()), resolver, reverse])
}

/// The revert for a name with no resolver.
pub fn no_resolver(name: &str) -> Vec<u8> {
    let dns = fc_naming::dns_encode(name, 255).unwrap();
    [
        ur::RESOLVER_NOT_FOUND.to_vec(),
        abi::encode(&[Token::Dynamic(&dns)]),
    ]
    .concat()
}

/// The revert for a primary name that names another address.
pub fn mismatch(name: &str) -> Vec<u8> {
    [
        ur::REVERSE_ADDRESS_MISMATCH.to_vec(),
        abi::encode(&[Token::Dynamic(name.as_bytes()), Token::Dynamic(&[])]),
    ]
    .concat()
}

/// The Universal Resolver's `OffchainLookup` for one gateway, its callback
/// `callback(response, extra)`.
pub fn offchain_lookup(url: &str, callback: [u8; 4], extra: &[u8]) -> Vec<u8> {
    offchain_lookup_urls(&[url], callback, extra)
}

/// [`offchain_lookup`] for gateways tried in turn.
pub fn offchain_lookup_urls(list: &[&str], callback: [u8; 4], extra: &[u8]) -> Vec<u8> {
    // The URLs as a `string[]`'s contents: its length, then the strings as
    // a tuple of them.
    let mut urls = abi::word_from_usize(list.len()).to_vec();
    let strings: Vec<Token> = list
        .iter()
        .map(|url| Token::Dynamic(url.as_bytes()))
        .collect();
    urls.extend(abi::encode(&strings));
    let mut selector = [0; 32];
    selector[..4].copy_from_slice(&callback);
    // sender, urls, callData, callbackFunction, extraData
    let heads = 5 * 32;
    let tails = [urls, dynamic(&[0x01]), dynamic(extra)];
    let at =
        |n: usize| abi::word_from_usize(heads + tails[..n].iter().map(Vec::len).sum::<usize>());
    [
        ur::OFFCHAIN_LOOKUP.to_vec(),
        abi::word_from_address(&ur::UNIVERSAL_RESOLVER).to_vec(),
        at(0).to_vec(),
        at(1).to_vec(),
        selector.to_vec(),
        at(2).to_vec(),
        tails.concat(),
    ]
    .concat()
}

/// `bytes` as ABI data: its length, then itself in whole words.
fn dynamic(bytes: &[u8]) -> Vec<u8> {
    abi::encode(&[Token::Dynamic(bytes)])[32..].to_vec()
}
