//! The record drivers: content, address and reverse.

use super::*;

/// `doResolveEnsContent`.
pub(crate) async fn content(
    ctx: &Ctx,
    machine: &crate::session::machine::Shared,
    normalized: &str,
) -> Result<JsValue, Thrown> {
    let node = crate::namehash(normalized).map_err(|e| Thrown::new(e.to_string()))?;
    let call_data = ur::contenthash_call(&node);
    let system = NameSystem::for_name(normalized);
    let id = system.id();
    let resolver = if system.registry().is_some() {
        Resolver::NameNft(system)
    } else {
        Resolver::Ur
    };
    let lookup = Lookup {
        name: normalized,
        call_data: &call_data,
        system: id,
        resolver,
        prefetch: true,
    };
    let consensus = consensus_resolve(ctx, machine, &lookup).await?;
    let trust = consensus.trust().clone();
    let head = |kind: &str| {
        vec![
            ("type", s(kind)),
            ("name", s(normalized)),
            ("system", s(id)),
        ]
    };
    let store = |result: JsValue| cache(ctx, Store::Content, normalized, result);
    match consensus {
        Consensus::Conflict { groups, .. } => {
            let mut fields = head("conflict");
            fields.extend([("trust", trust), ("groups", groups)]);
            Ok(store(obj(fields)))
        }
        Consensus::NotFound { reason, error, .. } => {
            let mut fields = vec![
                ("type", s("not_found")),
                ("reason", s(reason)),
                ("name", s(normalized)),
                ("system", s(id)),
                ("trust", trust),
            ];
            if let Some(error) = &error {
                fields.push(("error", s(&error.display())));
            }
            let out = obj(fields);
            if reason == "NO_CONTENTHASH" && error.is_some() {
                return Ok(out);
            }
            Ok(store(out))
        }
        Consensus::Data { resolved, .. } => {
            let unsupported = |bytes: &[u8], trust: JsValue| {
                obj(vec![
                    ("type", s("unsupported")),
                    ("reason", s("UNSUPPORTED_CONTENTHASH_FORMAT")),
                    ("name", s(normalized)),
                    ("system", s(id)),
                    (
                        "contentHash",
                        s(&ctx.bounds().shorten_hex(&rpc::hex(bytes))),
                    ),
                    ("trust", trust),
                ])
            };
            let inner = match crate::abi::decode(&[Kind::Bytes], &resolved)
                .ok()
                .and_then(|f| f.into_iter().next())
            {
                Some(Ok(Value::Bytes(bytes))) => bytes,
                _ => return Ok(store(unsupported(&resolved, trust))),
            };
            if inner.is_empty() {
                return Ok(store(obj(vec![
                    ("type", s("not_found")),
                    ("reason", s("EMPTY_CONTENTHASH")),
                    ("name", s(normalized)),
                    ("system", s(id)),
                    ("trust", trust),
                ])));
            }
            match crate::parse_contenthash(&inner) {
                None => Ok(store(unsupported(&inner, trust))),
                Some(content) => {
                    let mut fields = head("ok");
                    fields.extend([
                        ("codec", s(content.codec)),
                        ("protocol", s(content.protocol)),
                        ("uri", s(&content.uri())),
                        ("decoded", s(&content.decoded)),
                        ("trust", trust),
                    ]);
                    Ok(store(obj(fields)))
                }
            }
        }
    }
}

/// `ensCoinType`: `Err` is today's thrown "Invalid ENS destination chain ID".
pub(crate) fn coin_type(chain_id: f64) -> Result<u64, Thrown> {
    const MAX_SAFE: f64 = 9_007_199_254_740_991.0;
    if !(chain_id.fract() == 0.0 && chain_id.abs() <= MAX_SAFE)
        || chain_id < 1.0
        || chain_id >= 2_147_483_648.0
    {
        return Err(Thrown::new("Invalid ENS destination chain ID"));
    }
    #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
    let chain = chain_id as u64;
    Ok(if chain == 1 { 60 } else { chain + 0x8000_0000 })
}

pub(crate) fn no_address(normalized: &str) -> Vec<(&'static str, JsValue)> {
    vec![
        ("success", JsValue::Bool(false)),
        ("name", s(normalized)),
        ("reason", s("NO_ADDRESS")),
        (
            "error",
            s(&format!("No address record set for {normalized}")),
        ),
    ]
}

/// `doResolveEnsAddress`.
pub(crate) async fn address(
    ctx: &Ctx,
    machine: &crate::session::machine::Shared,
    normalized: &str,
    chain_id: u64,
) -> Result<JsValue, Thrown> {
    let result = address_lookup(ctx, machine, normalized, chain_id).await?;
    Ok(cache(
        ctx,
        Store::Address,
        &chain_key(normalized, chain_id),
        result,
    ))
}

/// [`address`]'s answer, uncached: what a reverse's forward check on chain
/// X asks (design 0004, Reverse on any EVM chain).
pub(crate) async fn address_lookup(
    ctx: &Ctx,
    machine: &crate::session::machine::Shared,
    normalized: &str,
    chain_id: u64,
) -> Result<JsValue, Thrown> {
    let node = crate::namehash(normalized).map_err(|e| Thrown::new(e.to_string()))?;
    let system = NameSystem::for_name(normalized);
    let id = system.id();
    if chain_id != 1 && system.registry().is_some() {
        return Ok(obj(vec![
            ("success", JsValue::Bool(false)),
            ("name", s(normalized)),
            ("system", s(id)),
            ("reason", s("CHAIN_UNSUPPORTED")),
            (
                "error",
                s(&format!(
                    "{} names resolve on Ethereum mainnet only — {normalized} has no address record for this network",
                    label(system)
                )),
            ),
        ]));
    }
    // Chain 1 reads Ether's record alone, as today. Any other EVM chain
    // reads, in order, its own record (ENSIP-11), the default EVM record
    // (ENSIP-19) and Ether's, and takes the first one set (design 0004,
    // Address on any EVM chain).
    let reads: Vec<(Option<&str>, Vec<u8>, bool)> = if chain_id == 1 {
        vec![(None, ur::addr_call(&node), false)]
    } else {
        #[allow(clippy::cast_precision_loss)]
        let coin = coin_type(chain_id as f64)?;
        vec![
            (Some("chain"), ur::addr_multicoin_call(&node, coin), true),
            (
                Some("default"),
                ur::addr_multicoin_call(&node, crate::DEFAULT_EVM_COIN_TYPE),
                true,
            ),
            (Some("ethereum"), ur::addr_call(&node), false),
        ]
    };
    let resolver = if system.registry().is_some() {
        Resolver::NameNft(system)
    } else {
        Resolver::Ur
    };
    let failure = |reason: &str, error: Option<String>, trust: JsValue| {
        let mut fields = vec![
            ("success", JsValue::Bool(false)),
            ("name", s(normalized)),
            ("system", s(id)),
            ("reason", s(reason)),
        ];
        fields.push(("error", error.map_or(JsValue::Null, |e| s(&e))));
        fields.push(("trust", trust));
        obj(fields)
    };
    // The trust of every read so far: an answer rests on the empty reads
    // before it too.
    let mut trusts: Vec<JsValue> = Vec::with_capacity(reads.len());
    for (record, call_data, multicoin) in &reads {
        let lookup = Lookup {
            name: normalized,
            call_data,
            system: id,
            resolver,
            prefetch: false,
        };
        let consensus = consensus_resolve(ctx, machine, &lookup).await?;
        let trust = consensus.trust().clone();
        trusts.push(trust.clone());
        let resolved = match consensus {
            Consensus::Conflict { groups, .. } => {
                return Ok(obj(vec![
                    ("success", JsValue::Bool(false)),
                    ("name", s(normalized)),
                    ("system", s(id)),
                    ("reason", s("CONFLICT")),
                    ("trust", trust),
                    ("groups", groups),
                ]));
            }
            // A resolver from before multicoin records has neither the
            // chain's record nor the default one: the next read. Only when
            // every endpoint behind the negative says so; any other revert
            // among them is an error, whichever finished first.
            Consensus::NotFound {
                reason: "NO_CONTENTHASH",
                errors,
                ..
            } if *multicoin
                && !errors.is_empty()
                && errors
                    .iter()
                    .all(|error| error.as_ref().is_some_and(lacks_multicoin)) =>
            {
                continue;
            }
            Consensus::NotFound {
                reason: "NO_CONTENTHASH",
                error,
                ..
            } => {
                return Ok(failure(
                    "RESOLUTION_ERROR",
                    error.map(|e| e.display()),
                    trust,
                ));
            }
            // A name with no resolver has no record of any kind.
            Consensus::NotFound {
                reason: "NO_RESOLVER",
                ..
            } => break,
            Consensus::NotFound { .. } => continue,
            Consensus::Data { resolved, .. } => resolved,
        };
        if resolved.is_empty() {
            continue;
        }
        let kind = if *multicoin {
            Kind::Bytes
        } else {
            Kind::Address
        };
        let decoded = crate::abi::decode(&[kind], &resolved)
            .ok()
            .and_then(|f| f.into_iter().next());
        let address: Option<[u8; 20]> = match decoded {
            Some(Ok(Value::Address(address))) => Some(address),
            Some(Ok(Value::Bytes(bytes))) if bytes.is_empty() => Some([0; 20]),
            Some(Ok(Value::Bytes(bytes))) => <[u8; 20]>::try_from(bytes.as_slice()).ok(),
            _ => None,
        };
        let Some(address) = address else {
            return Ok(failure(
                "RESOLUTION_ERROR",
                Some("Invalid EVM address record".into()),
                trust,
            ));
        };
        // The zero address is no record, as empty bytes are: Myotis
        // reports both as `noRecord`.
        if address == [0; 20] {
            continue;
        }
        let mut fields = vec![
            ("success", JsValue::Bool(true)),
            ("name", s(normalized)),
            ("system", s(id)),
            ("address", s(&checksum(&address))),
        ];
        if let Some(record) = record {
            fields.push(("record", s(record)));
        }
        fields.push(("trust", weakest_trust(&trusts)));
        return Ok(obj(fields));
    }
    let mut fields = no_address(normalized);
    fields.extend([("system", s(id)), ("trust", weakest_trust(&trusts))]);
    Ok(obj(fields))
}

/// Whether a read failed only because the resolver has no
/// `addr(bytes32,uint256)` ([`ur::lacks_multicoin`], on the revert data
/// ethers extracts).
fn lacks_multicoin(error: &CallError) -> bool {
    matches!(
        error,
        CallError::Rpc(RpcError::CallException { data: Some(data), .. }) if ur::lacks_multicoin(data)
    )
}

/// The trust of an answer that rests on several reads (design 0004,
/// Address on any EVM chain): the last read's, unless an earlier one has a
/// lower level (`unverified` below `user-configured` below `verified`);
/// then the first read with the lowest level. An address taken from the
/// Ethereum record is only as sure as the reads that found the chain's own
/// record and the default one empty.
pub(crate) fn weakest_trust(trusts: &[JsValue]) -> JsValue {
    let rank = |trust: &JsValue| match trust.get("level").and_then(JsValue::as_str) {
        Some("verified") => 2,
        Some("user-configured") => 1,
        _ => 0,
    };
    let Some(mut weakest) = trusts.last() else {
        return JsValue::Null;
    };
    for trust in trusts {
        if rank(trust) < rank(weakest) {
            weakest = trust;
        }
    }
    weakest.clone()
}

/// EIP-55, as ethers' `getAddress` writes it.
pub(crate) fn checksum(address: &[u8; 20]) -> String {
    use sha3::{Digest, Keccak256};
    let lower: String = address.iter().map(|b| format!("{b:02x}")).collect();
    let hash = Keccak256::digest(lower.as_bytes());
    let mut out = String::from("0x");
    for (i, c) in lower.chars().enumerate() {
        let nibble = (hash[i / 2] >> (if i % 2 == 0 { 4 } else { 0 })) & 0x0f;
        out.push(if c.is_ascii_alphabetic() && nibble >= 8 {
            c.to_ascii_uppercase()
        } else {
            c
        });
    }
    out
}

pub(crate) fn no_reverse(address: &str, trust: Option<JsValue>) -> JsValue {
    let mut fields = vec![
        ("success", JsValue::Bool(false)),
        ("address", s(address)),
        ("reason", s("NO_REVERSE")),
        ("error", s(&format!("No primary name set for {address}"))),
    ];
    if let Some(trust) = trust {
        fields.push(("trust", trust));
    }
    obj(fields)
}

/// An address's ENS primary name, as a reverse result: the name only when
/// it is its own ENSIP-15 normalization. A name that isn't (`vitaIik.eth`,
/// with a capital I, renders like `vitalik.eth`) can still pass the forward
/// check, which hashes it as written, so it is UNVERIFIED with its claim
/// instead (deviation `reverse-normalized`, #75), and says why:
/// `unverifiedCause: "unnormalized"`, last, as freedom-browser's resolver
/// sets it (#756), so the wallet doesn't warn that the name fails to
/// resolve back, which it usually doesn't. WNS and GNS claims are
/// normalized before their forward check already.
pub(crate) fn ens_primary_name(address: &str, name: &str, trust: JsValue) -> JsValue {
    if is_normalized(name) {
        obj(vec![
            ("success", JsValue::Bool(true)),
            ("address", s(address)),
            ("name", s(name)),
            ("system", s("ens")),
            ("trust", trust),
        ])
    } else {
        let mut fields = unverified_reverse_fields(
            address,
            NameSystem::Ens,
            Some(name),
            Some(format!(
                "Reverse record for {address} claims a name that isn't normalized"
            )),
            Some(trust),
        );
        fields.push(("unverifiedCause", s("unnormalized")));
        obj(fields)
    }
}

/// Whether a name is its own ENSIP-15 normalization (deviation
/// `reverse-normalized`).
fn is_normalized(name: &str) -> bool {
    crate::normalize_ens(name).is_ok_and(|normalized| normalized == name)
}

pub(crate) fn unverified_reverse(
    address: &str,
    system: NameSystem,
    claimed: Option<&str>,
    detail: Option<String>,
    trust: Option<JsValue>,
) -> JsValue {
    obj(unverified_reverse_fields(
        address, system, claimed, detail, trust,
    ))
}

/// `unverifiedReverseResult`'s fields, in its order.
fn unverified_reverse_fields(
    address: &str,
    system: NameSystem,
    claimed: Option<&str>,
    detail: Option<String>,
    trust: Option<JsValue>,
) -> Vec<(&'static str, JsValue)> {
    let mut fields = vec![
        ("success", JsValue::Bool(false)),
        ("address", s(address)),
        ("system", s(system.id())),
        ("reason", s("UNVERIFIED")),
        (
            "claimedName",
            claimed.filter(|c| !c.is_empty()).map_or(JsValue::Null, s),
        ),
        (
            "error",
            s(&detail.unwrap_or_else(|| {
                format!("Reverse record for {address} does not forward-verify")
            })),
        ),
    ];
    if let Some(trust) = trust {
        fields.push(("trust", trust));
    }
    fields
}

pub(crate) fn reverse_conflict(
    address: &str,
    system: NameSystem,
    groups: JsValue,
    trust: JsValue,
) -> JsValue {
    obj(vec![
        ("success", JsValue::Bool(false)),
        ("address", s(address)),
        ("system", s(system.id())),
        ("reason", s("CONFLICT")),
        (
            "error",
            s(&format!(
                "Providers disagreed about the reverse record for {address}"
            )),
        ),
        ("trust", trust),
        ("groups", groups),
    ])
}

/// `resolveEnsReverseWithMethod`: `Ok(None)` when unavailable, as Colibri
/// always is (main's #1076).
pub(crate) async fn ens_reverse_with(
    ctx: &Ctx,
    machine: &crate::session::machine::Shared,
    method: &str,
    address: &str,
    coin_type: u64,
) -> Result<Option<JsValue>, Thrown> {
    let lookup = Lookup {
        name: address,
        call_data: &[],
        system: "ens",
        resolver: Resolver::UrReverse { coin_type },
        prefetch: false,
    };
    let Some(outcome) = with_method(ctx, machine, method, &lookup).await? else {
        return Ok(None);
    };
    Ok(Some(match outcome {
        Consensus::Conflict { groups, trust } => {
            reverse_conflict(address, NameSystem::Ens, groups, trust)
        }
        Consensus::NotFound { trust, .. } => no_reverse(address, Some(trust)),
        Consensus::Data { resolved, trust } => {
            let decoded = crate::abi::decode(&[Kind::Uint256, Kind::String], &resolved).ok();
            let (status, detail) = match decoded.as_deref() {
                Some([Ok(Value::Uint256(word)), Ok(Value::String(detail))]) => {
                    (word[31], detail.clone())
                }
                _ => (0, String::new()),
            };
            match status {
                1 => ens_primary_name(address, &detail, trust),
                2 => unverified_reverse(address, NameSystem::Ens, Some(&detail), None, Some(trust)),
                3 => obj(vec![
                    ("success", JsValue::Bool(false)),
                    ("address", s(address)),
                    ("system", s("ens")),
                    ("reason", s("RESOLUTION_ERROR")),
                    // The identity agreed on; the display text is its class.
                    ("error", s(&display_of(&detail))),
                    ("trust", trust),
                ]),
                _ => no_reverse(address, Some(trust)),
            }
        }
    }))
}

/// The display text for an agreement identity (ethers' composed message):
/// its class's short message, sanitized (design 0004, Errors).
pub(crate) fn display_of(identity: &str) -> String {
    crate::ethers::sanitize(crate::ethers::short_of(identity))
}

/// `resolveContractBackedReverseWithMethod`.
pub(crate) async fn contract_backed_reverse(
    ctx: &Ctx,
    machine: &crate::session::machine::Shared,
    method: &str,
    address: &str,
    ens: JsValue,
) -> Result<Option<JsValue>, Thrown> {
    if ens.get("reason") != Some(&s("NO_REVERSE")) {
        return Ok(Some(ens));
    }
    let Some(bytes) = rpc::hex_string(address).and_then(|b| <[u8; 20]>::try_from(b).ok()) else {
        return Ok(Some(ens));
    };
    let mut first_unverified: Option<JsValue> = None;
    let mut last_trust = ens.get("trust").cloned();
    for system in [NameSystem::Wns, NameSystem::Gns] {
        let call = ur::reverse_resolve_call(&bytes);
        let synthetic = format!(
            "reverse.{}",
            if system == NameSystem::Wns {
                "wei"
            } else {
                "gwei"
            }
        );
        let lookup = Lookup {
            name: &synthetic,
            call_data: &call,
            system: system.id(),
            resolver: Resolver::NameNftReverse(system),
            prefetch: false,
        };
        let Some(outcome) = with_method(ctx, machine, method, &lookup).await? else {
            return Ok(None);
        };
        last_trust = Some(outcome.trust().clone());
        let (resolved, reverse_trust) = match outcome {
            Consensus::Conflict { groups, trust } => {
                return Ok(Some(reverse_conflict(address, system, groups, trust)));
            }
            Consensus::NotFound { .. } => continue,
            Consensus::Data { resolved, trust } => (resolved, trust),
        };
        let claimed = match crate::abi::decode(&[Kind::String], &resolved)
            .ok()
            .and_then(|f| f.into_iter().next())
        {
            Some(Ok(Value::String(claimed))) => claimed,
            _ => {
                return Err(Thrown::new(format!(
                    "invalid {} reverse response",
                    label(system)
                )));
            }
        };
        if claimed.is_empty() {
            continue;
        }
        if NameSystem::for_name(&claimed) != system {
            first_unverified.get_or_insert_with(|| {
                unverified_reverse(
                    address,
                    system,
                    Some(&claimed),
                    Some(format!(
                        "Reverse record for {address} claims a non-{} name",
                        label(system)
                    )),
                    Some(reverse_trust.clone()),
                )
            });
            continue;
        }
        let mut forward_trust = None;
        if let Ok(normalized) = fast_normalize(crate::js_trim(&claimed))
            && let Ok(node) = crate::namehash(&normalized)
        {
            let forward_call = ur::addr_call(&node);
            let forward = Lookup {
                name: &normalized,
                call_data: &forward_call,
                system: system.id(),
                resolver: Resolver::NameNft(system),
                prefetch: false,
            };
            if let Ok(Some(outcome)) = with_method(ctx, machine, method, &forward).await {
                forward_trust = Some(outcome.trust().clone());
                if let Consensus::Data { resolved, trust } = outcome
                    && let Some(Ok(Value::Address(found))) =
                        crate::abi::decode(&[Kind::Address], &resolved)
                            .ok()
                            .and_then(|f| f.into_iter().next())
                    && rpc::hex(&found) == address
                {
                    return Ok(Some(obj(vec![
                        ("success", JsValue::Bool(true)),
                        ("address", s(address)),
                        ("name", s(&normalized)),
                        ("system", s(system.id())),
                        ("trust", trust),
                    ])));
                }
            }
        }
        first_unverified.get_or_insert_with(|| {
            unverified_reverse(
                address,
                system,
                Some(&claimed),
                None,
                Some(forward_trust.unwrap_or(reverse_trust)),
            )
        });
    }
    Ok(Some(
        first_unverified.unwrap_or_else(|| no_reverse(address, last_trust)),
    ))
}

/// `doResolveEnsReverse`.
pub(crate) async fn reverse(
    ctx: &Ctx,
    machine: &crate::session::machine::Shared,
    address: &str,
    chain_id: u64,
) -> Result<JsValue, Thrown> {
    #[allow(clippy::cast_precision_loss)]
    let coin = coin_type(chain_id as f64)?;
    let result = if chain_id == 1 {
        reverse_read(ctx, machine, address, coin, true).await?
    } else {
        evm_reverse(ctx, machine, address, chain_id).await?
    };
    Ok(cache(
        ctx,
        Store::Reverse,
        &chain_key(address, chain_id),
        result,
    ))
}

/// One reverse through the method order, uncached: chain 1's whole lookup,
/// or one of chain X's reverses. `name_nft`: after an empty ENS reverse,
/// try WNS and GNS (chain 1 only).
async fn reverse_read(
    ctx: &Ctx,
    machine: &crate::session::machine::Shared,
    address: &str,
    coin: u64,
    name_nft: bool,
) -> Result<JsValue, Thrown> {
    let (order, prefer_verified) = {
        let state = ctx.state.borrow();
        (state.config.order.clone(), state.config.prefer_verified)
    };
    let mut provisional: Option<JsValue> = None;
    let mut last_error: Option<Thrown> = None;
    for method in &order {
        let attempt = async {
            if method == "myotis" {
                return myotis_reverse(ctx, address, coin, name_nft).await;
            }
            let Some(ens) = ens_reverse_with(ctx, machine, method, address, coin).await? else {
                return Ok(None);
            };
            if !name_nft {
                return Ok(Some(ens));
            }
            contract_backed_reverse(ctx, machine, method, address, ens).await
        };
        let result = match attempt.await {
            Ok(Some(result)) => result,
            Ok(None) => continue,
            Err(error) if error.lifecycle => return Err(error),
            Err(error) => {
                last_error = Some(error.after(last_error));
                continue;
            }
        };
        let level = result
            .get("trust")
            .and_then(|t| t.get("level"))
            .and_then(JsValue::as_str);
        let provisional_result =
            level == Some("unverified") || result.get("reason") == Some(&s("UNVERIFIED"));
        if prefer_verified && provisional_result {
            if provisional.is_none() {
                provisional = Some(result);
            }
            continue;
        }
        return Ok(result);
    }
    if let Some(result) = provisional {
        return Ok(result);
    }
    Err(last_error.unwrap_or_else(|| {
        Thrown::new(format!(
            "No enabled name-resolution method could reverse-resolve {address}"
        ))
    }))
}

/// The zero address, as the machine normalizes it.
const ZERO_ADDRESS: &str = "0x0000000000000000000000000000000000000000";

/// An address's primary name on an EVM chain other than 1 (design 0004,
/// Reverse on any EVM chain): the first of the chain's own reverse, the
/// default reverse (ENSIP-19) and the Ethereum reverse that names someone,
/// shown only if the address lookup for the chain gives this address.
async fn evm_reverse(
    ctx: &Ctx,
    machine: &crate::session::machine::Shared,
    address: &str,
    chain_id: u64,
) -> Result<JsValue, Thrown> {
    #[allow(clippy::cast_precision_loss)]
    let coin = coin_type(chain_id as f64)?;
    let reads = [
        ("chain", coin),
        ("default", crate::DEFAULT_EVM_COIN_TYPE),
        ("ethereum", crate::ETH_COIN_TYPE),
    ];
    // The trust of every read so far, the forward check counting as one:
    // an answer rests on the empty reverses before it too.
    let mut trusts: Vec<JsValue> = Vec::with_capacity(reads.len() + 1);
    let named = |name: &str, record: &str, trusts: &[JsValue]| {
        obj(vec![
            ("success", JsValue::Bool(true)),
            ("address", s(address)),
            ("name", s(name)),
            ("system", s("ens")),
            ("record", s(record)),
            ("trust", weakest_trust(trusts)),
        ])
    };
    for (record, coin) in reads {
        let result = reverse_read(ctx, machine, address, coin, false).await?;
        trusts.push(result.get("trust").cloned().unwrap_or(JsValue::Null));
        let text = |key: &str| result.get(key).and_then(JsValue::as_str);
        let claim = match text("reason") {
            // No name: the next reverse.
            Some("NO_REVERSE") => continue,
            // A name the chain's reverse verified: the Universal Resolver
            // found its chain record equal to this address, which is what
            // the address lookup on chain X takes first. Not for the zero
            // address, which that lookup counts as no record (#643 round
            // 1), nor for a WNS or GNS name, which it gives no address off
            // chain 1: those are checked as any other claim.
            _ if result.get("success") == Some(&JsValue::Bool(true)) => {
                let name = text("name").unwrap_or_default().to_owned();
                if record == "chain"
                    && address != ZERO_ADDRESS
                    && NameSystem::for_name(&name) == NameSystem::Ens
                {
                    return Ok(named(&name, record, &trusts));
                }
                name
            }
            // A claim the Universal Resolver checked with this reverse's
            // coin type and found mismatched: the address lookup decides.
            Some("UNVERIFIED") if result.get("unverifiedCause").is_none() => {
                match text("claimedName") {
                    Some(claim) if !claim.is_empty() => claim.to_owned(),
                    _ => return Ok(with_trust(result, weakest_trust(&trusts))),
                }
            }
            Some("UNVERIFIED") => return Ok(with_trust(result, weakest_trust(&trusts))),
            // A conflict or an error stops, with its own read's trust.
            _ => return Ok(result),
        };
        if !is_normalized(&claim) {
            let mut fields = unverified_reverse_fields(
                address,
                NameSystem::Ens,
                Some(&claim),
                Some(format!(
                    "Reverse record for {address} claims a name that isn't normalized"
                )),
                Some(weakest_trust(&trusts)),
            );
            fields.push(("unverifiedCause", s("unnormalized")));
            return Ok(obj(fields));
        }
        // A WNS or GNS name resolves on mainnet only: never chain X's.
        if NameSystem::for_name(&claim).registry().is_none() {
            let forward = address_lookup(ctx, machine, &claim, chain_id).await?;
            trusts.push(forward.get("trust").cloned().unwrap_or(JsValue::Null));
            if forward.get("success") == Some(&JsValue::Bool(true))
                && forward
                    .get("address")
                    .and_then(JsValue::as_str)
                    .is_some_and(|found| found.to_lowercase() == address)
            {
                return Ok(named(&claim, record, &trusts));
            }
        }
        return Ok(unverified_reverse(
            address,
            NameSystem::Ens,
            Some(&claim),
            None,
            Some(weakest_trust(&trusts)),
        ));
    }
    Ok(no_reverse(address, Some(weakest_trust(&trusts))))
}

/// `result` with its `trust` replaced, in its place.
fn with_trust(mut result: JsValue, trust: JsValue) -> JsValue {
    if let JsValue::Object(members) = &mut result {
        match members.iter_mut().find(|(key, _)| key == "trust") {
            Some(member) => member.1 = trust,
            None => members.push(("trust".into(), trust)),
        }
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Only a name that is its own normalization is shown (#75).
    #[test]
    fn a_primary_name_must_be_normalized() {
        let address = "0xabababababababababababababababababababab";
        let shown = |name: &str| {
            let result = ens_primary_name(address, name, JsValue::Null);
            (
                result.get("success") == Some(&JsValue::Bool(true)),
                result
                    .get("reason")
                    .and_then(JsValue::as_str)
                    .map(str::to_owned),
            )
        };
        assert_eq!(shown("vitalik.eth"), (true, None));
        assert_eq!(shown("ünïcödé.eth"), (true, None));
        for lookalike in [
            "vitaIik.eth",
            "Vitalik.eth",
            " vitalik.eth",
            "vitalik.eth\u{200b}",
            "",
        ] {
            assert_eq!(
                shown(lookalike),
                (false, Some("UNVERIFIED".into())),
                "{lookalike:?}"
            );
        }
        let claimed = ens_primary_name(address, "vitaIik.eth", JsValue::Null);
        assert_eq!(
            claimed.get("claimedName").and_then(JsValue::as_str),
            Some("vitaIik.eth")
        );
    }
}
