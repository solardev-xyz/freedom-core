//! Verified methods: ENS lookups and NameNFT calls over Myotis' proven calls
//! (design 0004, Verified operations). Main proves one call at a time; the
//! Universal Resolver, CCIP-Read and what the answers mean are the quorum
//! legs' own code (`leg.rs`). Colibri runs none (main's #1076): Colibri
//! 3.0.3 runs a lookup's `eth_call` on contract code from a public RPC,
//! unchecked against the proven code hash, so its answer can't be verified.

use super::*;

pub(crate) async fn verified(ctx: &Ctx, op: VerifiedOp) -> Verified {
    match ctx.rt.request(Request::Verified(op)).await {
        Answer::Verified(outcome) => outcome,
        _ => Verified::Failure("error".into()),
    }
}

/// One proven call of a lookup that began in `epoch`: its result, or the
/// revert it proves, as a leg's call has them. An availability change
/// before or while it runs fails it, and the lookup with it.
pub(crate) async fn myotis_raw_call(
    ctx: &Ctx,
    epoch: u64,
    to: [u8; 20],
    data: &[u8],
) -> Result<JsValue, CallError> {
    let changed = || CallError::Verifier("lifecycle".into());
    if myotis_epoch(ctx) != (true, epoch) {
        return Err(changed());
    }
    let op = VerifiedOp::MyotisCall {
        to,
        data: data.to_vec(),
    };
    let outcome = verified(ctx, op).await;
    if myotis_epoch(ctx) != (true, epoch) {
        return Err(changed());
    }
    match outcome {
        Verified::Result(result) => result
            .get("resultHex")
            .cloned()
            .ok_or_else(|| CallError::Verifier("error".into())),
        Verified::Revert(data) => Err(CallError::Rpc(RpcError::CallException {
            data: Some(data),
            node: None,
        })),
        Verified::Failure(class) => Err(CallError::Verifier(class)),
    }
}

/// `buildMyotisTrust`. Every call runs at the optimistic head, so no answer
/// is finalized. A lookup through the Universal Resolver names no block:
/// each of its calls ran at the head of its own moment.
pub(crate) fn myotis_trust(block: JsValue, system: &str) -> JsValue {
    let p2p = JsValue::Array(vec![s("myotis-p2p")]);
    obj(vec![
        ("level", s("verified")),
        ("system", s(system)),
        ("method", s("myotis")),
        ("finality", s("optimistic")),
        (
            "proof",
            s("P2P light client (optimistic beacon root — attested, not finalized)"),
        ),
        ("block", block),
        ("agreed", p2p.clone()),
        ("dissented", JsValue::Array(Vec::new())),
        ("queried", p2p),
        (
            "quorum",
            obj(vec![
                ("k", JsValue::Number(1.0)),
                ("m", JsValue::Number(1.0)),
                ("achieved", JsValue::Bool(true)),
            ]),
        ),
    ])
}

/// A lookup's failure as its method's error: ethers' own message for a name
/// `dnsEncode(name, 255)` refuses, which the reference keeps, a revert that
/// Myotis proves, and for anything else the verifier's class.
fn lookup_error(error: &CallError) -> Thrown {
    match error {
        CallError::Invalid(message) if message.starts_with("label ") => {
            Thrown::new(message.clone())
        }
        CallError::Verifier(_) => Thrown::new(error.short_message()),
        CallError::Rpc(RpcError::CallException {
            data: Some(revert), ..
        }) => verifier_error(&Verified::Revert(revert.clone())),
        _ => Thrown::new("verified call failed: error"),
    }
}

/// A verifier's thrown error, by its outcome.
pub(crate) fn verifier_error(outcome: &Verified) -> Thrown {
    match outcome {
        Verified::Failure(class) => Thrown::new(format!("verified call failed: {class}")),
        Verified::Revert(_) => Thrown::new("execution reverted"),
        Verified::Result(_) => Thrown::new("unexpected verified answer"),
    }
}

pub(crate) fn myotis_epoch(ctx: &Ctx) -> (bool, u64) {
    let state = ctx.state.borrow();
    (state.myotis_ready, state.myotis_epoch)
}

/// Runs one of a lookup's Myotis reads in what is left of the time Myotis
/// may take in the lookup (`myotis_timeout_ms`). Once that is gone, each
/// further read fails at once, and the order goes on. A read without a limit
/// counts too: main can set one before the next.
async fn in_time<T>(ctx: &Ctx, read: impl Future<Output = Result<T, Thrown>>) -> Result<T, Thrown> {
    let limit = ctx.state.borrow().config.myotis_timeout_ms;
    let session = ctx.session.get();
    let spent = ctx.myotis_spent.borrow().get(&session).copied();
    let started = ctx.rt.now();
    let outcome = match limit.map(|limit| limit.saturating_sub(spent.unwrap_or(0))) {
        None => Some(read.await),
        Some(0) => None,
        Some(left) => match race(read, ctx.rt.sleep(left)).await {
            Either::Left(outcome) => Some(outcome),
            Either::Right(()) => None,
        },
    };
    let took = ctx.rt.now().saturating_sub(started);
    *ctx.myotis_spent.borrow_mut().entry(session).or_default() += took;
    outcome.unwrap_or_else(|| Err(verifier_error(&Verified::Failure("timeout".into()))))
}

/// `tryMyotisPath` behind `resolveWithMethod('myotis')`: `Ok(None)` when
/// Myotis is disabled or not ready.
pub(crate) async fn myotis(ctx: &Ctx, lookup: &Lookup<'_>) -> Result<Option<Consensus>, Thrown> {
    if !ctx.state.borrow().config.myotis_enabled {
        return Ok(None);
    }
    let (ready, epoch) = myotis_epoch(ctx);
    if !ready {
        return Ok(None);
    }
    let system = NameSystem::for_name(lookup.name);
    let read = async {
        Ok(match lookup.resolver {
            Resolver::NameNft(system) | Resolver::NameNftReverse(system) => {
                myotis_contract(ctx, lookup.call_data, system)
                    .await?
                    .map(|(data, trust)| Consensus::Data {
                        resolved: data,
                        trust,
                    })
            }
            Resolver::Ur => myotis_ens(ctx, epoch, lookup, system).await?,
            Resolver::UrReverse { .. } => None,
        })
    };
    let result = in_time(ctx, read).await?;
    if myotis_epoch(ctx) != (true, epoch) {
        return Err(Thrown::lifecycle(
            "Myotis availability changed during verified read",
        ));
    }
    Ok(result)
}

/// `tryMyotisContractPath`: the raw result and its trust.
pub(crate) async fn myotis_contract(
    ctx: &Ctx,
    call_data: &[u8],
    system: NameSystem,
) -> Result<Option<(Vec<u8>, JsValue)>, Thrown> {
    let Some(to) = system.registry() else {
        return Ok(None);
    };
    let outcome = verified(
        ctx,
        VerifiedOp::MyotisCall {
            to,
            data: call_data.to_vec(),
        },
    )
    .await;
    let Verified::Result(result) = &outcome else {
        return Err(verifier_error(&outcome));
    };
    let data = result
        .get("resultHex")
        .and_then(JsValue::as_str)
        .and_then(rpc::hex_string)
        .ok_or_else(|| Thrown::new("Myotis contract call unavailable"))?;
    let block = result
        .get("optimisticBlockNumber")
        .cloned()
        .unwrap_or(JsValue::Null);
    Ok(Some((data, myotis_trust(block, system.id()))))
}

/// `tryMyotisEnsPath`: `Ok(None)` for a selector outside content and
/// address.
pub(crate) async fn myotis_ens(
    ctx: &Ctx,
    epoch: u64,
    lookup: &Lookup<'_>,
    system: NameSystem,
) -> Result<Option<Consensus>, Thrown> {
    let selector = lookup.call_data.get(..4).unwrap_or(&[]);
    let content = selector == ur::CONTENTHASH;
    let multicoin = selector == ur::ADDR_MULTICOIN;
    if !content && !multicoin && selector != ur::ADDR {
        return Ok(None);
    }
    let trust = myotis_trust(JsValue::Null, system.id());
    // What the callers decode: bytes, or an address in its word.
    let data = |value: &[u8]| {
        let resolved = if content || multicoin {
            crate::abi::encode(&[crate::abi::Token::Dynamic(value)])
        } else {
            let address = <[u8; 20]>::try_from(value).unwrap_or_default();
            crate::abi::encode(&[crate::abi::Token::Word(crate::abi::word_from_address(
                &address,
            ))])
        };
        Consensus::Data {
            resolved,
            trust: trust.clone(),
        }
    };
    let mut source = Source::Myotis(epoch);
    let used_gateway = RefCell::new(false);
    let resolved = match ur_resolve(
        ctx,
        &mut source,
        lookup.name,
        lookup.call_data,
        &used_gateway,
    )
    .await
    {
        Ok(resolved) => resolved,
        // A name with no resolver has no record of any kind. An address
        // lookup stops at once on that, as on the quorum's NO_RESOLVER
        // (design 0004, Address on any EVM chain); content reads it as no
        // record, as the reference does through Myotis.
        Err(error) if error.resolver_not_found() => {
            return Ok(Some(if content {
                data(&[])
            } else {
                Consensus::NotFound {
                    reason: "NO_RESOLVER",
                    error: None,
                    errors: vec![None],
                    trust,
                }
            }));
        }
        // A resolver from before multicoin records: the chain's or the
        // default record is no record, as the quorum reads it (design 0004,
        // Address on any EVM chain).
        Err(CallError::Rpc(RpcError::CallException {
            data: Some(revert), ..
        })) if multicoin && ur::lacks_multicoin(&revert) => return Ok(Some(data(&[]))),
        Err(error) => return Err(lookup_error(&error)),
    };
    let kind = if content || multicoin {
        Kind::Bytes
    } else {
        Kind::Address
    };
    let value = match ur::decode_result(&[kind], &resolved)
        .ok()
        .and_then(|fields| fields.into_iter().next())
    {
        Some(Ok(Value::Bytes(value))) => value,
        Some(Ok(Value::Address(value))) => value.to_vec(),
        _ => return Err(Thrown::new("verified call failed: error")),
    };
    // Empty bytes and the zero address are no record.
    Ok(Some(data(if value == [0; 20] { &[] } else { &value })))
}

/// `tryMyotisReverse` (`readMyotisReverse` inside the epoch guard).
pub(crate) async fn myotis_reverse(
    ctx: &Ctx,
    address: &str,
    coin_type: u64,
    name_nft: bool,
) -> Result<Option<JsValue>, Thrown> {
    if !ctx.state.borrow().config.myotis_enabled {
        return Ok(None);
    }
    let (ready, epoch) = myotis_epoch(ctx);
    if !ready {
        return Ok(None);
    }
    let read = read_myotis_reverse(ctx, epoch, address, coin_type, name_nft);
    let result = in_time(ctx, read).await?;
    if myotis_epoch(ctx) != (true, epoch) {
        return Err(Thrown::lifecycle(
            "Myotis availability changed during verified reverse read",
        ));
    }
    Ok(Some(result))
}

/// `readMyotisReverse`. `name_nft`: after an empty ENS reverse for coin
/// type 60, try WNS and GNS (chain 1 only: off chain 1 the Ethereum reverse
/// asks ENS alone, design 0004, Reverse on any EVM chain).
pub(crate) async fn read_myotis_reverse(
    ctx: &Ctx,
    epoch: u64,
    address: &str,
    coin_type: u64,
    name_nft: bool,
) -> Result<JsValue, Thrown> {
    let Some(bytes) = rpc::hex_string(address).and_then(|b| <[u8; 20]>::try_from(b).ok()) else {
        return Err(Thrown::new("verified call failed: invalid_argument"));
    };
    let ens_trust = myotis_trust(JsValue::Null, "ens");
    let mut source = Source::Myotis(epoch);
    let used_gateway = RefCell::new(false);
    match ur_reverse(ctx, &mut source, &bytes, coin_type, &used_gateway).await {
        Ok(Some(name)) if !name.is_empty() => {
            return Ok(ens_primary_name(address, &name, ens_trust));
        }
        Ok(Some(_)) => {}
        Ok(None) => return Err(Thrown::new("verified call failed: error")),
        Err(failure) if failure.error.resolver_not_found() => {}
        Err(failure) if failure.error.reverse_mismatch() => {
            let claimed = failure.error.mismatched_name();
            return Ok(unverified_reverse(
                address,
                NameSystem::Ens,
                claimed.as_deref(),
                None,
                Some(ens_trust),
            ));
        }
        Err(failure) => return Err(lookup_error(&failure.error)),
    }
    if coin_type != 60 || !name_nft {
        return Ok(no_reverse(address, Some(ens_trust)));
    }
    let mut first_unverified: Option<JsValue> = None;
    let mut last_trust = ens_trust;
    for system in [NameSystem::Wns, NameSystem::Gns] {
        let Some((resolved, reverse_trust)) =
            myotis_contract(ctx, &ur::reverse_resolve_call(&bytes), system).await?
        else {
            continue;
        };
        last_trust = reverse_trust.clone();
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
            && let Ok(Some((data, trust))) =
                myotis_contract(ctx, &ur::addr_call(&node), system).await
        {
            forward_trust = Some(trust.clone());
            if let Some(Ok(Value::Address(found))) = crate::abi::decode(&[Kind::Address], &data)
                .ok()
                .and_then(|f| f.into_iter().next())
                && rpc::hex(&found) == address
            {
                return Ok(obj(vec![
                    ("success", JsValue::Bool(true)),
                    ("address", s(address)),
                    ("name", s(&normalized)),
                    ("system", s(system.id())),
                    ("trust", trust),
                ]));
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
    Ok(first_unverified.unwrap_or_else(|| no_reverse(address, Some(last_trust))))
}
