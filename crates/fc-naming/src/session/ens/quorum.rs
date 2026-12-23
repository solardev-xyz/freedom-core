//! Waves, `resolveViaQuorum`, the single source, `direct` and the method
//! order.

use super::*;

#[derive(Debug, Clone, PartialEq)]
pub(crate) enum WaveOutcome {
    AgreedData {
        bytes: Vec<u8>,
        endpoints: Vec<Endpoint>,
    },
    AgreedNotFound {
        reason: &'static str,
        endpoints: Vec<Endpoint>,
    },
    AllSettled,
}

pub(crate) struct Wave {
    outcome: WaveOutcome,
    results: Vec<(Endpoint, Leg)>,
    queried: Vec<Endpoint>,
    m: f64,
    /// The prefetch an `agreed_data` wave started, until the quorum keeps
    /// it (or drops it, which cancels it).
    prefetch: Option<crate::session::exec::Io<Request, Answer>>,
}

/// What a lookup asks every method for.
#[derive(Clone, Copy)]
pub(crate) struct Lookup<'a> {
    pub(crate) name: &'a str,
    pub(crate) call_data: &'a [u8],
    pub(crate) system: &'a str,
    pub(crate) resolver: Resolver,
    /// Content lookups prefetch the first answer.
    pub(crate) prefetch: bool,
}

/// `runConsensusWave`: legs at once; the first M-sized bucket ends it.
pub(crate) async fn run_wave(
    ctx: &Ctx,
    machine: &crate::session::machine::Shared,
    endpoints: &[Endpoint],
    lookup: &Lookup<'_>,
    block: &str,
    timeout: f64,
    m: f64,
) -> Wave {
    let mut legs: Vec<Option<Pin<Box<dyn Future<Output = Leg> + '_>>>> = endpoints
        .iter()
        .map(|endpoint| {
            Some(Box::pin(run_leg(ctx, endpoint, lookup, block, timeout))
                as Pin<Box<dyn Future<Output = Leg>>>)
        })
        .collect();
    let mut results: Vec<(Endpoint, Leg)> = Vec::new();
    let mut by_data: Vec<(Vec<u8>, Vec<Endpoint>)> = Vec::new();
    let mut by_negative: Vec<(&'static str, Vec<Endpoint>)> = Vec::new();
    let mut prefetch = None;
    let mut first_data = false;

    let outcome = std::future::poll_fn(|cx| {
        for (i, leg) in legs.iter_mut().enumerate() {
            let Some(running) = leg else { continue };
            let Poll::Ready(result) = running.as_mut().poll(cx) else {
                continue;
            };
            *leg = None;
            let endpoint = endpoints[i].clone();
            match &result {
                Leg::Data { resolved } => {
                    if !first_data && lookup.prefetch {
                        first_data = true;
                        prefetch = machine.start_prefetch(resolved);
                    }
                    match by_data.iter_mut().find(|(bytes, _)| bytes == resolved) {
                        Some((_, members)) => members.push(endpoint.clone()),
                        None => by_data.push((resolved.clone(), vec![endpoint.clone()])),
                    }
                }
                Leg::NotFound { reason, .. } => {
                    match by_negative.iter_mut().find(|(r, _)| r == reason) {
                        Some((_, members)) => members.push(endpoint.clone()),
                        None => by_negative.push((reason, vec![endpoint.clone()])),
                    }
                }
                Leg::Error(_) => {}
            }
            results.push((endpoint, result));
            // `checkEarly`: data buckets first, then negative ones.
            if let Some((bytes, members)) = by_data
                .iter()
                .find(|(_, members)| js::reaches(members.len(), m))
            {
                return Poll::Ready(WaveOutcome::AgreedData {
                    bytes: bytes.clone(),
                    endpoints: members.clone(),
                });
            }
            if let Some((reason, members)) = by_negative
                .iter()
                .find(|(_, members)| js::reaches(members.len(), m))
            {
                return Poll::Ready(WaveOutcome::AgreedNotFound {
                    reason,
                    endpoints: members.clone(),
                });
            }
        }
        if legs.iter().all(Option::is_none) {
            Poll::Ready(WaveOutcome::AllSettled)
        } else {
            Poll::Pending
        }
    })
    .await;
    // Unfinished legs are dropped here, which cancels them.
    drop(legs);
    // Any other outcome cancels the prefetch by dropping it. After
    // `agreed_data` the quorum keeps it, with no await in between, unless
    // the answer it adopts isn't this wave's data (deviation
    // `cross-wave-agreement`).
    let prefetch = prefetch.filter(|_| matches!(outcome, WaveOutcome::AgreedData { .. }));
    Wave {
        outcome,
        results,
        queried: endpoints.to_vec(),
        m,
        prefetch,
    }
}

#[derive(Debug, Clone, PartialEq)]
pub(crate) enum Verdict {
    AllErrored,
    UnverifiedData(Endpoint, Vec<u8>),
    UnverifiedNotFound(Endpoint, &'static str, Option<CallError>),
    Conflict,
}

/// `classifyNoAgreement`.
pub(crate) fn classify(wave: &Wave) -> Verdict {
    let semantic: Vec<&(Endpoint, Leg)> = wave
        .results
        .iter()
        .filter(|(_, leg)| !matches!(leg, Leg::Error(_)))
        .collect();
    match semantic.as_slice() {
        [] => Verdict::AllErrored,
        [(endpoint, Leg::Data { resolved })] => {
            Verdict::UnverifiedData(endpoint.clone(), resolved.clone())
        }
        [(endpoint, Leg::NotFound { reason, error })] => {
            Verdict::UnverifiedNotFound(endpoint.clone(), reason, error.clone())
        }
        _ => Verdict::Conflict,
    }
}

/// An agreement's level: `verified` with the configured M (normalized, and
/// at least 2) of distinct agreeing endpoints, else `unverified` (rule 7).
fn agreement_level(endpoints: &[Endpoint], m: f64) -> &'static str {
    let mut distinct: Vec<&Endpoint> = Vec::with_capacity(endpoints.len());
    for endpoint in endpoints {
        if !distinct.contains(&endpoint) {
            distinct.push(endpoint);
        }
    }
    if js::reaches(distinct.len(), js::max(m, 2.0)) {
        "verified"
    } else {
        "unverified"
    }
}

/// Whether two legs gave the same answer, as the agreement rules compare
/// them: data by its bytes, a negative by its reason alone.
fn same_answer(a: &Leg, b: &Leg) -> bool {
    match (a, b) {
        (Leg::Data { resolved: a }, Leg::Data { resolved: b }) => a == b,
        (Leg::NotFound { reason: a, .. }, Leg::NotFound { reason: b, .. }) => a == b,
        (Leg::Error(_), Leg::Error(_)) => true,
        _ => false,
    }
}

/// Deviation `cross-wave-agreement`: what a first wave that settled with
/// one answer and the second wave that followed it give, all at the
/// anchor's block.
///
/// - **The second wave verifies on its own** (it agreed at its M'' with
///   the configured M, at least 2, of distinct endpoints): it is adopted,
///   as the reference adopts it, whatever the first wave's answer was. Its
///   own minority is tolerated as within any wave. A second wave smaller
///   than M, which the reference doesn't run after a first wave of M or
///   more, agrees on fewer and can't.
/// - **No answer in the second wave:** the first wave stands, its one
///   answer `unverified`.
/// - **Otherwise both waves are judged as one set of answers**, queried
///   from both waves' endpoints with the first wave's M:
///   - **every answer the same** (data by its bytes, a negative by its
///     reason): an agreement of the distinct endpoints that gave it, first
///     wave first, which rule 7 labels `verified` from the configured M
///     (at least 2) of them;
///   - **any answer different**, in either wave: no agreement, which
///     classifies as a conflict of both waves' answers. The second wave's
///     prefetch is dropped, which cancels it.
///
/// An endpoint counts once: a repeat of the answer it already gave is
/// dropped. The second wave never repeats one (it runs on the endpoints
/// the first didn't use), so this only keeps the count honest.
pub(crate) fn pool(first: Wave, second: Wave, m: f64) -> Wave {
    if let WaveOutcome::AgreedData { endpoints, .. } | WaveOutcome::AgreedNotFound { endpoints, .. } =
        &second.outcome
        && agreement_level(endpoints, m) == "verified"
    {
        return second;
    }
    let answered = |(_, leg): &&(Endpoint, Leg)| !matches!(leg, Leg::Error(_));
    if !second.results.iter().any(|result| answered(&result)) {
        return first;
    }
    let Wave {
        mut results,
        mut queried,
        m,
        ..
    } = first;
    for (endpoint, leg) in second.results {
        if !results
            .iter()
            .any(|(e, l)| *e == endpoint && same_answer(l, &leg))
        {
            results.push((endpoint, leg));
        }
    }
    for endpoint in second.queried {
        if !queried.contains(&endpoint) {
            queried.push(endpoint);
        }
    }
    let mut answers = results.iter().filter(answered);
    let outcome = match answers.next() {
        Some((_, sole)) if answers.all(|(_, leg)| same_answer(leg, sole)) => {
            // Distinct: a repeat of the same answer was dropped above.
            let endpoints: Vec<Endpoint> = results
                .iter()
                .filter(answered)
                .map(|(endpoint, _)| endpoint.clone())
                .collect();
            match sole {
                Leg::Data { resolved } => WaveOutcome::AgreedData {
                    bytes: resolved.clone(),
                    endpoints,
                },
                Leg::NotFound { reason, .. } => WaveOutcome::AgreedNotFound { reason, endpoints },
                Leg::Error(_) => WaveOutcome::AllSettled,
            }
        }
        _ => WaveOutcome::AllSettled,
    };
    let prefetch = second
        .prefetch
        .filter(|_| matches!(outcome, WaveOutcome::AgreedData { .. }));
    Wave {
        outcome,
        results,
        queried,
        m,
        prefetch,
    }
}

/// A method's answer (`resolveViaQuorum`, `tryDirectResolve`, …).
#[derive(Debug, Clone, PartialEq)]
pub(crate) enum Consensus {
    Data {
        resolved: Vec<u8>,
        trust: JsValue,
    },
    NotFound {
        reason: &'static str,
        /// The first agreeing endpoint's error, which the answer shows.
        error: Option<CallError>,
        /// Every agreeing endpoint's error, in the order they agreed: the
        /// whole evidence for the negative (one, from a single source).
        errors: Vec<Option<CallError>>,
        trust: JsValue,
    },
    Conflict {
        groups: JsValue,
        trust: JsValue,
    },
}

impl Consensus {
    pub(crate) fn trust(&self) -> &JsValue {
        match self {
            Consensus::Data { trust, .. }
            | Consensus::NotFound { trust, .. }
            | Consensus::Conflict { trust, .. } => trust,
        }
    }
}

/// `buildTrust`.
pub(crate) fn build_trust(
    level: &str,
    system: &str,
    agreed: &[Endpoint],
    dissented: &[Endpoint],
    queried: &[Endpoint],
    (k, m): (f64, f64),
    block: &(i64, String),
) -> JsValue {
    obj(vec![
        ("level", s(level)),
        ("system", s(system)),
        (
            "block",
            obj(vec![("number", number(block.0)), ("hash", s(&block.1))]),
        ),
        ("agreed", refs(agreed)),
        ("dissented", refs(dissented)),
        ("queried", refs(queried)),
        (
            "quorum",
            obj(vec![
                ("k", JsValue::Number(k)),
                ("m", JsValue::Number(m)),
                ("achieved", JsValue::Bool(level == "verified")),
            ]),
        ),
    ])
}

/// `resolveSingleSourceUnverified`.
pub(crate) async fn single_source(
    ctx: &Ctx,
    endpoint: &str,
    lookup: &Lookup<'_>,
) -> Result<Consensus, Thrown> {
    let tag = ctx.anchor_tag();
    let timeout = ctx.timeout_ms();
    let block = single_source_anchor(ctx, endpoint, &tag, timeout)
        .await
        .map_err(|message| {
            Thrown::new(format!("Single-provider anchor fetch failed: {message}"))
        })?;
    let leg = run_leg(ctx, endpoint, lookup, &block.1, timeout).await;
    let one = [endpoint.to_owned()];
    let trust = build_trust(
        "unverified",
        lookup.system,
        &one,
        &[],
        &one,
        (1.0, 1.0),
        &block,
    );
    match leg {
        Leg::Data { resolved } => Ok(Consensus::Data { resolved, trust }),
        Leg::NotFound { reason, error } => Ok(Consensus::NotFound {
            reason,
            errors: vec![error.clone()],
            error,
            trust,
        }),
        Leg::Error(error) => Err(Thrown::new(error.display())),
    }
}

/// `resolveViaQuorum`.
pub(crate) async fn via_quorum(
    ctx: &Ctx,
    machine: &crate::session::machine::Shared,
    lookup: &Lookup<'_>,
) -> Result<Consensus, Thrown> {
    let k = js::clamp(
        js::or(js::to_number(ctx.quorum("k").as_ref()), 3.0),
        1.0,
        9.0,
    );
    let m = js::clamp(js::or(js::to_number(ctx.quorum("m").as_ref()), 2.0), 1.0, k);
    let timeout = ctx.timeout_ms();

    let available = ctx.available();
    let Some(first) = available.first().cloned() else {
        return Err(Thrown::new(
            "No available RPC providers for ENS consensus resolution",
        ));
    };
    // The quorum counts providers (#1097); the single-source path, which
    // claims no agreement, takes any available endpoint.
    if ctx.distinct_providers(available.clone()).len() < MIN_QUORUM_PROVIDERS || k < 3.0 || m < 2.0
    {
        return single_source(ctx, &first, lookup).await;
    }
    let Some(block) = pinned_block(ctx).await? else {
        let fresh = ctx.available();
        return single_source(ctx, fresh.first().unwrap_or(&first), lookup).await;
    };
    let wave_available = ctx.quorum_available();
    if wave_available.len() < MIN_QUORUM_PROVIDERS {
        let any = ctx.available();
        return single_source(ctx, any.first().unwrap_or(&first), lookup).await;
    }
    #[allow(clippy::cast_precision_loss)]
    let effective_k = js::min(k, wave_available.len() as f64);
    let effective_m = js::min(m, effective_k);
    let first_selection: Vec<Endpoint> =
        wave_available[..js::slice_end(effective_k, wave_available.len())].to_vec();

    let mut wave = run_wave(
        ctx,
        machine,
        &first_selection,
        lookup,
        &block.1,
        timeout,
        effective_m,
    )
    .await;
    if wave.outcome == WaveOutcome::AllSettled {
        let verdict = classify(&wave);
        let upgradable = matches!(
            verdict,
            Verdict::AllErrored | Verdict::UnverifiedData(..) | Verdict::UnverifiedNotFound(..)
        );
        if upgradable {
            // Providers, not endpoints, the first wave didn't ask: an alias
            // of a first-wave member would agree with it.
            let asked: Vec<Option<u32>> =
                first_selection.iter().map(|e| ctx.provider_of(e)).collect();
            let remaining: Vec<Endpoint> = ctx
                .quorum_available()
                .into_iter()
                .filter(|e| {
                    !first_selection.contains(e)
                        && ctx.provider_of(e).is_none_or(|p| !asked.contains(&Some(p)))
                })
                .collect();
            // Any endpoint left gets a second wave, after an unverified
            // first wave too: unless it verifies on its own, its answers
            // join the first wave's one, so a single endpoint can confirm
            // it or conflict with it (deviation `cross-wave-agreement`; the
            // reference asked for M' of them).
            if !remaining.is_empty() {
                #[allow(clippy::cast_precision_loss)]
                let second_k = js::min(k, remaining.len() as f64);
                let second: Vec<Endpoint> =
                    remaining[..js::slice_end(second_k, remaining.len())].to_vec();
                let second_wave = run_wave(
                    ctx,
                    machine,
                    &second,
                    lookup,
                    &block.1,
                    timeout,
                    js::min(m, second_k),
                )
                .await;
                wave = if verdict == Verdict::AllErrored {
                    second_wave
                } else {
                    pool(wave, second_wave, m)
                };
            }
        }
    }
    // The adopted wave's `agreed_data` prefetch survives the session.
    if let Some(io) = wave.prefetch.take() {
        machine.keep_prefetch(io);
    }

    #[allow(clippy::cast_precision_loss)]
    let k_used = wave.queried.len() as f64;
    let system = lookup.system;
    let trust_for = |level: &str, agreed: &[Endpoint], dissented: &[Endpoint]| {
        build_trust(
            level,
            system,
            agreed,
            dissented,
            &wave.queried,
            (k_used, wave.m),
            &block,
        )
    };
    // `verified` needs the configured M (normalized, and at least 2) of
    // distinct agreeing endpoints, in any wave (deviation
    // `reduced-quorum-wave`), or across both (`cross-wave-agreement`). A
    // wave run with fewer endpoints than M, a reduced first wave or a
    // second wave after the first all errored, agrees on fewer, and its
    // answer is returned `unverified`.
    let agreed = |endpoints: &[Endpoint]| agreement_level(endpoints, m);
    match &wave.outcome {
        WaveOutcome::AgreedData { bytes, endpoints } => {
            return Ok(Consensus::Data {
                resolved: bytes.clone(),
                trust: trust_for(agreed(endpoints), endpoints, &[]),
            });
        }
        WaveOutcome::AgreedNotFound { reason, endpoints } => {
            let error_of = |endpoint: &Endpoint| {
                wave.results
                    .iter()
                    .find(|(e, _)| e == endpoint)
                    .and_then(|(_, leg)| match leg {
                        Leg::NotFound { error, .. } => error.clone(),
                        _ => None,
                    })
            };
            let errors: Vec<Option<CallError>> = endpoints.iter().map(error_of).collect();
            return Ok(Consensus::NotFound {
                reason,
                error: errors.first().cloned().flatten(),
                errors,
                trust: trust_for(agreed(endpoints), endpoints, &[]),
            });
        }
        WaveOutcome::AllSettled => {}
    }
    match classify(&wave) {
        Verdict::AllErrored => Err(Thrown::new(format!(
            "All {} RPC providers failed for {}",
            wave.queried.len(),
            lookup.name
        ))),
        Verdict::UnverifiedData(endpoint, resolved) => Ok(Consensus::Data {
            resolved,
            trust: trust_for("unverified", &[endpoint], &[]),
        }),
        Verdict::UnverifiedNotFound(endpoint, reason, error) => Ok(Consensus::NotFound {
            reason,
            errors: vec![error.clone()],
            error,
            trust: trust_for("unverified", &[endpoint], &[]),
        }),
        Verdict::Conflict => {
            let mut groups = Vec::new();
            for (bytes, members) in data_buckets(&wave) {
                groups.push(obj(vec![
                    (
                        "resolvedData",
                        s(&ctx.bounds().shorten_hex(&rpc::hex(&bytes))),
                    ),
                    ("urls", refs(&members)),
                ]));
            }
            for (reason, members) in negative_buckets(&wave) {
                groups.push(obj(vec![
                    ("resolvedData", JsValue::Null),
                    ("reason", s(reason)),
                    ("urls", refs(&members)),
                ]));
            }
            Ok(Consensus::Conflict {
                groups: JsValue::Array(groups),
                trust: trust_for("conflict", &[], &wave.queried),
            })
        }
    }
}

pub(crate) fn data_buckets(wave: &Wave) -> Vec<(Vec<u8>, Vec<Endpoint>)> {
    let mut buckets: Vec<(Vec<u8>, Vec<Endpoint>)> = Vec::new();
    for (endpoint, leg) in &wave.results {
        if let Leg::Data { resolved } = leg {
            match buckets.iter_mut().find(|(b, _)| b == resolved) {
                Some((_, members)) => members.push(endpoint.clone()),
                None => buckets.push((resolved.clone(), vec![endpoint.clone()])),
            }
        }
    }
    buckets
}

pub(crate) fn negative_buckets(wave: &Wave) -> Vec<(&'static str, Vec<Endpoint>)> {
    let mut buckets: Vec<(&'static str, Vec<Endpoint>)> = Vec::new();
    for (endpoint, leg) in &wave.results {
        if let Leg::NotFound { reason, .. } = leg {
            match buckets.iter_mut().find(|(r, _)| r == reason) {
                Some((_, members)) => members.push(endpoint.clone()),
                None => buckets.push((reason, vec![endpoint.clone()])),
            }
        }
    }
    buckets
}

/// `tryDirectResolve`: `None` when unavailable.
pub(crate) async fn direct(ctx: &Ctx, lookup: &Lookup<'_>) -> Option<Consensus> {
    let direct = ctx.state.borrow().config.direct.clone()?;
    let tag = ctx.anchor_tag();
    let timeout = ctx.timeout_ms();
    let block = single_source_anchor(ctx, &direct.endpoint, &tag, timeout)
        .await
        .ok()?;
    let leg = run_leg(ctx, &direct.endpoint, lookup, &block.1, timeout).await;
    let level = if direct.user_configured {
        "user-configured"
    } else {
        "unverified"
    };
    let one = [direct.endpoint.clone()];
    let trust = build_trust(level, lookup.system, &one, &[], &one, (1.0, 1.0), &block);
    match leg {
        Leg::Data { resolved } => Some(Consensus::Data { resolved, trust }),
        Leg::NotFound { reason, error } => Some(Consensus::NotFound {
            reason,
            errors: vec![error.clone()],
            error,
            trust,
        }),
        Leg::Error(_) => None,
    }
}

/// `resolveWithMethod`: `Ok(None)` when the method is unavailable. Colibri
/// is no name-resolution method (main's #1076): main leaves it out of the
/// order, and an order that still names it skips it here, as any unknown
/// method.
pub(crate) async fn with_method(
    ctx: &Ctx,
    machine: &crate::session::machine::Shared,
    method: &str,
    lookup: &Lookup<'_>,
) -> Result<Option<Consensus>, Thrown> {
    match method {
        "quorum" => via_quorum(ctx, machine, lookup).await.map(Some),
        "direct" => Ok(direct(ctx, lookup).await),
        "myotis" => myotis(ctx, lookup).await,
        _ => Ok(None),
    }
}

/// `consensusResolve`.
pub(crate) async fn consensus_resolve(
    ctx: &Ctx,
    machine: &crate::session::machine::Shared,
    lookup: &Lookup<'_>,
) -> Result<Consensus, Thrown> {
    let (order, prefer_verified) = {
        let state = ctx.state.borrow();
        (state.config.order.clone(), state.config.prefer_verified)
    };
    let mut provisional: Option<Consensus> = None;
    let mut last_error: Option<Thrown> = None;
    for method in &order {
        let result = match with_method(ctx, machine, method, lookup).await {
            Ok(Some(result)) => result,
            Ok(None) => continue,
            Err(error) if error.lifecycle => return Err(error),
            Err(error) => {
                last_error = Some(error.after(last_error));
                continue;
            }
        };
        let unverified = result.trust().get("level") == Some(&s("unverified"));
        if prefer_verified && unverified {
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
            "No enabled name-resolution method could resolve {}",
            lookup.name
        ))
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    const X: &[u8] = &[0xaa; 4];
    const Y: &[u8] = &[0xbb; 4];

    fn data(bytes: &[u8]) -> Leg {
        Leg::Data {
            resolved: bytes.to_vec(),
        }
    }

    fn negative(reason: &'static str) -> Leg {
        Leg::NotFound {
            reason,
            error: None,
        }
    }

    /// A provider failure (an HTTP 403), as flashbots gave on 2026-12-08.
    fn failed() -> Leg {
        Leg::Error(CallError::Rpc(RpcError::Http(403)))
    }

    /// A leg that reached its deadline, as 1rpc's did.
    fn stalled() -> Leg {
        Leg::Error(CallError::Timeout)
    }

    fn endpoints(names: &[&str]) -> Vec<Endpoint> {
        names.iter().map(|&name| name.to_owned()).collect()
    }

    /// A settled wave: its legs' results in the order they settled, the
    /// outcome `run_wave` gave them, and its M.
    fn wave(queried: &[&str], results: Vec<(&str, Leg)>, outcome: WaveOutcome, m: f64) -> Wave {
        Wave {
            outcome,
            results: results
                .into_iter()
                .map(|(endpoint, leg)| (endpoint.to_owned(), leg))
                .collect(),
            queried: endpoints(queried),
            m,
            prefetch: None,
        }
    }

    /// The first wave measured on 2026-12-08: c answers, b fails, d stalls.
    fn lone_first_wave(answer: Leg) -> Wave {
        let first = wave(
            &["c", "b", "d"],
            vec![("c", answer), ("b", failed()), ("d", stalled())],
            WaveOutcome::AllSettled,
            2.0,
        );
        assert!(matches!(
            classify(&first),
            Verdict::UnverifiedData(..) | Verdict::UnverifiedNotFound(..)
        ));
        first
    }

    /// A second wave of a alone, whose M is 1: its one answer agrees in it.
    fn second_wave_of_a(answer: Leg) -> Wave {
        let outcome = match &answer {
            Leg::Data { resolved } => WaveOutcome::AgreedData {
                bytes: resolved.clone(),
                endpoints: endpoints(&["a"]),
            },
            Leg::NotFound { reason, .. } => WaveOutcome::AgreedNotFound {
                reason,
                endpoints: endpoints(&["a"]),
            },
            Leg::Error(_) => WaveOutcome::AllSettled,
        };
        wave(&["a"], vec![("a", answer)], outcome, 1.0)
    }

    #[test]
    fn a_lone_answer_confirmed_by_a_second_wave_of_one_is_verified() {
        let pooled = pool(lone_first_wave(data(X)), second_wave_of_a(data(X)), 2.0);
        assert_eq!(
            pooled.outcome,
            WaveOutcome::AgreedData {
                bytes: X.to_vec(),
                endpoints: endpoints(&["c", "a"]),
            }
        );
        // Both waves were queried, and the threshold is the first wave's.
        assert_eq!(pooled.queried, endpoints(&["c", "b", "d", "a"]));
        assert_eq!(pooled.m, 2.0);
        assert_eq!(agreement_level(&endpoints(&["c", "a"]), 2.0), "verified");
    }

    #[test]
    fn a_contradicted_lone_answer_is_a_conflict() {
        let pooled = pool(lone_first_wave(data(X)), second_wave_of_a(data(Y)), 2.0);
        assert_eq!(pooled.outcome, WaveOutcome::AllSettled);
        assert_eq!(classify(&pooled), Verdict::Conflict);
        assert_eq!(
            data_buckets(&pooled),
            vec![
                (X.to_vec(), endpoints(&["c"])),
                (Y.to_vec(), endpoints(&["a"]))
            ]
        );
        assert_eq!(pooled.queried, endpoints(&["c", "b", "d", "a"]));
    }

    #[test]
    fn a_second_wave_negative_against_first_wave_data_is_a_conflict() {
        let pooled = pool(
            lone_first_wave(data(X)),
            second_wave_of_a(negative("NO_RESOLVER")),
            2.0,
        );
        assert_eq!(pooled.outcome, WaveOutcome::AllSettled);
        assert_eq!(classify(&pooled), Verdict::Conflict);
        assert_eq!(data_buckets(&pooled), vec![(X.to_vec(), endpoints(&["c"]))]);
        assert_eq!(
            negative_buckets(&pooled),
            vec![("NO_RESOLVER", endpoints(&["a"]))]
        );
        // And the other way round.
        let pooled = pool(
            lone_first_wave(negative("NO_RESOLVER")),
            second_wave_of_a(data(X)),
            2.0,
        );
        assert_eq!(classify(&pooled), Verdict::Conflict);
    }

    #[test]
    fn negatives_agree_across_waves_by_their_reason() {
        // The errors behind a NO_CONTENTHASH may differ; the reason agrees.
        let with_error = |status| Leg::NotFound {
            reason: "NO_CONTENTHASH",
            error: Some(CallError::Rpc(RpcError::Http(status))),
        };
        let pooled = pool(
            lone_first_wave(with_error(500)),
            second_wave_of_a(with_error(501)),
            2.0,
        );
        assert_eq!(
            pooled.outcome,
            WaveOutcome::AgreedNotFound {
                reason: "NO_CONTENTHASH",
                endpoints: endpoints(&["c", "a"]),
            }
        );
        // Another reason doesn't.
        let pooled = pool(
            lone_first_wave(negative("NO_CONTENTHASH")),
            second_wave_of_a(negative("NO_RESOLVER")),
            2.0,
        );
        assert_eq!(classify(&pooled), Verdict::Conflict);
    }

    #[test]
    fn an_endpoint_that_answers_in_both_waves_counts_once() {
        let first = wave(
            &["c", "b"],
            vec![("c", data(X)), ("b", failed())],
            WaveOutcome::AllSettled,
            2.0,
        );
        let second = wave(
            &["c"],
            vec![("c", data(X))],
            WaveOutcome::AgreedData {
                bytes: X.to_vec(),
                endpoints: endpoints(&["c"]),
            },
            1.0,
        );
        let pooled = pool(first, second, 2.0);
        let WaveOutcome::AgreedData {
            endpoints: agreed, ..
        } = &pooled.outcome
        else {
            panic!("{:?}", pooled.outcome);
        };
        assert_eq!(agreed, &endpoints(&["c"]));
        assert_eq!(agreement_level(agreed, 2.0), "unverified");
        assert_eq!(pooled.queried, endpoints(&["c", "b"]));
        // A repeat in the agreeing list is still one endpoint.
        assert_eq!(agreement_level(&endpoints(&["c", "c"]), 2.0), "unverified");
    }

    #[test]
    fn a_second_wave_without_an_answer_leaves_the_first_wave() {
        let pooled = pool(lone_first_wave(data(X)), second_wave_of_a(stalled()), 2.0);
        assert_eq!(pooled.outcome, WaveOutcome::AllSettled);
        assert_eq!(
            classify(&pooled),
            Verdict::UnverifiedData("c".to_owned(), X.to_vec())
        );
        assert_eq!(pooled.queried, endpoints(&["c", "b", "d"]));
    }

    /// The first wave of five endpoints: d answers, b and c fail.
    fn lone_d(answer: Leg, m: f64) -> Wave {
        wave(
            &["d", "b", "c"],
            vec![("d", answer), ("b", failed()), ("c", failed())],
            WaveOutcome::AllSettled,
            m,
        )
    }

    #[test]
    fn any_different_answer_in_a_second_wave_without_agreement_is_a_conflict() {
        // The second wave split, so it didn't agree: a agrees with d, e
        // doesn't.
        let split = wave(
            &["e", "a"],
            vec![("e", data(Y)), ("a", data(X))],
            WaveOutcome::AllSettled,
            2.0,
        );
        let pooled = pool(lone_d(data(X), 2.0), split, 2.0);
        assert_eq!(classify(&pooled), Verdict::Conflict);
        assert_eq!(
            data_buckets(&pooled),
            vec![
                (X.to_vec(), endpoints(&["d", "a"])),
                (Y.to_vec(), endpoints(&["e"]))
            ]
        );
    }

    /// A second wave that verifies on its own is the reference's answer,
    /// whatever the first wave's one answer was, and with its own minority
    /// tolerated as within any wave.
    #[test]
    fn a_second_wave_that_verifies_on_its_own_is_adopted() {
        let agreed = WaveOutcome::AgreedData {
            bytes: Y.to_vec(),
            endpoints: endpoints(&["e", "a"]),
        };
        let other = wave(
            &["e", "a"],
            vec![("e", data(Y)), ("a", data(Y))],
            agreed.clone(),
            2.0,
        );
        let adopted = pool(lone_d(data(X), 2.0), other, 2.0);
        assert_eq!(adopted.outcome, agreed);
        assert_eq!(adopted.queried, endpoints(&["e", "a"]));
        assert_eq!(agreement_level(&endpoints(&["e", "a"]), 2.0), "verified");
        // f answered as d did, before e and a agreed on Y.
        let minority = wave(
            &["f", "e", "a"],
            vec![("f", data(X)), ("e", data(Y)), ("a", data(Y))],
            agreed.clone(),
            2.0,
        );
        let adopted = pool(lone_d(data(X), 2.0), minority, 2.0);
        assert_eq!(adopted.outcome, agreed);
        assert_eq!(adopted.queried, endpoints(&["f", "e", "a"]));
        // A negative too.
        let negatives = wave(
            &["e", "a"],
            vec![
                ("e", negative("NO_RESOLVER")),
                ("a", negative("NO_RESOLVER")),
            ],
            WaveOutcome::AgreedNotFound {
                reason: "NO_RESOLVER",
                endpoints: endpoints(&["e", "a"]),
            },
            2.0,
        );
        let adopted = pool(lone_d(data(X), 2.0), negatives, 2.0);
        assert!(matches!(
            adopted.outcome,
            WaveOutcome::AgreedNotFound {
                reason: "NO_RESOLVER",
                ..
            }
        ));
    }

    /// A second wave smaller than M' (which the reference never runs)
    /// agrees on fewer than M, so its answers are judged with the first
    /// wave's: under K = M = 3, d's answer and two more verify, and one
    /// different answer is a conflict.
    #[test]
    fn a_second_wave_that_cant_verify_alone_is_judged_with_the_first() {
        let two = |answer: &[u8]| {
            wave(
                &["e", "a"],
                vec![("e", data(answer)), ("a", data(answer))],
                WaveOutcome::AgreedData {
                    bytes: answer.to_vec(),
                    endpoints: endpoints(&["e", "a"]),
                },
                2.0,
            )
        };
        assert_eq!(agreement_level(&endpoints(&["e", "a"]), 3.0), "unverified");
        let pooled = pool(lone_d(data(X), 3.0), two(X), 3.0);
        let WaveOutcome::AgreedData {
            endpoints: agreed, ..
        } = &pooled.outcome
        else {
            panic!("{:?}", pooled.outcome);
        };
        assert_eq!(agreed, &endpoints(&["d", "e", "a"]));
        assert_eq!(agreement_level(agreed, 3.0), "verified");
        assert_eq!(pooled.m, 3.0);
        assert_eq!(pooled.queried, endpoints(&["d", "b", "c", "e", "a"]));
        let pooled = pool(lone_d(data(X), 3.0), two(Y), 3.0);
        assert_eq!(classify(&pooled), Verdict::Conflict);
        // A second wave of one agrees at its M'' of 1, but one endpoint
        // never verifies alone: pooled (the measured case).
        let pooled = pool(lone_first_wave(data(X)), second_wave_of_a(data(Y)), 2.0);
        assert_eq!(classify(&pooled), Verdict::Conflict);
    }

    #[test]
    fn a_pooled_agreement_needs_the_configured_m() {
        // Two endpoints in all under M = 3: unverified, as a reduced wave.
        assert_eq!(agreement_level(&endpoints(&["c", "a"]), 3.0), "unverified");
        assert_eq!(
            agreement_level(&endpoints(&["c", "a", "e"]), 3.0),
            "verified"
        );
        // M is never below 2.
        assert_eq!(agreement_level(&endpoints(&["c"]), 1.0), "unverified");
        assert_eq!(agreement_level(&endpoints(&["c", "a"]), 1.0), "verified");
    }

    /// One wave's own verdicts are as before: no answer, one answer, and
    /// answers that disagree.
    #[test]
    fn a_single_waves_verdicts_are_unchanged() {
        let one = |results| wave(&["c", "b", "d"], results, WaveOutcome::AllSettled, 2.0);
        assert_eq!(
            classify(&one(vec![
                ("c", failed()),
                ("b", failed()),
                ("d", stalled())
            ])),
            Verdict::AllErrored
        );
        assert_eq!(
            classify(&one(vec![
                ("c", data(X)),
                ("b", failed()),
                ("d", stalled())
            ])),
            Verdict::UnverifiedData("c".to_owned(), X.to_vec())
        );
        assert_eq!(
            classify(&one(vec![
                ("c", negative("NO_RESOLVER")),
                ("b", failed()),
                ("d", stalled())
            ])),
            Verdict::UnverifiedNotFound("c".to_owned(), "NO_RESOLVER", None)
        );
        assert_eq!(
            classify(&one(vec![("c", data(X)), ("b", data(Y)), ("d", stalled())])),
            Verdict::Conflict
        );
    }
}
