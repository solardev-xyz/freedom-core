'use strict';

// The `direct-scans` reference patch (chain-replay.js's PATCHES): how main
// runs the bundled Ant node's log scans since freedom-browser #1148
// (b0cd6012, for #596), with the two Ant v0.5.80 wordings its bridge reads
// since #1147 and #1427. The code is main's, without its comments, over
// the pinned router and bridge:
// - the quorum takes as many rounds as it has endpoints left to ask, two
//   of the scan's budgets together, an earlier round's answers counting as
//   votes;
// - a span fewer than m endpoints have ever answered goes on to Direct when
//   it comes next, which asks only endpoints whose learned cap covers the
//   span and learns from each reply; any other stays the quorum's, whatever
//   its members do;
// - one endpoint's block-range cap no longer ends the request: another may
//   serve the span;
// - Blockscout's log index, the pin's opt-in source for such spans, isn't
//   asked. The pinned router's code for it stays, unreached: the bridge no
//   longer names it.

const ROUTER = {
  edits: [
    // Direct's spans are learned per endpoint, as the quorum's.
    ["    unsupported: NO_METHODS,\n    logSpan: null,\n    logResults: 'may-truncate',\n    cost: COST.SINGLE,\n", `    unsupported: NO_METHODS,
    logSpan: 'learned-per-endpoint',
    logResults: 'may-truncate',
    cost: COST.SINGLE,
`],
    ['const LOG_SCAN_QUORUM_ROUNDS = 2;\n', 'const LOG_SCAN_QUORUM_BUDGETS = 2;\n'],
    // createErrorKeeper: an endpoint's own cap ranks at most HINT.
    ['    note(error) {\n', '    note(error, { endpointCap = false } = {}) {\n'],
    ['      if (!Number.isFinite(rank)) rank = ERROR_RANK.ENDPOINT;\n', `      if (!Number.isFinite(rank)) rank = ERROR_RANK.ENDPOINT;
      if (endpointCap) rank = Math.min(rank, ERROR_RANK.HINT);
`],
    // noteLogRangeAnswer: the widest span an endpoint has served.
    ['  const entry = logRangeState.get(key);\n  if (!entry) return;\n', '  const entry = logRangeState.get(key) || newLogRangeEntry();\n'],
    ['  if (entry.refusedFrom === null && entry.slowFrom === null) logRangeState.delete(key);\n', `  entry.servedSpan = Math.max(entry.servedSpan || 0, span);
  logRangeState.set(key, entry);
`],
    // noteLogRangeFailure: whether the reply taught a cap.
    ['  if (!learn) return;\n', '  if (!learn) return false;\n'],
    [`  const entry = logRangeState.get(key) || {
    refusedFrom: null,
    capUntil: 0,
    slowFrom: null,
    slowUntil: 0,
    coolUntil: 0,
  };
`, '  const entry = logRangeState.get(key) || newLogRangeEntry();\n'],
    ['    entry.capUntil = now + LOG_RANGE_CAP_TTL_MS;\n', `    entry.capUntil = now + LOG_RANGE_CAP_TTL_MS;
    entry.servedSpan = Math.min(entry.servedSpan || 0, cap);
    logRangeState.set(key, entry);
    return true;
`],
    ['  } else {\n    return;\n  }\n  logRangeState.set(key, entry);\n}\n', '  } else {\n    return false;\n  }\n  logRangeState.set(key, entry);\n  return false;\n}\n'],
    // requestQuorumRound: the earlier rounds' answers.
    ['    quorumTimeoutMs = null,\n    logRange = null,\n  }\n) {\n  const network', `    quorumTimeoutMs = null,
    logRange = null,
    priorAnswers = [],
    priorQueried = [],
  }
) {
  const queriedUrls = [...new Set([...priorQueried, ...urls])];
  const priorAnsweredUrls = priorAnswers.map(({ url }) => url);
  const network`],
    ['  const endpointTimeoutMs = allowDirectFallback ? configuredTimeoutMs : timeoutMs;\n', '  const endpointTimeoutMs = allowDirectFallback && !logRange ? configuredTimeoutMs : timeoutMs;\n'],
    ['    const directCandidates = [];\n    const errors = [];\n', `    const directCandidates = [];
    const errors = [];
    priorAnswers.forEach(({ url, result }, index) => {
      directCandidates.push({ index: index - priorAnswers.length, url, result });
      const key = stableValue(result);
      const group = groups.get(key) || { count: 0, value: result, urls: [] };
      group.count += 1;
      group.urls.push(url);
      groups.set(key, group);
    });
`],
    ['          dissented: fulfilledUrls\n', '          dissented: [...priorAnsweredUrls, ...fulfilledUrls]\n'],
    ['          queried: urls.map(endpointHost).filter(Boolean),\n          quorum: { k: urls.length, m, achieved: true },\n', `          queried: queriedUrls.map(endpointHost).filter(Boolean),
          quorum: { k: queriedUrls.length, m, achieved: true },
`],
    ['          queriedUrls: urls,\n          quorum: { k: urls.length, m, achieved: false },\n', `          queriedUrls,
          quorum: { k: queriedUrls.length, m, achieved: false },
`],
    ['      error.directAttemptedUrls = urls;\n      reject(error);\n', `      error.directAttemptedUrls = urls;
      error.answers = directCandidates
        .sort((a, b) => a.index - b.index)
        .map(({ url, result }) => ({ url, result }));
      reject(error);
`],
    [`          keeper.note(error);
          if (logRange) {
            noteLogRangeFailure(chainId, url, logRange.span, error, logRange, Date.now());
          }
`, `          const endpointCap = logRange
            ? noteLogRangeFailure(chainId, url, logRange.span, error, logRange, Date.now())
            : false;
          keeper.note(error, { endpointCap });
`],
    // requestQuorum: what a scan no quorum agreed on ends with.
    [`  const noQuorum = (lastError) => {
    const servable = quorumLogSpan(chainId, endpoints, m, Date.now());
    if (servable > 0 && servable < logRange.span) {
      const refusal = logRangeRefusal(servable);
      keeper.note(refusal);
      return refusal;
    }
    return lastError || new SourceUnavailableError(\`No RPC quorum available for \${method}\`);
  };
`, `  const { allowDirectFallback = false } = options;
  let directFallback = null;
  const directAttempted = new Set();
  const directUnanswered = new Set();
  const handOff = (error) => {
    if (directFallback && !error.directFallback) error.directFallback = directFallback;
    error.directAttemptedUrls = [...directAttempted];
    error.directUnansweredUrls = [...directUnanswered];
    return error;
  };
  const keepVerified = (error) => {
    delete error.directFallback;
    error.quorumServesSpan = true;
    return error;
  };
  const noQuorum = (lastError) => {
    const servable = quorumLogSpan(chainId, endpoints, m, Date.now());
    const toDirect =
      allowDirectFallback && !quorumServesLogSpan(chainId, endpoints, m, logRange.span);
    if (servable > 0 && servable < logRange.span) {
      if (toDirect) {
        return handOff(
          new SourceUnavailableError(\`No RPC quorum can verify \${logRange.span} blocks\`)
        );
      }
      const refusal = logRangeRefusal(servable);
      keeper.note(refusal);
      return allowDirectFallback ? keepVerified(refusal) : refusal;
    }
    const error = lastError || new SourceUnavailableError(\`No RPC quorum available for \${method}\`);
    if (toDirect) return handOff(error);
    return allowDirectFallback ? keepVerified(error) : error;
  };
`],
    // requestQuorum: the rounds.
    [`  const { endsAt = null } = options;
  let asked = null;
  let lastError = null;
  for (let round = 1; round <= LOG_SCAN_QUORUM_ROUNDS; round += 1) {
    const now = Date.now();
    const urls = endpoints
      .filter((url) => servableLogSpan(chainId, url, now) >= logRange.span)
      .slice(0, k);
    if (urls.length < m || (asked && urls.every((url) => asked.includes(url)))) break;
    let roundOptions = options;
    if (endsAt !== null && round > 1) {
      const leftMs = endsAt - now;
      if (leftMs < configuredSourceTimeoutMs(chainId)) break;
      roundOptions = { ...options, quorumTimeoutMs: leftMs };
    }
    try {
      return await requestQuorumRound(chainId, method, params, { ...roundOptions, keeper, urls });
    } catch (err) {
      asked = urls;
      lastError = err;
    }
  }
`, `  const configuredMs = configuredSourceTimeoutMs(chainId);
  const roundBudgetMs = Math.max(configuredMs, Number(options.quorumTimeoutMs) || 0);
  const endsAt = Date.now() + LOG_SCAN_QUORUM_BUDGETS * roundBudgetMs;
  const asked = new Set();
  const queried = [];
  let answers = [];
  let lastError = null;
  for (let round = 1; round <= endpoints.length; round += 1) {
    const now = Date.now();
    const urls = endpoints
      .filter((url) => !asked.has(url) && servableLogSpan(chainId, url, now) >= logRange.span)
      .slice(0, k);
    const votes = new Map();
    for (const { result } of answers) {
      const key = stableValue(result);
      votes.set(key, (votes.get(key) || 0) + 1);
    }
    const leading = Math.max(0, ...votes.values());
    if (urls.length === 0 || leading + urls.length < m) break;
    let roundOptions = options;
    if (round > 1) {
      const leftMs = endsAt - now;
      if (leftMs < configuredMs) break;
      roundOptions = { ...options, quorumTimeoutMs: leftMs };
    }
    try {
      return await requestQuorumRound(chainId, method, params, {
        ...roundOptions,
        keeper,
        urls,
        priorAnswers: answers,
        priorQueried: queried,
      });
    } catch (err) {
      for (const url of urls) if (!queried.includes(url)) queried.push(url);
      const unanswered = new Set(err.directUnansweredUrls || []);
      for (const url of urls) if (!unanswered.has(url)) asked.add(url);
      if (Array.isArray(err.answers)) answers = err.answers;
      lastError = err;
      if (err.directFallback) directFallback = err.directFallback;
      for (const url of err.directAttemptedUrls || []) directAttempted.add(url);
      for (const url of err.directUnansweredUrls || []) directUnanswered.add(url);
    }
  }
`],
    // requestDirect: only the endpoints whose cap covers the span.
    ['    answeredBy = null,\n  } = {}\n) {\n', '    answeredBy = null,\n    logRange = null,\n  } = {}\n) {\n'],
    ['  let lastError;\n  for (const url of [...untried, ...retries]) {\n', `  const serves = (url) => !logRange || servableLogSpan(chainId, url, Date.now()) >= logRange.span;
  let lastError;
  for (const url of [...untried, ...retries].filter(serves)) {
`],
    ['      const result = await requestRpcUrl(url, method, params, timeoutMs, { signal });\n      if (answeredBy)', `      const result = await requestRpcUrl(url, method, params, timeoutMs, { signal });
      if (logRange) noteLogRangeAnswer(chainId, url, logRange.span);
      if (answeredBy)`],
    ['      keeper.note(err);\n      if (keeper.final) throw keeper.error;\n    }\n  }\n', `      const endpointCap = logRange
        ? noteLogRangeFailure(chainId, url, logRange.span, err, logRange, Date.now())
        : false;
      keeper.note(err, { endpointCap });
      if (keeper.final) throw keeper.error;
    }
  }
  if (logRange) {
    const widest = widestLogSpan(chainId, urls, Date.now());
    if (widest > 0 && widest < logRange.span) {
      const refusal = logRangeRefusal(widest);
      keeper.note(refusal);
      throw refusal;
    }
  }
`],
    // requestSource.
    ['      timeoutMs: directTimeoutMs,\n      answeredBy: directAnsweredBy,\n', '      timeoutMs: directTimeoutMs,\n      answeredBy: directAnsweredBy,\n      logRange,\n'],
    // request(): a span the quorum keeps isn't Direct's.
    ['  let directUnansweredUrls = [];\n  const keeper', '  let directUnansweredUrls = [];\n  let quorumKeepsSpan = false;\n  const keeper'],
    ['    if (adaptiveSourceUnavailable(routeKey)) {\n', `    if (source === 'direct' && quorumKeepsSpan) {
      failures.push('direct: not asked, a quorum verifies this log span');
      continue;
    }
    if (adaptiveSourceUnavailable(routeKey)) {
`],
    ["      if (source === 'quorum') {\n        if (err.directFallback)", `      if (source === 'quorum' && err.quorumServesSpan) {
        quorumKeepsSpan = true;
      } else if (source === 'quorum') {
        if (err.directFallback)`],
    ["      if (source !== 'quorum' && source !== 'blockscout') keeper.note(err);\n", "      if (source !== 'quorum' && source !== 'direct') keeper.note(err);\n"],
  ],
  append: [`function quorumServesLogSpan(chainId, urls, m, span) {
  const served = urls.filter(
    (url) => (logRangeState.get(logRangeKey(chainId, url))?.servedSpan || 0) >= span
  );
  return served.length >= m;
}

function newLogRangeEntry() {
  return {
    refusedFrom: null,
    capUntil: 0,
    slowFrom: null,
    slowUntil: 0,
    coolUntil: 0,
    servedSpan: 0,
  };
}

function widestLogSpan(chainId, urls, now) {
  return Math.max(0, ...urls.map((url) => servableLogSpan(chainId, url, now)));
}`],
};

const BRIDGE = {
  edits: [
    // antShrinksLogScanOn: Ant v0.5.80 doesn't halve on a throttle.
    ['const ANT_LOG_SCAN_SHRINK_NEEDLES = Object.freeze([\n', `const ANT_LOG_SCAN_RATE_LIMIT_NEEDLES = Object.freeze([
  'rate limit',
  'rate-limit',
  'ratelimit',
  'rate limited',
  'too many requests',
  'request rate',
  'requests per',
  'per second',
  'request limit',
]);
const ANT_LOG_SCAN_SHRINK_NEEDLES = Object.freeze([
`],
    ['  const lower = message.toLowerCase();\n  return ANT_LOG_SCAN_SHRINK_NEEDLES', `  const lower = message.toLowerCase();
  if (ANT_LOG_SCAN_RATE_LIMIT_NEEDLES.some((needle) => lower.includes(needle))) return false;
  return ANT_LOG_SCAN_SHRINK_NEEDLES`],
    // logScanRangeCap: Nethermind's words for a cap (#1147).
    ['  /ranges? (?:over|above|greater than|larger than|wider than) ([\\d,]+)(k?) blocks?\\b/i,\n', `  /ranges? (?:over|above|greater than|larger than|wider than) ([\\d,]+)(k?) blocks?\\b/i,
  /\\breads [\\d,]+ blocks without the log index, over the maximum of ([\\d,]+)(k?) per request\\b/i,
`],
    // LOG_SCAN_ROUTER_OPTIONS.
    [`  excludeSources: Object.freeze(['myotis', 'colibri', 'direct']),
  includeSources: Object.freeze(['blockscout']),
  quorumTimeoutMs: LOG_SCAN_QUORUM_TIMEOUT_MS,
`, `  excludeSources: Object.freeze(['myotis', 'colibri']),
  quorumTimeoutMs: LOG_SCAN_QUORUM_TIMEOUT_MS,
  directTimeoutMs: LOG_SCAN_QUORUM_TIMEOUT_MS,
`],
    // antErrorReply, which says how the scan drivers' Ant goes on.
    ['    detail = `query timeout (${detail})`;\n', "    detail = `query timeout (${detail})`;\n    if (!antShrinksLogScanOn(detail)) detail = 'query timeout';\n"],
  ],
  append: ['module.exports.ANT_LOG_SCAN_RATE_LIMIT_NEEDLES = ANT_LOG_SCAN_RATE_LIMIT_NEEDLES;'],
};

module.exports = { ROUTER, BRIDGE };
