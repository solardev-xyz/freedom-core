'use strict';

// Replay vectors for design 0004: the pinned resolvers (ens-resolver.js and
// tezos-domains-resolver.js), run whole in a scripted world. Every scenario
// gets a fresh module (no shared cache, anchor or quarantine), seeded
// Math.random, the reference's own fake timers, no ambient resolver
// environment, and a declarative script for every endpoint, gateway and
// verifier. Undeclared hosts and unscripted requests fail the generation.
//
// Each scenario records its input (seed, world, steps), every result with
// its settlement time, and every I/O request: virtual start time, full
// params, HTTP batch, end time and outcome (answered, cancelled, or still
// open when the scenario ends), and the answer it got: so a replay serves
// the recorded answer to the matching request instead of re-creating the
// world. Verifier adapters' whole operations are recorded too
// (`verified-op`), next to the raw calls they make. Present-`undefined` keys are kept as
// {"$undefined":true}.
//
// Deviation vectors (`deviation`, `patches`) run the reference patched in
// memory to do what the core does at one of design 0004's bounds, so the
// core reproduces them exactly like any other scenario. Each records its
// patches (the edits themselves) and the unpatched reference's results
// (`unpatched`); generation fails unless the patches change the results or
// the I/O. `world.bounds` lowers a bound for both sides.

const fs = require('node:fs');
const Module = require('node:module');
const path = require('node:path');
const vm = require('node:vm');
const { AsyncLocalStorage } = require('node:async_hooks');
const { EventEmitter } = require('node:events');

const EPOCH = 1_760_000_000_000;
// Virtual time one step may take before it counts as pending.
const MAX_STEP_MS = 10 * 60_000;
// Environment the resolvers read: cleared while a scenario runs.
const RESOLVER_ENV = ['ETH_RPC', 'TEZOS_RPC', 'C4_DISABLE_NATIVE'];
const WNS = '0x0000000000696760e15f265e828db644a0c242eb';
const GNS = '0x9d51d507bc7264d4fe8ad1cf7fe191933a0a81d6';
// Inner and NameNFT selectors: contenthash(bytes32), addr(bytes32),
// addr(bytes32,uint256), reverseResolve(address).
const SELECTORS = { '0xbc1c58d1': 'contenthash', '0x3b3b57de': 'addr', '0xf1cb7e06': 'addr-multicoin', '0x9af8b7aa': 'reverse' };
const HEAD = 20_000_000;
const UR = '0xeEeEEEeE14D718C2B47D9923Deab1335E144EeEe';
const GATEWAY_FLAGS = ['redirect', 'credentials', 'useSessionCookies', 'cache', 'bypassCustomProtocolHandlers'];

/** mulberry32, the same seeded generator for every run. */
function seeded(seed) {
  let state = seed;
  return () => {
    state = (state + 0x6d2b79f5) | 0;
    let t = Math.imul(state ^ (state >>> 15), 1 | state);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

/** JSON with present-undefined keys kept as markers. */
// Design 0004's bounds, as the core applies them. A deviation vector may
// lower one in `world.bounds` so that its boundary fits a small vector; the
// core reads the same field.
const BOUNDS = {
  ccipUrls: 32,
  answerBytes: 720 * 1024,
  replyHex: 8192,
  prefetches: 32,
  messageBytes: 1024 * 1024,
  replyBytes: 960 * 1024,
  cacheBytes: 8 * 1024 * 1024,
  decodeBytes: 4 * 1024 * 1024,
  sessions: 32,
  callers: 256,
  callersPerSession: 64,
  deadlineMs: 120_000,
  retiredEndpoints: 64,
  answerChargeBytes: 1024 * 1024,
};

/**
 * The values and keys of a JSON text, as fc-json's counting pass counts
 * them (one each, duplicates included); a text that isn't JSON counts one
 * per two of its `bytes`. The harness's bodies come from JSON.stringify,
 * so they have no duplicate keys.
 */
function __jsonValues(text, bytes) {
  let value;
  try {
    value = JSON.parse(text);
  } catch {
    return Math.ceil(bytes / 2);
  }
  let count = 0;
  const stack = [value];
  while (stack.length > 0) {
    const item = stack.pop();
    count += 1;
    if (Array.isArray(item)) stack.push(...item);
    else if (item !== null && typeof item === 'object') {
      for (const [, member] of Object.entries(item)) {
        count += 1;
        stack.push(member);
      }
    }
  }
  return count;
}

// The core's frame check (deviation `request-size`): a request's payload
// strings, serialized, plus 4 KiB for its envelope, within the frame.
// Bytes, as the core measures UTF-8.
const FITS = `function __fits(parts, limit) {
  return parts.reduce((n, part) => n + Buffer.byteLength(JSON.stringify(part), 'utf8'), 0) + 4096 <= limit;
}`;

// A result as the core holds it, for measuring. Where a result names
// endpoints (trust.agreed, dissented, queried and prover; groups[].urls),
// the core holds { ref: endpoint } in place of the host or URL main
// publishes. Only those paths: record data is left as it is. `refOf` gives
// the endpoint behind a published string, or undefined.
function __toCore(value, refOf) {
  if (!value || typeof value !== 'object' || Array.isArray(value)) return value;
  const one = (text) => {
    const endpoint = typeof text === 'string' ? refOf(text) : undefined;
    return endpoint === undefined ? text : { ref: endpoint };
  };
  const list = (items) => (Array.isArray(items) ? items.map(one) : items);
  const core = { ...value };
  if (value.trust && typeof value.trust === 'object' && !Array.isArray(value.trust)) {
    const trust = { ...value.trust };
    for (const key of ['agreed', 'dissented', 'queried']) if (key in trust) trust[key] = list(trust[key]);
    if ('prover' in trust) trust.prover = one(trust.prover);
    core.trust = trust;
  }
  if (Array.isArray(value.groups)) {
    core.groups = value.groups.map((group) => (group && typeof group === 'object' && 'urls' in group ? { ...group, urls: list(group.urls) } : group));
  }
  return core;
}

// The serialized size of a result as the core measures it. Results
// publish hosts (ENS, Tezos conflict groups), so hostOf records the
// endpoint URL behind each one: a host that two URLs produced can't be
// told apart, and the patch refuses to measure it. Tezos' agreed list
// publishes whole URLs, which map directly.
const CORE_SIZE = `${__toCore.toString()}
var __hostSources = new Map();
function __noteHost(host, url) {
  if (!__hostSources.has(host)) __hostSources.set(host, new Set());
  __hostSources.get(host).add(url);
}
var __ambiguousHost = null;
function __refOf(host) {
  const urls = __hostSources.get(host);
  if (!urls) return undefined;
  if (urls.size > 1) {
    // Recorded as well as thrown: the resolver may catch the throw.
    __ambiguousHost = host;
    throw new Error('core size: one host from several endpoint URLs');
  }
  return [...urls][0];
}
// \`endpoints\`: those published as whole URLs (Tezos' agreed list).
function __coreSize(value, endpoints = []) {
  const refOf = (text) => (endpoints.includes(text) ? text : __refOf(text));
  return Buffer.byteLength(JSON.stringify(__toCore(value, refOf)), 'utf8');
}
module.exports.__coreSize = __coreSize;
module.exports.__ambiguousHost = () => __ambiguousHost;`;
// Deviation `cache-bytes`: a cache's bytes (UTF-8 keys, results as the
// core holds them), evicting as capCache does.
const CAP_BYTES = `function __capBytes(cache, limit, endpoints = []) {
  const size = (key, entry) => Buffer.byteLength(key, 'utf8') + __coreSize(entry.result, endpoints);
  let bytes = 0;
  for (const [key, entry] of cache) bytes += size(key, entry);
  const now = Date.now();
  for (const [key, entry] of cache) {
    if (bytes <= limit) return;
    if (entry.expiresAt <= now) {
      cache.delete(key);
      bytes -= size(key, entry);
    }
  }
  for (const [key, entry] of cache) {
    if (bytes <= limit) return;
    cache.delete(key);
    bytes -= size(key, entry);
  }
}`;
// Tezos' result cache, where its resolver inserts.
const TEZOS_CACHE = '  resultCache.set(normalized, { result, expiresAt: Date.now() + cacheDuration(result) });\n  capCache(resultCache);\n';
const HOST_SOURCES = ['function hostOf(url) {\n  try { return new URL(url).host; }\n  catch { return url; }\n}\n',
  'function hostOf(url) {\n  const host = __hostOf(url);\n  __noteHost(host, url);\n  return host;\n}\nfunction __hostOf(url) {\n  try { return new URL(url).host; }\n  catch { return url; }\n}\n'];
// The legs' CCIP deps, shared by the patches that bound it.
const LEG_DEPS = 'var __legDeps = {};';

// The core's RFC 3339 reading (deviation `tezos-expiry`), as
// fc_naming::session::tezos::parse_rfc3339 implements it: a full date, or a
// date-time with `T`, seconds, an optional fraction and `Z` or ±hh:mm.
const PARSE_RFC3339 = `function __parseRfc3339(text) {
  const digits = (part, length) => (part.length === length && /^[0-9]+$/.test(part) ? Number(part) : null);
  const t = text.indexOf('T');
  const date = (t < 0 ? text : text.slice(0, t)).split('-');
  if (date.length !== 3) return Number.NaN;
  const [year, month, day] = [digits(date[0], 4), digits(date[1], 2), digits(date[2], 2)];
  if (year === null || month === null || day === null || month < 1 || month > 12) return Number.NaN;
  const leap = (year % 4 === 0 && year % 100 !== 0) || year % 400 === 0;
  const days = month === 2 ? (leap ? 29 : 28) : [4, 6, 9, 11].includes(month) ? 30 : 31;
  if (day < 1 || day > days) return Number.NaN;
  const y = month <= 2 ? year - 1 : year;
  const era = Math.floor(y / 400);
  const yoe = y - era * 400;
  const doy = Math.floor((153 * ((month + 9) % 12) + 2) / 5) + day - 1;
  const doe = yoe * 365 + Math.floor(yoe / 4) - Math.floor(yoe / 100) + doy;
  let ms = (era * 146097 + doe - 719468) * 86400000;
  if (t < 0) return ms;
  const time = text.slice(t + 1);
  let clock;
  let offset = 0;
  if (time.endsWith('Z')) {
    clock = time.slice(0, -1);
  } else {
    const at = Math.max(time.lastIndexOf('+'), time.lastIndexOf('-'));
    if (at < 0) return Number.NaN;
    clock = time.slice(0, at);
    const hm = time.slice(at + 1).split(':');
    if (hm.length !== 2) return Number.NaN;
    const [oh, om] = [digits(hm[0], 2), digits(hm[1], 2)];
    if (oh === null || om === null || oh > 23 || om > 59) return Number.NaN;
    offset = (time[at] === '-' ? -1 : 1) * (oh * 3600000 + om * 60000);
  }
  const dot = clock.indexOf('.');
  const fields = (dot < 0 ? clock : clock.slice(0, dot)).split(':');
  if (fields.length !== 3) return Number.NaN;
  const [h, mi, sec] = fields.map((field) => digits(field, 2));
  if (h === null || mi === null || sec === null) return Number.NaN;
  let millis = 0;
  if (dot >= 0) {
    const fraction = clock.slice(dot + 1);
    if (!/^[0-9]+$/.test(fraction)) return Number.NaN;
    millis = Number((fraction + '000').slice(0, 3));
  }
  // 24:00:00 only exactly: any nonzero fraction there is NaN, as in V8.
  const fractional = dot >= 0 && /[1-9]/.test(clock.slice(dot + 1));
  if (h > 24 || mi > 59 || sec > 59 || (h === 24 && (mi > 0 || sec > 0 || fractional))) return Number.NaN;
  ms += (h * 3600 + mi * 60 + sec) * 1000 + millis;
  return ms - offset;
}`;

// Deviation patches (design 0004, Deviations): the reference changed in
// memory to do what the core does at one of its bounds. A deviation
// vector is the patched reference's trace, which the core reproduces
// exactly; it records its patches, and the unpatched results it differs
// from. `source` edits a module (each `find` must occur exactly once;
// `append` adds helpers at the module's end, where function declarations
// still hoist); `harness` patches main's side, played by this harness.
// `reverse-normalized`'s check, which `evm-reverse` makes on a claim too:
// one helper, which a scenario with both patches loads once.
const IS_NORMALIZED_NAME = "function __isNormalizedName(name) {\n  if (typeof name !== 'string' || Buffer.byteLength(name) > 1024) return false;\n  try {\n    return ens_normalize(name) === name;\n  } catch {\n    return false;\n  }\n}";

const PATCHES = {
  'name-length': () => ({
    text: 'An ENS, WNS or GNS name over 1,024 bytes (UTF-8), trimmed or normalized, is refused with "name exceeds 1024 bytes" before any I/O, on the ASCII path too.',
    source: {
      'ens-resolver.js': {
        edits: [['function fastNormalize(trimmed) {\n  const lowered = trimmed.toLowerCase();\n  if (PURE_ASCII_HOST.test(lowered)) return lowered;\n  return ens_normalize(trimmed);\n}',
          "function fastNormalize(trimmed) {\n  if (Buffer.byteLength(trimmed) > 1024) throw new Error('name exceeds 1024 bytes');\n  const lowered = trimmed.toLowerCase();\n  if (PURE_ASCII_HOST.test(lowered)) return lowered;\n  const normalized = ens_normalize(trimmed);\n  if (Buffer.byteLength(normalized) > 1024) throw new Error('name exceeds 1024 bytes');\n  return normalized;\n}"]],
        append: [],
      },
    },
  }),
  'ccip-urls': (b) => ({
    text: `A quorum leg's CCIP-Read round tries the first ${b.ccipUrls} gateway URLs.`,
    source: {
      'ens-resolver.js': {
        edits: [['ccipReadFetch({ to: sender }, callData, urls, ccipSignal', `ccipReadFetch({ to: sender }, callData, __firstUrls(urls, ${b.ccipUrls}), ccipSignal`]],
        append: ['function __firstUrls(urls, n) {\n  return { *[Symbol.iterator]() { for (let i = 0; i < Math.min(urls.length, n); i += 1) yield urls[i]; } };\n}'],
      },
    },
  }),
  'reply-shortening': (b) => ({
    text: `Conflict groups' resolvedData and unsupported results' contentHash longer than ${b.replyHex} characters keep their first and last ${b.replyHex / 2}.`,
    source: {
      'ens-resolver.js': {
        edits: [
          ['groups.push({ resolvedData: bytes, urls', `groups.push({ resolvedData: __shortenHex(bytes, ${b.replyHex}), urls`],
          ['contentHash: consensus.resolvedData,', `contentHash: __shortenHex(consensus.resolvedData, ${b.replyHex}),`],
          ['contentHash: innerBytes,', `contentHash: __shortenHex(innerBytes, ${b.replyHex}),`],
        ],
        append: ['function __shortenHex(hex, max) {\n  return typeof hex === \'string\' && hex.length > max ? hex.slice(0, max / 2) + hex.slice(hex.length - max / 2) : hex;\n}'],
      },
    },
  }),
  'reverse-normalized': () => ({
    text: 'An ENS primary name that is not its own ENSIP-15 normalization is not shown as the address\'s name: the reverse result is UNVERIFIED with the claimed name and `unverifiedCause: "unnormalized"` (freedom-browser #756), on the quorum, Colibri and Myotis paths alike.',
    source: {
      'ens-resolver.js': {
        edits: [
          ["  if (decoded.status === REVERSE_OUTCOME.name) {\n    return {",
            "  if (decoded.status === REVERSE_OUTCOME.name) {\n    if (!__isNormalizedName(decoded.detail)) {\n      return { ...unverifiedReverseResult(normalizedAddress, NAME_SYSTEMS.ens, decoded.detail, `Reverse record for ${normalizedAddress} claims a name that isn't normalized`, outcome.trust), unverifiedCause: 'unnormalized' };\n    }\n    return {"],
          ["  if (!name) return { ...noReverseResult(normalizedAddress), trust };\n  return { success: true, address: normalizedAddress, name, system: 'ens', trust };",
            "  if (!name) return { ...noReverseResult(normalizedAddress), trust };\n  if (!__isNormalizedName(name)) {\n    return { ...unverifiedReverseResult(normalizedAddress, NAME_SYSTEMS.ens, name, `Reverse record for ${normalizedAddress} claims a name that isn't normalized`, trust), unverifiedCause: 'unnormalized' };\n  }\n  return { success: true, address: normalizedAddress, name, system: 'ens', trust };"],
          ["  if (ensRec.status === 'ok' && ensRec.name) {\n    return {",
            "  if (ensRec.status === 'ok' && ensRec.name) {\n    if (!__isNormalizedName(ensRec.name)) {\n      return { ...unverifiedReverseResult(normalizedAddress, NAME_SYSTEMS.ens, ensRec.name, `Reverse record for ${normalizedAddress} claims a name that isn't normalized`, ensTrust), unverifiedCause: 'unnormalized' };\n    }\n    return {"],
        ],
        append: [IS_NORMALIZED_NAME],
      },
    },
  }),
  'evm-fallback': () => ({
    text: 'An ENS name\'s address on an EVM chain other than 1 is the first record set of: the chain\'s own (ENSIP-11, `0x80000000 + chain`), the default EVM record (ENSIP-19, `0x80000000`) and the Ethereum address (`addr(node)`, coin type 60). Each is read as the chain\'s record is today, through the same method order; a conflict or an error stops there, a name with no resolver stops at once, and empty bytes and the zero address are no record, as is, for the chain\'s and the default read only, the Universal Resolver\'s revert for a resolver without `addr(bytes32,uint256)` (exactly `UnsupportedResolverProfile(0xf1cb7e06)`, or `ResolverError` with no data), through the quorum, Direct and Myotis alike, and only when every endpoint behind the negative says so. Main\'s Myotis adapter answers an address record of a name with no resolver `noResolver`, which is NO_RESOLVER, so that lookup stops at once too. A success names the record it used (`record`: `chain`, `default` or `ethereum`); an answer carries the trust of the read it used, unless an earlier read has a lower level (`unverified` below `user-configured` below `verified`), then the first read with the lowest level. Chain 1 is unchanged.',
    source: {
      'ens-resolver.js': {
        edits: [
          ['  // Guarded above: a contract-backed system can only reach here at chainId 1.\n',
            '  if (chainId !== 1) return __evmAddress(normalized, chainId, nameSystem, node, cacheAddressResult);\n  // Guarded above: a contract-backed system can only reach here at chainId 1.\n'],
          // A not-found outcome keeps the revert data of every endpoint
          // behind it, which the address driver reads.
          ["    reason: leg.reason || 'NO_RESOLVER',\n    error: leg.error?.message,\n    trust,\n",
            "    reason: leg.reason || 'NO_RESOLVER',\n    error: leg.error?.message,\n    __reverts: [__revertOf(leg.error)],\n    trust,\n"],
          ["      reason: legResult.reason || 'NO_RESOLVER',\n      error: legResult.error?.message,\n",
            "      reason: legResult.reason || 'NO_RESOLVER',\n      error: legResult.error?.message,\n      __reverts: [__revertOf(legResult.error)],\n"],
          ['      reason: wave.outcome.reason,\n      error: firstAgreer?.error?.message,\n',
            '      reason: wave.outcome.reason,\n      error: firstAgreer?.error?.message,\n      __reverts: agreedUrls.map((url) => __revertOf(wave.results.get(url)?.error)),\n'],
          ["      reason: leg.reason || 'NO_RESOLVER',\n      error: leg.error?.message,\n      trust: trustFor('unverified'",
            "      reason: leg.reason || 'NO_RESOLVER',\n      error: leg.error?.message,\n      __reverts: [__revertOf(leg.error)],\n      trust: trustFor('unverified'"],
          // A name with no resolver is NO_RESOLVER through Myotis too, as
          // the quorum reads it.
          ["  if (rec.status === 'noRecord') {\n",
            "  if (rec.status === 'noResolver' && method === 'addr') {\n    return { outcome: 'not_found', reason: 'NO_RESOLVER', trust, block: rec.blockNumber ?? null };\n  }\n  if (rec.status === 'noRecord') {\n"],
          // Myotis' record operation: the same revert on a multicoin read is
          // no record.
          ['  const rec = await resolveMyotisEnsRecord({ method, name, coinType });\n',
            "  const rec = await resolveMyotisEnsRecord({ method, name, coinType }).catch((err) => {\n    if (selector === MULTICOIN_ADDR_SELECTOR && __lacksMulticoin(__revertOf(err))) return { verified: false, blockNumber: null, status: 'noRecord' };\n    throw err;\n  });\n"],
        ],
        append: [
          "function __revertOf(err) {\n  const data = err?.data;\n  return typeof data === 'string' ? data.toLowerCase() : null;\n}",
          "function __lacksMulticoin(revert) {\n  return revert === '0x7b1c461b' + 'f1cb7e06'.padEnd(64, '0') || revert === '0x95c0c752' + (32).toString(16).padStart(64, '0') + '0'.repeat(64);\n}",
          "function __weakestTrust(trusts) {\n  const rank = (trust) => (trust?.level === 'verified' ? 2 : trust?.level === 'user-configured' ? 1 : 0);\n  let weakest = trusts[trusts.length - 1];\n  for (const trust of trusts) if (rank(trust) < rank(weakest)) weakest = trust;\n  return weakest;\n}",
          "async function __evmAddress(normalized, chainId, nameSystem, node, cacheAddressResult) {\n  const coder = ethers.AbiCoder.defaultAbiCoder();\n  const reads = [\n    ['chain', MULTICOIN_ADDR_SELECTOR + coder.encode(['bytes32', 'uint256'], [node, ensCoinType(chainId)]).slice(2), true],\n    ['default', MULTICOIN_ADDR_SELECTOR + coder.encode(['bytes32', 'uint256'], [node, 0x80000000n]).slice(2), true],\n    ['ethereum', ADDR_SELECTOR + node.slice(2), false],\n  ];\n  const trusts = [];\n  for (const [record, callData, multicoin] of reads) {\n    const consensus = await consensusResolve(normalized, callData, 'addr', {\n      callResolver: nameSystem.contractAddress ? nameNftResolverCall : universalResolverCall,\n      nameSystem,\n    });\n    const { trust } = consensus;\n    trusts.push(trust);\n    if (consensus.outcome === 'conflict') {\n      return cacheAddressResult(normalized, { success: false, name: normalized, system: nameSystem.id, reason: 'CONFLICT', trust, groups: consensus.groups });\n    }\n    if (consensus.outcome === 'not_found') {\n      if (consensus.reason === 'NO_CONTENTHASH') {\n        if (multicoin && consensus.__reverts?.length && consensus.__reverts.every(__lacksMulticoin)) continue;\n        return cacheAddressResult(normalized, { success: false, name: normalized, system: nameSystem.id, reason: 'RESOLUTION_ERROR', error: consensus.error, trust });\n      }\n      if (consensus.reason === 'NO_RESOLVER') break;\n      continue;\n    }\n    if (!consensus.resolvedData || consensus.resolvedData === '0x') continue;\n    let address;\n    try {\n      [address] = coder.decode([multicoin ? 'bytes' : 'address'], consensus.resolvedData);\n      if (multicoin && address === '0x') address = ethers.ZeroAddress;\n      if (!/^0x[0-9a-fA-F]{40}$/.test(address)) throw new Error('Invalid EVM address record');\n      address = ethers.getAddress(address);\n    } catch (err) {\n      log.warn(`[ens] Failed to decode addr bytes for ${nameForLog(normalized)}: ${err.message}`);\n      return cacheAddressResult(normalized, { success: false, name: normalized, system: nameSystem.id, reason: 'RESOLUTION_ERROR', error: err.message, trust });\n    }\n    if (address === ethers.ZeroAddress) continue;\n    return cacheAddressResult(normalized, { success: true, name: normalized, system: nameSystem.id, address, record, trust: __weakestTrust(trusts) });\n  }\n  return cacheAddressResult(normalized, { ...noAddressResult(normalized), system: nameSystem.id, trust: __weakestTrust(trusts) });\n}",
        ],
      },
      // Main's adapter tells a name with no resolver apart for an address
      // record (`noResolver`), where it said `noRecord`.
      'ens/myotis-resolver.js': {
        edits: [
          ["    if (isResolverNotFoundError(err)) return { ...metadata, status: 'noRecord' };",
            "    if (isResolverNotFoundError(err)) return { ...metadata, status: method === 'addr' ? 'noResolver' : 'noRecord' };"],
        ],
        append: [],
      },
    },
  }),
  // Needs `evm-fallback` (PATCH_REQUIRES): the forward check is its
  // address lookup.
  'evm-reverse': () => ({
    text: 'An ENS primary name on an EVM chain other than 1 comes from the first of these reverses that names someone: the chain\'s own (ENSIP-19, `0x80000000 + chain`), the default reverse (`0x80000000`) and the Ethereum reverse (coin type 60, without the WNS and GNS fallback chain 1 has), each read as the chain\'s reverse is today, through the same method order. A name the chain\'s reverse verified is shown, as the Universal Resolver checked its chain record, unless the address is the zero address (which the address lookup counts as no record) or the name is a WNS or GNS name; any other claimed name (verified with another coin type, or claimed with `ReverseAddressMismatch`) is shown only if the address lookup for the chain (`evm-fallback`: the chain\'s record, the default one, the Ethereum address) gives this address, else it is UNVERIFIED; an unnormalized claim is UNVERIFIED with `unverifiedCause: "unnormalized"`, and a WNS or GNS claim UNVERIFIED, without a forward read. A read that names someone decides: a claim that fails, a conflict or an error stops the lookup; only no name (NO_REVERSE) moves on. A success names the reverse it used (`record`: `chain`, `default` or `ethereum`); a success, NO_REVERSE and UNVERIFIED carry the trust of the last read they rest on unless an earlier one has a lower level, then the first read with the lowest level, the forward check counting as one read with its answer\'s trust; a conflict or an error carries its own read\'s. Chain 1 is unchanged.',
    source: {
      'ens-resolver.js': {
        edits: [
          // One reverse (`__coinType`), uncached: the chain's read as today.
          ['async function doResolveEnsReverse(normalizedAddress, chainId = 1) {\n  const coinType = ensCoinType(chainId);\n  const cacheReverseResult = (name, result) => cacheAndLog(\n',
            'async function doResolveEnsReverse(normalizedAddress, chainId = 1, __coinType = null) {\n  if (chainId !== 1 && __coinType === null) {\n    return __evmReverse(normalizedAddress, chainId, (name, result) => cacheAndLog(ensReverseCache, chainCacheKey(name, chainId), result, result.name));\n  }\n  const coinType = __coinType ?? ensCoinType(chainId);\n  const cacheReverseResult = (name, result) => __coinType !== null ? result : cacheAndLog(\n'],
          // Off chain 1 the Ethereum reverse asks ENS alone, through Myotis
          // too, as the quorum's already does.
          ['result = await tryMyotisReverse(normalizedAddress, coinType);', 'result = await tryMyotisReverse(normalizedAddress, coinType, chainId !== 1);'],
          ['async function tryMyotisReverse(normalizedAddress, coinType = ETH_COIN_TYPE) {', 'async function tryMyotisReverse(normalizedAddress, coinType = ETH_COIN_TYPE, __ensOnly = false) {'],
          ['const result = await readMyotisReverse(normalizedAddress, coinType);', 'const result = await readMyotisReverse(normalizedAddress, coinType, __ensOnly);'],
          ['async function readMyotisReverse(normalizedAddress, coinType = ETH_COIN_TYPE) {', 'async function readMyotisReverse(normalizedAddress, coinType = ETH_COIN_TYPE, __ensOnly = false) {'],
          ['  if (coinType !== ETH_COIN_TYPE) return { ...noReverseResult(normalizedAddress), trust: ensTrust };',
            '  if (coinType !== ETH_COIN_TYPE || __ensOnly) return { ...noReverseResult(normalizedAddress), trust: ensTrust };'],
        ],
        append: [
          IS_NORMALIZED_NAME,
          [
            'async function __evmReverse(normalizedAddress, chainId, cacheReverseResult) {',
            "  const reads = [['chain', ensCoinType(chainId)], ['default', 0x80000000n], ['ethereum', ETH_COIN_TYPE]];",
            '  const trusts = [];',
            '  const unverified = (claim, detail) => unverifiedReverseResult(normalizedAddress, NAME_SYSTEMS.ens, claim, detail, __weakestTrust(trusts));',
            "  const named = (name, record) => ({ success: true, address: normalizedAddress, name, system: 'ens', record, trust: __weakestTrust(trusts) });",
            '  for (const [record, coinType] of reads) {',
            '    const result = await doResolveEnsReverse(normalizedAddress, chainId, coinType);',
            '    trusts.push(result.trust);',
            "    if (result.reason === 'NO_REVERSE') continue;",
            '    let claim;',
            '    if (result.success) {',
            "      if (record === 'chain' && normalizedAddress !== '0x' + '0'.repeat(40) && !nameSystemForName(result.name).contractAddress) {",
            '        return cacheReverseResult(normalizedAddress, named(result.name, record));',
            '      }',
            '      claim = result.name;',
            "    } else if (result.reason === 'UNVERIFIED' && result.claimedName && result.unverifiedCause === undefined) {",
            '      claim = result.claimedName;',
            "    } else if (result.reason === 'UNVERIFIED') {",
            '      return cacheReverseResult(normalizedAddress, { ...result, trust: __weakestTrust(trusts) });',
            '    } else {',
            '      return cacheReverseResult(normalizedAddress, result);',
            '    }',
            '    if (!__isNormalizedName(claim)) {',
            "      return cacheReverseResult(normalizedAddress, { ...unverified(claim, 'Reverse record for ' + normalizedAddress + \" claims a name that isn't normalized\"), unverifiedCause: 'unnormalized' });",
            '    }',
            '    const nameSystem = nameSystemForName(claim);',
            '    if (!nameSystem.contractAddress) {',
            '      const forward = await __evmAddress(claim, chainId, nameSystem, ethers.namehash(claim), (_name, answer) => answer);',
            '      trusts.push(forward.trust);',
            '      if (forward.success && forward.address.toLowerCase() === normalizedAddress) {',
            '        return cacheReverseResult(normalizedAddress, named(claim, record));',
            '      }',
            '    }',
            '    return cacheReverseResult(normalizedAddress, unverified(claim));',
            '  }',
            '  return cacheReverseResult(normalizedAddress, { ...noReverseResult(normalizedAddress), trust: __weakestTrust(trusts) });',
            '}',
          ].join('\n'),
        ],
      },
    },
  }),
  'tezos-expiry': () => ({
    text: 'Tezos expiries are read as RFC 3339; anything else is unreadable (NaN), as an unparsable date is today.',
    source: {
      'tezos-domains-resolver.js': {
        edits: [
          ['const expiresAt = expiry ? Date.parse(expiry) : Number.NaN;', 'const expiresAt = expiry ? __parseRfc3339(expiry) : Number.NaN;'],
          ["const expiryMs = Date.parse(result.expiry || '');", "const expiryMs = __parseRfc3339(result.expiry || '');"],
        ],
        append: [PARSE_RFC3339],
      },
    },
  }),
  'response-caps': (b) => ({
    text: `Answer bodies over ${b.answerBytes} bytes fail: an RPC answer as a network error (a provider failure), a quorum leg's gateway answer as too large (the next gateway), a Tezos node's as over the size limit (a failed endpoint). Verifier adapters' own CCIP keeps its 4 MiB cap.`,
    harness: ['rpc-answer-cap'],
    source: {
      'ens/ccip-fetch.js': {
        edits: [
          ["if (Number(response.headers.get('content-length')) > CCIP_MAX_RESPONSE_BYTES) {", "if (Number(response.headers.get('content-length')) > (deps.maxResponseBytes ?? CCIP_MAX_RESPONSE_BYTES)) {"],
          ['if (size > CCIP_MAX_RESPONSE_BYTES) {', 'if (size > (deps.maxResponseBytes ?? CCIP_MAX_RESPONSE_BYTES)) {'],
        ],
        append: [],
      },
      'ens-resolver.js': { edits: [[', ccipSignal);', ', ccipSignal, __legDeps);']], append: [LEG_DEPS, `__legDeps.maxResponseBytes = ${b.answerBytes};`] },
      'tezos-domains-resolver.js': { edits: [['const MAX_RPC_RESPONSE_BYTES = 5 * 1024 * 1024;', `const MAX_RPC_RESPONSE_BYTES = ${b.answerBytes};`]], append: [] },
    },
  }),
  'request-size': (b) => ({
    text: `A quorum leg's gateway request or CCIP callback whose payload, serialized (UTF-8) with a 4 KiB envelope, exceeds ${b.messageBytes} bytes is never sent: the gateway is skipped, and a callback fails its leg as CCIP_GATEWAY_FAILED.`,
    source: {
      'ens/ccip-fetch.js': {
        edits: [["      const url = template.replaceAll('{sender}', sender).replaceAll('{data}', data);\n",
          // Only where the legs pass a bound (deps): verifier adapters'
          // own CCIP is main's, unchanged.
          "      const url = template.replaceAll('{sender}', sender).replaceAll('{data}', data);\n      if (deps.maxRequestBytes != null && !__fits([url, template.includes('{data}') ? '' : JSON.stringify({ sender, data })], deps.maxRequestBytes)) throw new Error('CCIP request too large');\n"]],
        append: [FITS],
      },
      'ens-resolver.js': {
        edits: [
          [', ccipSignal);', ', ccipSignal, __legDeps);'],
          ["        const raw = await provider.call({\n          to: sender,\n          data: callback + abi.encode(['bytes', 'bytes'], [response, extraData]).slice(2),\n",
            `        if (!__fits([callback + abi.encode(['bytes', 'bytes'], [response, extraData]).slice(2)], ${b.messageBytes})) {\n          throw Object.assign(new Error('CCIP gateways unavailable or returned invalid data'), { code: 'CCIP_GATEWAY_FAILED' });\n        }\n        const raw = await provider.call({\n          to: sender,\n          data: callback + abi.encode(['bytes', 'bytes'], [response, extraData]).slice(2),\n`],
        ],
        append: [FITS, LEG_DEPS, `__legDeps.maxRequestBytes = ${b.messageBytes};`],
      },
    },
  }),
  'reply-size': (b) => ({
    text: `A result over ${b.replyBytes} bytes, serialized (UTF-8, as the core holds it: endpoints as references), is never cached, and its callers get "result too large".`,
    harness: ['reply-size'],
    source: {
      'ens-resolver.js': {
        edits: [HOST_SOURCES, ['  cache.set(normalized, { result, expiresAt: Date.now() + ttl });\n  capCache(cache);\n',
          `  if (__coreSize(result) <= ${b.replyBytes}) {\n    cache.set(normalized, { result, expiresAt: Date.now() + ttl });\n    capCache(cache);\n  }\n`]],
        append: [CORE_SIZE],
      },
      'tezos-domains-resolver.js': {
        edits: [HOST_SOURCES, [TEZOS_CACHE, `  if (__coreSize(result, endpoints) <= ${b.replyBytes}) {\n  ${TEZOS_CACHE.replaceAll('\n  ', '\n    ')}  }\n`]],
        append: [CORE_SIZE],
      },
    },
  }),
  'cache-bytes': (b) => ({
    text: `Each result cache also holds at most ${b.cacheBytes} bytes (UTF-8 key plus the result serialized as the core holds it), evicting as capCache does: expired entries first, then the oldest.`,
    source: {
      'ens-resolver.js': {
        edits: [HOST_SOURCES, ['  cache.set(normalized, { result, expiresAt: Date.now() + ttl });\n  capCache(cache);\n',
          `  cache.set(normalized, { result, expiresAt: Date.now() + ttl });\n  capCache(cache);\n  __capBytes(cache, ${b.cacheBytes});\n`]],
        append: [CORE_SIZE, CAP_BYTES],
      },
      'tezos-domains-resolver.js': {
        edits: [HOST_SOURCES, [TEZOS_CACHE, `${TEZOS_CACHE}  __capBytes(resultCache, ${b.cacheBytes}, endpoints);\n`]],
        append: [CORE_SIZE, CAP_BYTES],
      },
    },
  }),
  'reduced-quorum-wave': () => ({
    text: 'An agreement is verified only with the configured M (at least 2) of distinct agreeing endpoints, in any wave: a reduced first wave or a second wave after the first all errored agrees on fewer, and its answer is labelled unverified.',
    source: {
      'ens-resolver.js': {
        edits: [
          ["      resolverAddress: winningLeg.resolverAddress,\n      trust: trustFor('verified', agreedUrls.map(hostOf)),",
            "      resolverAddress: winningLeg.resolverAddress,\n      trust: trustFor(new Set(agreedUrls).size >= Math.max(desiredM, 2) ? 'verified' : 'unverified', agreedUrls.map(hostOf)),"],
          ["      error: firstAgreer?.error?.message,\n      trust: trustFor('verified', agreedUrls.map(hostOf)),",
            "      error: firstAgreer?.error?.message,\n      trust: trustFor(new Set(agreedUrls).size >= Math.max(desiredM, 2) ? 'verified' : 'unverified', agreedUrls.map(hostOf)),"],
        ],
        append: [],
      },
    },
  }),
  // The pooled agreement is labelled by reduced-quorum-wave's rule, which
  // the core applies to every agreement: through the trust builder, so the
  // patch composes with that deviation's and evm-fallback's edits.
  'cross-wave-agreement': () => ({
    text: 'After a first wave that settled with one answer, any endpoint left gets the second wave (not only M\' of them). A second wave that verifies on its own (it agreed with the configured M, at least 2, of distinct endpoints) is adopted, as the reference adopts it. Otherwise its answers join the first wave\'s, all at the anchor\'s block: if every answer is the same (data by its bytes, a negative by its reason), the distinct endpoints that gave it agree, verified only with the configured M (at least 2) of them; if any answer differs, in either wave, it is a conflict of both waves\' answers, and a prefetch the second wave kept is aborted. Joined waves\' trust queries both waves\' endpoints, with the first wave\'s M. A second wave with no answer leaves the first wave standing.',
    source: {
      'ens-resolver.js': {
        edits: [
          ["      const minRemaining = verdict.kind === 'all_errored' ? 1 : effectiveM;", '      const minRemaining = 1;'],
          ["        const secondAgreed =\n          secondWave.outcome.kind === 'agreed_data' ||\n          secondWave.outcome.kind === 'agreed_not_found';\n        if (verdict.kind === 'all_errored' || secondAgreed) {\n          wave = secondWave;\n        }\n",
            "        wave = verdict.kind === 'all_errored' ? secondWave : __poolWaves(wave, secondWave, desiredM);\n"],
          ['  return { outcome, results, byData, byNegative, queried, mUsed: m };', '  return { outcome, results, byData, byNegative, queried, mUsed: m, __prefetch: prefetchHandle };'],
          ['  const trustFor = (level, agreed, dissented = []) => buildTrust({\n    level,\n',
            "  const trustFor = (level, agreed, dissented = []) => buildTrust({\n    level: level === 'verified' && wave.__agreed && wave.__agreed.size < Math.max(desiredM, 2) ? 'unverified' : level,\n"],
        ],
        append: [`function __poolWaves(first, second, desiredM) {
  if (second.outcome.kind !== 'all_settled' && new Set(second.outcome.urls).size >= Math.max(desiredM, 2)) return second;
  const answered = (r) => r.status === 'data' || r.status === 'not_found';
  if (![...second.results.values()].some(answered)) return first;
  const results = new Map([...first.results, ...second.results]);
  const byData = new Map();
  const byNegative = new Map();
  for (const [url, r] of results) {
    if (r.status === 'data') {
      const bucket = byData.get(r.resolvedData) || new Set();
      bucket.add(url);
      byData.set(r.resolvedData, bucket);
    } else if (r.status === 'not_found') {
      const reason = r.reason || 'NO_RESOLVER';
      const bucket = byNegative.get(reason) || new Set();
      bucket.add(url);
      byNegative.set(reason, bucket);
    }
  }
  let outcome = { kind: 'all_settled' };
  if (byData.size === 1 && byNegative.size === 0) {
    const [[bytes, urls]] = byData;
    outcome = { kind: 'agreed_data', bytes, urls: Array.from(urls) };
  } else if (byData.size === 0 && byNegative.size === 1) {
    const [[reason, urls]] = byNegative;
    outcome = { kind: 'agreed_not_found', reason, urls: Array.from(urls) };
  }
  if (outcome.kind !== 'agreed_data' && second.__prefetch) {
    try { second.__prefetch.abort(); } catch { /* never propagate */ }
  }
  const pooled = { outcome, results, byData, byNegative, queried: [...first.queried, ...second.queried], mUsed: first.mUsed };
  if (outcome.kind !== 'all_settled') pooled.__agreed = new Set(outcome.urls);
  return pooled;
}`],
      },
    },
  }),
  'decode-budget': (b) => ({
    text: `An OffchainLookup whose decoded strings and bytes exceed ${b.decodeBytes} bytes is malformed, failing as an ABI decode does (BUFFER_OVERRUN).`,
    source: {
      'ens-resolver.js': {
        edits: [["        ['address', 'string[]', 'bytes', 'bytes4', 'bytes'], '0x' + data.slice(10)\n      );\n",
          `        ['address', 'string[]', 'bytes', 'bytes4', 'bytes'], '0x' + data.slice(10)\n      );\n      __decodeBudget(urls, callData, extraData, ${b.decodeBytes});\n`]],
        append: [`function __decodeBudget(urls, callData, extraData, limit) {
  let out = (callData.length - 2) / 2 + (extraData.length - 2) / 2;
  for (let i = 0; i < urls.length; i += 1) {
    // A URL that won't decode (bad UTF-8) is unreadable here, so it isn't
    // counted, though the core counts its bytes; it fails where the
    // gateway loop reaches it. No vector puts one near the budget.
    try { out += Buffer.byteLength(urls[i], 'utf8'); } catch { /* see above */ }
  }
  if (out > limit) throw ethers.makeError('decode budget exceeded', 'BUFFER_OVERRUN');
}`],
      },
    },
  }),
  'admission': (b) => ({
    text: `Admission: at most ${b.sessions} running sessions, ${b.callers} waiting callers and ${b.callersPerSession} callers per session; a caller over a limit, a cache hit included, is answered busy at once.`,
    source: {
      'ens-resolver.js': {
        edits: [
          ['  const key = chainCacheKey(normalized, chainId);\n  const cached = cache.get(key);\n',
            `  if (__admission.callers >= ${b.callers}) throw __busy();\n  const key = chainCacheKey(normalized, chainId);\n  const cached = cache.get(key);\n`],
          ['    log.info(`[ens] ${label} joining in-flight resolution for ${nameForLog(normalized)}`);\n    return existing;\n',
            `    log.info(\`[ens] \${label} joining in-flight resolution for \${nameForLog(normalized)}\`);\n    if ((__admission.joined.get(existing) ?? 0) >= ${b.callersPerSession}) throw __busy();\n    return __admit(existing);\n`],
          ['  let promise;\n  promise = resolveAcrossStableLifecycle(', `  if (__admission.sessions.size >= ${b.sessions}) throw __busy();\n  let promise;\n  promise = resolveAcrossStableLifecycle(`],
          ['  inFlightResolves.set(dedupKey, promise);\n  return promise;\n', '  inFlightResolves.set(dedupKey, promise);\n  __admission.sessions.add(promise);\n  const __end = () => __admission.sessions.delete(promise);\n  promise.then(__end, __end);\n  return __admit(promise);\n'],
        ],
        // Sessions and their callers by identity: a session the in-flight
        // table retired (a lifecycle change) still runs, and counts.
        append: [`var __admission = { callers: 0, sessions: new Set(), joined: new Map() };
function __busy() {
  return Object.assign(new Error('busy'), { protocol: 'busy' });
}
function __admit(session) {
  __admission.callers += 1;
  __admission.joined.set(session, (__admission.joined.get(session) ?? 0) + 1);
  const leave = () => {
    __admission.callers -= 1;
    __admission.joined.set(session, __admission.joined.get(session) - 1);
  };
  session.then(leave, leave);
  return session;
}`],
      },
    },
  }),
  'memory-budgets': (b) => ({
    text: `A session is charged for its name's copies (8 per byte of its in-flight key) as it starts, its requests (endpoint and body) as it makes them, and its answers as they arrive, at what their parsed JSON can hold: twice their bytes, 88 per JSON value or key and 80 per escaped surrogate. An anchor answer (eth_blockNumber, eth_getBlockByNumber) is charged only until it is read, which is at once. One an answer takes past ${b.sessionBytes} bytes ends at once: its callers get "budget", the answer is dropped, its outstanding I/O is cancelled and it makes no more. The patch holds for one step with one content lookup on JSON-RPC alone, without redirects or 429s, ended by an answer crossing (enforced); the core's replies, aliasing decodes and its refusal of one answer over ${b.answerChargeBytes} bytes are its own tests.`,
    harness: ['memory-budgets'],
  }),
  'overall-deadline': (b) => ({
    text: `A session ends ${b.deadlineMs} ms after it starts: its callers get deadline, its outstanding I/O is cancelled, and it makes no more. The reference's abandoned work can't be stopped, only cut off from I/O, so the patch holds only for one step with one call (enforced); that nothing is cached is the core's own test.`,
    harness: ['overall-deadline'],
  }),
  'endpoint-retention': (b) => ({
    text: `Quarantine state is kept for the ${b.retiredEndpoints} most recently retired endpoints; an older one's is dropped, so re-adding it starts clean. Endpoints retire at each configuration (the harness's world changes), as the core's naming.configure does, whether or not a lookup reshuffles the pool.`,
    harness: ['endpoint-retention'],
    source: {
      'ens-resolver.js': {
        edits: [],
        append: [`var __previous = null;
var __retired = [];
function __retire(effective, n) {
  for (const url of __previous ?? []) {
    if (!effective.includes(url) && !__retired.includes(url)) __retired.push(url);
  }
  __retired = __retired.filter((url) => !effective.includes(url));
  while (__retired.length > n) quarantine.delete(__retired.shift());
  __previous = effective;
}
module.exports.__configure = () => __retire(getEffectiveRpcEndpoints(), ${b.retiredEndpoints});`],
      },
    },
  }),
  'random-streams': () => ({
    text: "ethers' 429 back-off draws from its own stream (main's), not the shuffle's.",
    harness: ['random-streams'],
  }),
  'abandoned-exchanges': () => ({
    text: 'A leg the wave stopped waiting for is cancelled: whatever it settles to afterwards leaves quarantine alone.',
    source: {
      'ens-resolver.js': {
        edits: [
          ['    for (const fn of cancelToken.cleanups) fn();', '    cancelToken.abandoned = true;\n    for (const fn of cancelToken.cleanups) fn();'],
          ["    markProviderSuccess(url);\n    return { url, status: 'data'", "    if (!cancelToken?.abandoned) markProviderSuccess(url);\n    return { url, status: 'data'"],
          ["      markProviderSuccess(url);\n      return { url, status: 'error', error: err };", "      if (!cancelToken?.abandoned) markProviderSuccess(url);\n      return { url, status: 'error', error: err };"],
          ["      markProviderSuccess(url);\n      return { url, status: 'not_found', reason: 'NO_RESOLVER' };", "      if (!cancelToken?.abandoned) markProviderSuccess(url);\n      return { url, status: 'not_found', reason: 'NO_RESOLVER' };"],
          ["      markProviderFailure(url);\n      return { url, status: 'error', error: err };", "      if (!cancelToken?.abandoned) markProviderFailure(url);\n      return { url, status: 'error', error: err };"],
          ["    markProviderSuccess(url);\n    return { url, status: 'not_found', reason: 'NO_CONTENTHASH', error: err };", "    if (!cancelToken?.abandoned) markProviderSuccess(url);\n    return { url, status: 'not_found', reason: 'NO_CONTENTHASH', error: err };"],
        ],
        append: [],
      },
    },
  }),
  'verified-failure-text': () => ({
    text: 'A verified operation that fails reaches the core as its class alone, and the method throws "verified call failed: <class>"; an invalid_argument for a name with a label over 255 bytes is dnsEncode\'s, whose message the core rebuilds.',
    harness: ['verified-failure-text'],
  }),
  'null-block-hash': () => ({
    text: 'A null block hash fails like a missing block: out of the hash vote (and quarantined), and the single-source anchor fails.',
    source: {
      'ens-resolver.js': {
        edits: [
          ['    if (!block) throw new Error(`block ${blockNumber} not available`);\n    return block.hash;',
            '    if (!block || block.hash == null) throw new Error(`block ${blockNumber} not available`);\n    return block.hash;'],
          ['    if (!block) throw new Error(`block ${targetNumber} not available`);\n    return { number: targetNumber, hash: block.hash };',
            '    if (!block || block.hash == null) throw new Error(`block ${targetNumber} not available`);\n    return { number: targetNumber, hash: block.hash };'],
        ],
        append: [],
      },
    },
  }),
  'prefetch-set': (b) => ({
    text: `A prefetch is kept after agreed_data in a set of ${b.prefetches}; past that the oldest is aborted.`,
    source: {
      'ens-resolver.js': {
        edits: [["  if (outcome.kind !== 'agreed_data' && prefetchHandle) {\n    try { prefetchHandle.abort(); } catch { /* never propagate */ }\n  }\n",
          `  if (outcome.kind !== 'agreed_data' && prefetchHandle) {\n    try { prefetchHandle.abort(); } catch { /* never propagate */ }\n  } else if (prefetchHandle && prefetchHandle !== NOOP_PREFETCH) __keepPrefetch(prefetchHandle, ${b.prefetches});\n`]],
        // `settled` is the harness handle's: a prefetch that finished
        // leaves the set, as its request completes in the core.
        append: ['var __kept = [];\nfunction __keepPrefetch(handle, n) {\n  __kept = __kept.filter((kept) => !kept.settled);\n  if (handle.settled) return;\n  __kept.push(handle);\n  while (__kept.length > n) __kept.shift().abort();\n}'],
      },
    },
  }),
};

// Reference patches (design 0004, Reference patches): a rule
// freedom-browser's main took after the pinned commit, applied to the pinned
// resolver in memory, so a scenario that names it records main's behaviour
// without moving the pin. Unlike a deviation's, the core agrees with main:
// a scenario names one in `patches` and no `deviation`. It records its
// patches and the unpatched reference's results (`unpatched`), and
// generation fails unless the reference patch changes its results or its
// I/O on its own.
//
// `no-colibri-names` is main's #1076 (NO_COLIBRI_NAMES_REF below): Colibri
// is no name-resolution method. Colibri 3.0.3 runs a lookup's eth_call on
// contract code from one of its public eth_rpc servers, unchecked against
// the proven code hash, and a call that reads no storage gets no proof. Its
// edits are main's resolver lines without their comments: `colibri` leaves
// the known methods, so an order skips it; a legacy Colibri primary, and an
// order that names no other method, take Myotis and then the quorum; and
// `resolveWithMethod` and `resolveEnsReverseWithMethod` lose their Colibri
// branches. Main deletes the Colibri paths they called (tryColibriPath,
// tryColibriReverse, buildColibriTrust); here they stay, unreachable.
const NO_COLIBRI_NAMES_REF = 'freedom-browser #1082 at 0da2215b';
const REFERENCE_PATCHES = {
  'no-colibri-names': () => ({
    reference: true,
    text: `Colibri answers no ENS, reverse or NameNFT lookup (main's #1076, ${NO_COLIBRI_NAMES_REF}): an order that names it skips it, and the next method answers with its own label; a legacy Colibri primary, or an order with no other method, takes Myotis and then the quorum.`,
    source: {
      'ens-resolver.js': {
        edits: [
          ["const RESOLUTION_METHOD_IDS = new Set(['myotis', 'colibri', 'quorum', 'direct']);",
            "const RESOLUTION_METHOD_IDS = new Set(['myotis', 'quorum', 'direct']);"],
          ["  const primary = ['colibri', 'quorum', 'direct'].includes(verification.primary)\n    ? verification.primary\n    : 'colibri';\n  return {\n    order: [...new Set(['myotis', primary, ...(primary === 'quorum' ? [] : ['quorum'])])],",
            "  const primary = verification.primary === 'direct' ? 'direct' : 'quorum';\n  return {\n    order: [...new Set(['myotis', primary, 'quorum'])],"],
          ["  if (method === 'colibri') {\n    return tryColibriPath(normalizedName, callData, callResolver, nameSystem);\n  }\n", ''],
          ["  if (method === 'colibri') return tryColibriReverse(normalizedAddress, coinType);\n\n", ''],
        ],
        append: [],
      },
    },
  }),
};
Object.assign(PATCHES, REFERENCE_PATCHES);

// A patch whose code calls another's: a scenario names both.
const PATCH_REQUIRES = { 'evm-reverse': ['evm-fallback'] };

/** A scenario's patches, resolved against its bounds. */
function patchesOf(scenario) {
  const bounds = { ...BOUNDS, ...(scenario.world?.bounds ?? {}) };
  const ids = scenario.patches ?? [];
  return ids.map((id) => {
    if (!PATCHES[id]) throw new Error(`scenario ${scenario.id}: unknown patch ${id}`);
    for (const needed of PATCH_REQUIRES[id] ?? []) {
      if (!ids.includes(needed)) throw new Error(`scenario ${scenario.id}: patch ${id} needs ${needed}`);
    }
    return { id, ...PATCHES[id](bounds) };
  });
}

/**
 * The revert data a verifier adapter's error carries, as main sends it:
 * bytes the core can read (`0x` and whole bytes), checked in constant stack
 * as main's isHexData does; anything else is a failure, classed as usual
 * (freedom-browser#670).
 */
function revertData(err) {
  const data = err?.data ?? err?.info?.error?.data;
  const bytes =
    typeof data === 'string' &&
    data.startsWith('0x') &&
    data.length % 2 === 0 &&
    !/[^0-9a-fA-F]/.test(data.slice(2));
  return bytes ? data : null;
}

function describe(value) {
  return JSON.parse(JSON.stringify(value, (_k, v) => (v === undefined ? { $undefined: true } : v)));
}

/**
 * Loads a fresh copy of a src/main module. `stubs` maps module paths
 * (relative to src/main, without .js) to stand-ins, whoever requires them;
 * the module is registered in the module cache so lazy dependents (the
 * Myotis and Colibri adapters) see this same instance. `restore` removes
 * the hook and evicts every checkout module under src/, so no state
 * survives into the next scenario; a failed load restores before throwing.
 */
function loadModule(checkout, stubs, file, wrappers = {}, sources = {}) {
  const src = path.join(checkout, 'src');
  const main = path.join(src, 'main');
  const filename = path.join(main, file);
  // `sources` maps module paths to a deviation's source patch (see
  // PATCHES): each edit's text must occur exactly once.
  const patchBy = new Map(Object.entries(sources).map(([rel, patch]) => [path.join(main, rel), patch]));
  const sourceOf = (name) => {
    const text = fs.readFileSync(name, 'utf8');
    const patch = patchBy.get(name);
    return patch ? patchedSource(text, patch, path.relative(main, name)) : text;
  };
  const compiled = (name, parent) => {
    if (!Module._cache[name]) {
      const mod = new Module(name, parent);
      mod.filename = name;
      mod.paths = Module._nodeModulePaths(path.dirname(name));
      Module._cache[name] = mod;
      mod._compile(sourceOf(name), name);
      mod.loaded = true;
    }
    return Module._cache[name].exports;
  };
  const byPath = new Map(Object.entries(stubs).map(([rel, stub]) => [path.join(main, `${rel}.js`), stub]));
  // `wrappers` maps module paths to functions of the real exports: the real
  // module loads, and its dependents get the wrapped exports.
  const wrapBy = new Map(Object.entries(wrappers).map(([rel, wrap]) => [path.join(main, `${rel}.js`), wrap]));
  const wrapped = new Map();
  const evict = () => {
    for (const key of Object.keys(Module._cache)) if (key.startsWith(src + path.sep)) delete Module._cache[key];
  };
  const originalLoad = Module._load;
  const restore = () => {
    Module._load = originalLoad;
    evict();
  };
  Module._load = function load(request, parent, isMain) {
    if (request === 'electron' && parent?.filename?.startsWith(checkout)) return stubs.electron;
    if (parent?.filename?.startsWith(main)) {
      let resolved = null;
      try {
        resolved = Module._resolveFilename(request, parent, isMain);
      } catch {
        resolved = null;
      }
      if (resolved && byPath.has(resolved)) return byPath.get(resolved);
      const load = () => (patchBy.has(resolved) ? compiled(resolved, parent) : originalLoad.call(this, request, parent, isMain));
      if (resolved && wrapBy.has(resolved)) {
        if (!wrapped.has(resolved)) wrapped.set(resolved, wrapBy.get(resolved)(load()));
        return wrapped.get(resolved);
      }
      if (resolved && patchBy.has(resolved)) return load();
    }
    return originalLoad.call(this, request, parent, isMain);
  };
  try {
    evict();
    return { exports: compiled(filename, null), restore };
  } catch (err) {
    restore();
    throw err;
  }
}

/** A module's source with a deviation's edits applied (see PATCHES). */
function patchedSource(source, patch, file) {
  let text = source;
  for (const [find, replace] of patch.edits) {
    const count = text.split(find).length - 1;
    if (count !== 1) throw new Error(`patch for ${file}: ${count} matches for ${JSON.stringify(find)}`);
    text = text.replace(find, () => replace);
  }
  return patch.append.length > 0 ? `${text}\n${patch.append.join('\n')}\n` : text;
}

/**
 * Runs one scenario and returns its record. Every global it changes
 * (environment, Math.random, ethers' transport, timers and Date, the
 * module loader) is restored on every path, setup failures included. The
 * scenario object is never modified.
 */
async function runScenario(checkout, ethers, FakeTimers, scenario) {
  const system = scenario.system ?? 'ens';
  const world = structuredClone(scenario.world);
  const bounds = { ...BOUNDS, ...(world.bounds ?? {}) };
  const patches = patchesOf(scenario);
  const harnessPatch = (name) => patches.some((patch) => patch.harness?.includes(name));
  for (const name of ['overall-deadline', 'memory-budgets']) {
    if (harnessPatch(name) && (scenario.steps.length !== 1 || (scenario.steps[0].calls ?? [null]).length !== 1)) {
      throw new Error(`scenario ${scenario.id}: ${name} holds for one step with one call`);
    }
  }
  const sources = {};
  for (const patch of patches) {
    for (const [file, { edits, append }] of Object.entries(patch.source ?? {})) {
      sources[file] ??= { edits: [], append: [] };
      // Patches may share an edit or a helper (the legs' deps): once each.
      const same = (a, b) => JSON.stringify(a) === JSON.stringify(b);
      for (const edit of edits) if (!sources[file].edits.some((e) => same(e, edit))) sources[file].edits.push(edit);
      for (const code of append) if (!sources[file].append.includes(code)) sources[file].append.push(code);
    }
  }
  // Every patch applies and compiles before the scenario runs: a module
  // the resolver loads lazily would otherwise fail inside a fallback path.
  for (const [file, patch] of Object.entries(sources)) {
    const name = path.join(checkout, 'src', 'main', file);
    vm.compileFunction(patchedSource(fs.readFileSync(name, 'utf8'), patch, file), ['exports', 'require', 'module', '__filename', '__dirname'], { filename: name });
  }
  const io = [];
  const violations = [];
  const listeners = [];
  let myotisEpoch = 1;
  let stepIndex = -1;
  let http = 0;
  let clock = null;
  const now = () => Date.now() - EPOCH;
  const hostOf = (url) => new URL(url).host;
  // The world's own entries only: a host named like an Object property
  // (constructor, __proto__) is undeclared unless the world lists it.
  const listed = (host) => world.hosts != null && Object.hasOwn(world.hosts, host);
  const plan = (host) => (listed(host) ? world.hosts[host] : {}) || {};
  // An endpoint, or a host a scripted redirect leads to (`world.hosts`).
  const declared = (host) => (world.endpoints ?? []).some((url) => hostOf(url) === host) || listed(host);
  // HTTP requests each host has had, for scripted status sequences.
  const sent = new Map();
  // An exchange a verifier operation makes inside main's adapter is that
  // operation's business: it carries the operation's id as `within`.
  // Steps whose session met its deadline (deviation `overall-deadline`):
  // their work makes no more I/O.
  const deadSteps = new Set();
  // Deviation `memory-budgets`: the step's one session's charge, and how
  // to end it.
  let charged = 0;
  let endSession = null;
  // Ends the step's session now: its callers get `error`, its open I/O is
  // cancelled, and it makes no more.
  const endStep = (step, error, except = []) => {
    deadSteps.add(step);
    for (const item of io) if (item.step === step && item.outcome === 'open' && item.kind !== 'event' && !except.includes(item)) close(item, 'cancelled');
    endSession?.(error);
  };
  const record = (entry, op = insideOperation.getStore()?.op) => {
    if (deadSteps.has(stepIndex)) return null;
    if (harnessPatch('memory-budgets') && !['rpc', 'event'].includes(entry.kind)) {
      violations.push(`memory-budgets: the patch counts JSON-RPC alone, not ${entry.kind}`);
    }
    const within = op;
    const item = { id: io.length, step: stepIndex, t: now(), ...entry, ...(within === undefined ? {} : { within }), end: null, outcome: 'open' };
    io.push(item);
    return item;
  };
  const close = (item, outcome) => {
    if (item.outcome !== 'open') return;
    item.outcome = outcome;
    item.end = now();
  };

  // A call's kind: the UR's resolve (by its inner call) or reverse, a CCIP
  // callback, or a WNS/GNS NameNFT call ('wns:addr', say).
  const callKind = (to, data) => {
    const target = String(to).toLowerCase();
    if (target === WNS || target === GNS) return `${target === WNS ? 'wns' : 'gns'}:${SELECTORS[data.slice(0, 10)] ?? 'unknown'}`;
    if (data.startsWith('0x9061b923')) {
      const [, inner] = ethers.AbiCoder.defaultAbiCoder().decode(['bytes', 'bytes'], '0x' + data.slice(10));
      return `resolve:${SELECTORS[inner.slice(0, 10)] ?? 'unknown'}`;
    }
    return data.startsWith('0x5d78a217') ? 'reverse' : 'callback';
  };
  // A UR resolve of addr(bytes32,uint256), or a UR reverse, by its coin
  // type ('resolve:addr-multicoin:2147483748', 'reverse:60', say): a world
  // can script the chain's record, or reverse, and the default one apart.
  // Only for picking an answer; the recorded kind stays `callKind`'s.
  const coinKind = (to, data) => {
    const kind = callKind(to, data);
    if (kind === 'reverse') {
      const [, coin] = ethers.AbiCoder.defaultAbiCoder().decode(['bytes', 'uint256'], '0x' + data.slice(10));
      return `${kind}:${coin}`;
    }
    if (kind !== 'resolve:addr-multicoin') return null;
    const [, inner] = ethers.AbiCoder.defaultAbiCoder().decode(['bytes', 'bytes'], '0x' + data.slice(10));
    return `${kind}:${BigInt('0x' + inner.slice(74))}`;
  };
  const pickAnswer = (tables, kind, coin = null) => {
    const general = kind.startsWith('resolve:') ? 'resolve' : kind;
    for (const table of tables) {
      const answer = (coin === null ? undefined : table?.[coin]) ?? table?.[kind] ?? table?.[general] ?? table?.['*'];
      if (answer) return answer;
    }
    return null;
  };

  // JSON-RPC endpoints, behind ethers' FetchRequest transport.
  const block = (n, fork, nullHash) => ({
    number: ethers.toQuantity(n), hash: nullHash ? null : ethers.id(`${fork ? 'fork' : 'block'}${n}`), parentHash: ethers.id(`parent${n}`),
    timestamp: '0x1', nonce: '0x0000000000000000', difficulty: '0x0', gasLimit: '0x1', gasUsed: '0x0',
    miner: '0x' + '00'.repeat(20), extraData: '0x', baseFeePerGas: '0x1', transactions: [],
  });
  const unscripted = (what) => {
    violations.push(what);
    return { error: { code: -32601, message: 'unscripted' } };
  };
  const answerRpc = (host, r) => {
    const p = plan(host);
    switch (r.method) {
      case 'eth_chainId':
        return { result: '0x1' };
      case 'eth_blockNumber':
        return { result: ethers.toQuantity(p.head ?? HEAD) };
      case 'eth_getBlockByNumber': {
        const tag = r.params[0];
        const n = tag === 'finalized' ? (p.finalized ?? (p.head ?? HEAD) - 64) : Number(tag);
        if (!Number.isSafeInteger(n)) return unscripted(`block ${tag} at ${host}`);
        return { result: block(n, p.fork, p.nullHash) };
      }
      case 'eth_call': {
        const { to, data } = r.params[0];
        const kind = callKind(to, data);
        const answer = pickAnswer([p.calls, world.calls], kind, coinKind(to, data));
        if (!answer) return unscripted(`${kind} call to ${host}`);
        if (answer.rpc_error) return { error: answer.rpc_error, delay: answer.delay };
        if (answer.hang) return { hang: true };
        return { result: answer.data, delay: answer.delay };
      }
      default:
        return unscripted(`${r.method} at ${host}`);
    }
  };
  // ethers' native getUrl, observably: a cancel rejects CANCELLED on the
  // next tick (its listeners run from setTimeout 0) and a reply that finds
  // the signal cancelled rejects too; req.timeout is an inactivity timer
  // that rejects TIMEOUT. Neither stops the HTTP exchange itself (ethers
  // passes its AbortSignal under an option Node ignores), so an entry's
  // outcome follows the exchange and `rejected` records the promise.
  // One FetchRequest's exchanges (its redirects and 429 retries) share
  // its cancel signal: `chain` numbers them by it, so a replay consumes a
  // chain's own exchanges even when chains meet at one host.
  const chains = new WeakMap();
  let nextChain = 0;
  const chainOf = (signal) => {
    if (!signal) return ++nextChain;
    if (!chains.has(signal)) chains.set(signal, ++nextChain);
    return chains.get(signal);
  };
  const rpcTransport = (req, signal) => {
    if (signal?.cancelled) return Promise.reject(ethers.makeError('request cancelled before sending', 'CANCELLED'));
    const host = hostOf(req.url);
    http += 1;
    const chain = chainOf(signal);
    const body = JSON.parse(Buffer.from(req.body).toString());
    const batch = Array.isArray(body) ? body : [body];
    const entries = batch.map((r) => record({
      kind: 'rpc', host, http, chain, method: r.method, params: r.params,
      ...(r.method === 'eth_call' ? { call: callKind(r.params[0].to, r.params[0].data) } : {}),
    }));
    if (entries.includes(null)) return new Promise(() => {});
    if (!declared(host)) violations.push(`undeclared RPC endpoint ${host}`);
    if (harnessPatch('memory-budgets')) {
      charged += Buffer.byteLength(req.url) + Buffer.byteLength(Buffer.from(req.body).toString());
      if (charged > bounds.sessionBytes) violations.push('memory-budgets: a request crossed the budget; pick a bound an answer crosses');
    }
    const p = plan(host);
    // `statuses`: this host's first requests get these statuses (a 3xx
    // redirects to `location`), then answers as usual.
    const nth = sent.get(host) ?? 0;
    sent.set(host, nth + 1);
    const scripted = p.statuses?.[nth];
    const answers = p.status || scripted ? [] : batch.map((r) => ({ id: r.id, ...answerRpc(host, r) }));
    return new Promise((resolve, reject) => {
      let settled = false;
      const fail = (message, code) => {
        if (settled) return;
        settled = true;
        for (const item of entries) item.rejected = { at: now(), code };
        reject(ethers.makeError(message, code));
      };
      signal?.addListener(() => fail('request cancelled', 'CANCELLED'));
      // Node's socket timer is off at zero.
      const inactivity = req.timeout > 0 ? setTimeout(() => fail('request timeout', 'TIMEOUT'), req.timeout) : null;
      if (p.hang || answers.some((a) => a.hang)) return;
      // A scripted answer's own `delay` beats the host's.
      const delay = Math.max(-1, ...answers.map((a) => a.delay ?? -1));
      setTimeout(() => {
        // Cancelled at a session's deadline: the exchange never answers.
        if (entries.every((item) => item.outcome === 'cancelled')) return;
        clearTimeout(inactivity);
        for (const item of entries) close(item, 'answered');
        // `pad` grows each answer by a member JSON-RPC readers ignore.
        const padding = p.pad ? { pad: 'x'.repeat(p.pad) } : {};
        const out = answers.map(({ id, result, error }) => (error ? { jsonrpc: '2.0', id, error, ...padding } : { jsonrpc: '2.0', id, result, ...padding }));

        const redirect = scripted >= 300 && scripted < 400;
        const answer = scripted
          ? { status: scripted, body: '', ...(redirect ? { location: p.location } : {}) }
          : p.status
            ? { status: p.status, body: 'unavailable' }
            : { status: 200, body: JSON.stringify(Array.isArray(body) ? out : out[0]) };
        for (const item of entries) item.answer = answer;
        if (signal?.cancelled) {
          fail('cancelled', 'CANCELLED');
          return;
        }
        // Deviation `memory-budgets`: an answer that crosses the budget is
        // dropped, and the session ends.
        if (harnessPatch('memory-budgets')) {
          // The core charges one exchange's final answer: a hop or a retry
          // isn't a modelled one.
          if (redirect || answer.status === 429) violations.push('memory-budgets: the patch models no redirects or 429s');
          const bytes = Buffer.byteLength(answer.body);
          const surrogates = (answer.body.match(/\\u[dD][89a-fA-F]/g) || []).length;
          const charge = 2 * bytes + 88 * __jsonValues(answer.body, bytes) + 80 * surrogates;
          if (charge > bounds.answerChargeBytes) violations.push('memory-budgets: an answer over the per-answer allowance is the core\'s own test');
          charged += charge;
          if (charged > bounds.sessionBytes) {
            endStep(entries[0].step, new Error('budget'), entries);
            return;
          }
          // An anchor answer's charge goes as it is read, at once.
          if (batch.every((r) => r.method === 'eth_blockNumber' || r.method === 'eth_getBlockByNumber')) charged -= charge;
        }
        // Deviation `response-caps`: main delivers the body, and the core
        // refuses it as a transport failure.
        if (harnessPatch('rpc-answer-cap') && Buffer.byteLength(answer.body) > bounds.answerBytes) {
          fail('response too large', 'NETWORK_ERROR');
          return;
        }
        if (settled) return;
        settled = true;
        const headers = answer.location ? { location: answer.location } : p.status || scripted ? {} : { 'content-type': 'application/json' };
        resolve({ statusCode: answer.status, statusMessage: answer.status === 200 ? 'OK' : 'Unavailable', headers, body: Buffer.from(answer.body) });
      }, delay >= 0 ? delay : p.delay ?? 10);
    });
  };

  // CCIP gateways, through a fake electron.net ClientRequest: abort()
  // cancels delivery and is recorded; a response arrives whole.
  const netRequest = (options) => {
    const req = new EventEmitter();
    const headers = {};
    let body = null;
    let item = null;
    let timer = null;
    req.setHeader = (name, value) => { headers[name.toLowerCase()] = value; };
    req.write = (chunk) => { body = String(chunk); };
    req.abort = () => {
      if (!item || item.outcome !== 'open') return;
      clearTimeout(timer);
      close(item, 'cancelled');
      req.emit('abort');
      req.emit('close');
    };
    req.end = () => {
      const host = hostOf(options.url);
      const g = world.gateways?.[host];
      item = record({
        kind: 'gateway', host, method: options.method, url: options.url, headers, body,
        flags: Object.fromEntries(GATEWAY_FLAGS.map((flag) => [flag, options[flag]])),
      });
      if (!item) return;
      if (!g) violations.push(`undeclared gateway ${host}`);
      if (!g || g.hang) return;
      timer = setTimeout(() => {
        if (item.outcome !== 'open') return;
        if (g.redirect) {
          item.answer = { redirect: g.redirect };
          close(item, 'redirected');
          req.emit('redirect', 302, options.method, g.redirect, { location: [g.redirect] });
          return;
        }
        item.answer = { status: g.status ?? 200, body: g.body ?? JSON.stringify({ data: '0x' }) };
        close(item, 'answered');
        const res = new EventEmitter();
        Object.assign(res, { statusCode: g.status ?? 200, statusMessage: 'OK', headers: {}, pause() {}, resume() {}, destroy() {} });
        req.emit('response', res);
        res.emit('data', Buffer.from(item.answer.body));
        res.emit('end');
      }, g.delay ?? 10);
    };
    return req;
  };

  // Verifiers: { data } is proven return data, { revert } proven revert
  // data, { unavailable: true } a verifier that cannot answer.
  const verified = (source, state, to, data, op) => {
    const kind = callKind(to, data);
    const item = record({ kind: 'verified', host: source, method: 'eth_call', params: [{ to, data }, 'latest'], call: kind }, op);
    const answer = pickAnswer([state.calls], kind, coinKind(to, data));
    if (!answer) violations.push(`unscripted ${kind} call to ${source}`);
    return new Promise((resolve) => setTimeout(() => {
      item.answer = answer?.data ? { data: answer.data } : answer?.revert ? { revert: answer.revert } : { unavailable: true };
      close(item, 'answered');
      resolve(answer ?? {});
    }, state.delay ?? 10));
  };
  const myotis = () => world.myotis ?? {};
  const colibri = () => world.colibri ?? {};
  // A verifier adapter's whole operation, as design 0004's shell.verified
  // carries it: its params, and its outcome without text (a result, the
  // proven revert data, or a failure class).
  const insideOperation = new AsyncLocalStorage();
  const failureClass = (err) => {
    // myotisManager's verifiedRequest: Myotis' state changed while a raw
    // request was running.
    if (err?.code === 'MYOTIS_UNAVAILABLE') return 'lifecycle';
    if (err?.code === 'TIMEOUT') return 'timeout';
    // ethers' own argument check inside the adapter (dnsEncode's label
    // limit, for one).
    if (err?.code === 'INVALID_ARGUMENT') return 'invalid_argument';
    return 'error';
  };
  // The core's text for a failed operation (deviation
  // `verified-failure-text`).
  // Only an ENS forward operation through universalResolverCall (Myotis'
  // record, Colibri's `ur` resolver) dnsEncodes its name first, so only
  // there is an invalid_argument for an over-long label that refusal.
  const __verifiedFailure = (failure, host, op, params, err) => {
    const name = params.name;
    const overLong = typeof name === 'string' && name.split('.').some((label) => Buffer.byteLength(label, 'utf8') > 255);
    const encodes = (host === 'myotis' && op === 'record' && params.method !== 'reverse') || (host === 'colibri' && op === 'resolve' && !params.nameNft);
    return failure === 'invalid_argument' && overLong && encodes ? err : new Error(`verified call failed: ${failure}`);
  };
  const revertOf = revertData;
  // `toAnswer` maps a returned value to the recorded reply (default: the
  // value itself). The reply is the outcome the reference receives: main
  // runs no epoch check of its own, so a success that crossed an
  // availability change is still a success, and the caller's own check
  // (tryMyotisPath's) decides (design 0004, Verified operations).
  const operation = (host, op, params, run, toAnswer = (value) => ({ result: describe(value) })) => {
    const item = record({ kind: 'verified-op', host, op, params });
    return insideOperation.run({ op: item.id }, run).then(
      (value) => {
        item.answer = toAnswer(value);
        close(item, 'answered');
        // A failure the adapter returns as a status (a NameNFT call's
        // { status: 'error' }) is thrown by its caller in its own words;
        // the core's class text applies there too, but the patch would
        // have to stand in for that caller.
        if (harnessPatch('verified-failure-text') && item.answer?.failure) {
          violations.push(`verified-failure-text: a failure returned as a status (${host} ${op}) isn't modelled`);
        }
        return value;
      },
      (err) => {
        const revert = revertOf(err);
        item.answer = revert ? { revert } : { failure: failureClass(err) };
        close(item, 'answered');
        // Deviation `verified-failure-text`: the core sees only the class.
        if (harnessPatch('verified-failure-text') && !revert) throw __verifiedFailure(item.answer.failure, host, op, params, err);
        throw err;
      }
    );
  };
  const wrappers = {
    'ens/myotis-resolver': (real) => ({
      ...real,
      resolveRecord: (params) => operation('myotis', 'record', {
        method: params.method, name: params.name ?? null, address: params.addressHex ?? null, coinType: String(params.coinType ?? 60n),
      }, () => real.resolveRecord(params)),
    }),
    'ens/colibri-resolver': (real) => ({
      ...real,
      resolveCallViaColibri: (name, callData, callResolver) => operation('colibri', 'resolve', {
        name, callData, nameNft: callResolver?.name === 'nameNftResolverCall',
      }, () => real.resolveCallViaColibri(name, callData, callResolver)),
      resolveReverseViaColibri: (addressBytes, coinType) => operation('colibri', 'reverse', {
        address: ethers.hexlify(addressBytes), coinType: String(coinType ?? 60n),
      }, () => real.resolveReverseViaColibri(addressBytes, coinType)),
    }),
  };
  const MYOTIS = {
    onAvailabilityTransition: (listener) => { listeners.push(listener); },
    isEnabled: () => myotis().enabled ?? false,
    isReady: () => myotis().ready ?? false,
    getAvailabilityEpoch: () => myotisEpoch,
    getStatus: () => ({ state: myotis().ready ? 'ready' : 'stopped', optimisticBlockNumber: myotis().block ?? null }),
    ethCall: ({ to, data }) => {
      const call = async () => {
        const epoch = myotisEpoch;
        const answer = await verified('myotis', myotis(), to, data);
        // myotisManager's verifiedRequest: a call that outlived its epoch
        // or readiness throws.
        if (myotisEpoch !== epoch || !(myotis().ready ?? false)) {
          throw Object.assign(new Error('Myotis state changed while the request was running'), { code: 'MYOTIS_UNAVAILABLE' });
        }
        if (answer.data) return { status: 'ok', resultHex: answer.data };
        if (answer.revert) return { status: 'revert', dataHex: answer.revert };
        return { status: 'error' };
      };
      // The resolver's own NameNFT calls are whole operations (with the
      // block number it reads next); calls inside a record operation are
      // that operation's raw calls.
      if (insideOperation.getStore()) return call();
      // The resolver reads the optimistic block right after a successful
      // call; anything but `ok` with result data makes it throw.
      return operation('myotis', 'call', { to, data }, call, (value) => (
        value.status === 'ok' && typeof value.resultHex === 'string'
          ? { result: { resultHex: value.resultHex, optimisticBlockNumber: myotis().block ?? null } }
          : { failure: 'error' }
      ));
    },
  };
  // Colibri requests queued by operations: { method, params, op }.
  const colibriSends = [];
  const COLIBRI_HOST = {
    // `workerFails`: the worker doesn't start (colibri-resolver.test.js's
    // startup failure), before any operation reaches its resolver.
    ensureWorker: async () => {
      if (colibri().workerFails) throw new Error('Colibri worker failed to start: init failed (EACCES)');
    },
    createClient: () => ({
      async request({ method, params }) {
        // The client knows its chain: answered locally, without I/O.
        if (method === 'eth_chainId') return '0x1';
        if (method !== 'eth_call') {
          violations.push(`Colibri ${method}`);
          throw new Error(`unscripted Colibri ${method}`);
        }
        // ethers sends this from its provider's drain timer, which has lost
        // the caller's context: the operation is the one that queued these
        // exact params (see the BrowserProvider wrapper below).
        const queued = colibriSends.findIndex((q) => q.method === method && q.params === JSON.stringify(params));
        const op = queued >= 0 ? colibriSends.splice(queued, 1)[0].op : undefined;
        const answer = await verified('colibri', colibri(), params[0].to, params[0].data, op);
        if (answer.data) return answer.data;
        if (answer.revert) throw Object.assign(new Error('execution reverted'), { code: 3, data: answer.revert });
        throw new Error('Colibri proof unavailable');
      },
      destroy() {},
      on() {},
      removeListener() {},
    }),
  };

  // Tezos nodes, behind the resolver's fetchImpl parameter.
  const json = (status, value) => new Response(value === undefined ? '' : JSON.stringify(value), { status, headers: { 'content-type': 'application/json' } });
  const tezosNode = (host, p, method, route) => {
    if (p.fail) return json(500, { error: 'down' });
    const level = p.level ?? TEZ_HEAD;
    if (route === '/chains/main/chain_id') return p.chainFail ? json(500, { error: 'chain' }) : json(200, p.chain ?? 'NetXdQprcVkpaWU');
    if (route === '/chains/main/blocks/head/header') return json(200, p.pad ? { level, pad: 'x'.repeat(p.pad) } : { level });
    let m = route.match(/^\/chains\/main\/blocks\/(\d+)\/hash$/);
    if (m) return p.anchorFail ? json(500, { error: 'anchor' }) : json(200, `BL${p.fork ? 'fork' : 'main'}${m[1]}`);
    m = route.match(/^\/chains\/main\/blocks\/[^/]+\/context\/(.*)$/);
    const rest = m?.[1] ?? '';
    if (method === 'POST' && rest === `contracts/${TEZ_PROXY}/script/normalized`) return json(200, tezProxyScript());
    if (method === 'POST' && rest === `contracts/${TEZ_REGISTRY}/script/normalized`) {
      return p.scriptFail ? json(500, { error: 'script' }) : json(200, tezRegistryScript());
    }
    if (rest.startsWith('big_maps/1264/')) {
      if (p.recordFail) return json(500, { error: 'record' });
      const rec = p.record !== undefined ? p.record : world.record;
      return rec === null ? json(404) : json(200, rec);
    }
    if (rest.startsWith('big_maps/1265/')) return json(200, { string: p.expiry ?? world.expiry });
    violations.push(`unscripted Tezos ${method} ${route} at ${host}`);
    return json(404);
  };
  const fetchImpl = (url, init = {}) => {
    const { host, pathname } = new URL(url);
    const method = init.method ?? 'GET';
    const item = record({ kind: 'tezos', host, method, path: pathname, body: init.body ?? null });
    if (!item) return new Promise(() => {});
    if (!declared(host)) violations.push(`undeclared Tezos endpoint ${host}`);
    const p = plan(host);
    return new Promise((resolve, reject) => {
      let timer = null;
      const abort = () => {
        clearTimeout(timer);
        close(item, 'cancelled');
        reject(Object.assign(new Error('This operation was aborted'), { name: 'AbortError' }));
      };
      if (init.signal?.aborted) return abort();
      init.signal?.addEventListener('abort', abort, { once: true });
      // `headerHang`: the head header never answers.
      if (p.hang || (p.headerHang && pathname === '/chains/main/blocks/head/header')) return;
      timer = setTimeout(async () => {
        if (item.outcome !== 'open') return;
        init.signal?.removeEventListener('abort', abort);
        const response = tezosNode(host, p, method, pathname);
        const text = await response.clone().text();
        item.answer = { status: response.status, body: text };
        close(item, 'answered');
        resolve(response);
      }, p.delay ?? 10);
    });
  };

  const common = {
    logger: { info() {}, warn() {}, error() {}, debug() {} },
    'private/private-log-context': { runWithPrivateLogContext: (_p, fn) => fn(), redactForLog: (v) => v },
    'private/private-windows': { isPrivateWebContents: () => false },
  };
  const stubs = system === 'tezos' ? { ...common, electron: { ipcMain: { handle() {} } } } : {
    ...common,
    electron: {
      ipcMain: { handle() {} },
      net: { request: netRequest },
      session: { defaultSession: { resolveProxy: async () => 'DIRECT' } },
    },
    'networks/network-registry': {
      getEndpoints: (chain, kind) => {
        if (chain !== 1) return [];
        if (kind === 'rpc') return world.endpoints;
        if (kind === 'prover') return colibri().prover ? [colibri().prover] : [];
        return [];
      },
      getNetwork: () => world.network,
      getEndpointSources: () => world.sources ?? [],
      getEndpointSourceList: () => world.sourceList ?? [],
      invalidate() {},
    },
    'ens-prefetch': {
      prefetchGatewayUrl: (uri) => {
        const item = record({ kind: 'prefetch', host: null, uri });
        // After a session's deadline the step makes no more I/O.
        if (!item) return { abort() {}, settled: true };
        // `world.prefetchMs` (when set) is how long a prefetch runs before
        // it finishes; otherwise it is still open when the scenario ends.
        if (world.prefetchMs > 0) {
          setTimeout(() => {
            if (item.outcome !== 'open') return;
            item.answer = {};
            close(item, 'answered');
          }, world.prefetchMs);
        }
        return { abort: () => close(item, 'cancelled'), get settled() { return item.outcome !== 'open'; } };
      },
      NOOP_HANDLE: { abort() {} },
    },
    'myotis/myotis-manager': MYOTIS,
    'ens/colibri-worker-host': COLIBRI_HOST,
  };

  // A scripted event during a step: a Myotis availability transition.
  const fire = (event) => {
    record({ kind: 'event', host: null, event });
    if (event.myotis) {
      world.myotis = { ...myotis(), ...event.myotis };
      myotisEpoch += 1;
      for (const listener of listeners) listener({ chainId: 1, ready: myotis().ready ?? false, reason: 'scripted', epoch: myotisEpoch });
    }
    for (const item of io) if (item.kind === 'event') close(item, 'fired');
  };

  // Advances virtual time event by event until every call settles, so a
  // settlement time is exact and the next step starts from it.
  const settleAll = async (promises) => {
    const results = promises.map(() => null);
    promises.forEach((promise, i) => promise.then(
      (value) => { results[i] = { value: describe(value), settled: now() }; },
      (error) => {
        // A protocol error (deviations `admission`, `overall-deadline`) is
        // not a thrown resolution.
        results[i] = error?.protocol ? { protocol: error.protocol, settled: now() } : { thrown: String(error?.message ?? error), settled: now() };
      }
    ));
    const done = () => results.every(Boolean);
    const limit = Date.now() + MAX_STEP_MS;
    await clock.tickAsync(0);
    while (!done() && clock.countTimers() > 0 && Date.now() < limit) await clock.nextAsync();
    for (let i = 0; i < 10 && !done(); i += 1) await new Promise((resolve) => setImmediate(resolve));
    return results.map((result) => result ?? { pending: true });
  };

  const undo = [];
  try {
    const env = Object.fromEntries(RESOLVER_ENV.map((key) => [key, process.env[key]]));
    undo.push(() => {
      for (const [key, value] of Object.entries(env)) {
        if (value === undefined) delete process.env[key];
        else process.env[key] = value;
      }
    });
    for (const key of RESOLVER_ENV) delete process.env[key];

    const random = Math.random;
    undo.push(() => { Math.random = random; });
    const shuffle = seeded(scenario.seed ?? 7);
    // Deviation `random-streams`: draws from ethers' FetchRequest (its 429
    // back-off) take a stream of their own.
    const backoff = seeded((scenario.seed ?? 7) ^ 0x5bd1e995);
    const fromFetch = () => /utils[\\/]fetch\.js/.test(new Error().stack ?? '');
    Math.random = harnessPatch('random-streams') ? () => (fromFetch() ? backoff() : shuffle()) : shuffle;

    // Colibri's BrowserProvider sends each request from a shared drain
    // timer; note the operation each request was queued under.
    const browserSend = ethers.BrowserProvider.prototype.send;
    undo.push(() => { ethers.BrowserProvider.prototype.send = browserSend; });
    ethers.BrowserProvider.prototype.send = function send(method, params) {
      colibriSends.push({ method, params: JSON.stringify(params), op: insideOperation.getStore()?.op });
      return browserSend.call(this, method, params);
    };

    const previousGetUrl = new ethers.FetchRequest('https://snapshot.invalid').getUrlFunc;
    undo.push(() => ethers.FetchRequest.registerGetUrl(previousGetUrl));
    ethers.FetchRequest.registerGetUrl(rpcTransport);

    clock = FakeTimers.install({ toFake: ['setTimeout', 'clearTimeout', 'setInterval', 'clearInterval', 'Date'], now: EPOCH });
    undo.push(() => clock.uninstall());

    const loaded = system === 'tezos'
      ? loadModule(checkout, stubs, 'tezos-domains-resolver.js', {}, sources)
      : loadModule(checkout, stubs, 'ens-resolver.js', wrappers, sources);
    undo.push(loaded.restore);
    // `$fetch` drives one FetchRequest through the RPC transport, with its
    // real cancel signal: self-tests use it for the transport's semantics.
    const probeFetch = async (url, { timeout, cancelAt } = {}) => {
      const req = new ethers.FetchRequest(url);
      req.body = JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'eth_blockNumber', params: [] });
      if (timeout !== undefined) req.timeout = timeout;
      if (cancelAt !== undefined) setTimeout(() => req.cancel(), cancelAt);
      const response = await req.send();
      return { status: response.statusCode };
    };
    // Deviation `reply-size`: a result too large to reply with.
    const replyLimit = (value) => {
      if (harnessPatch('reply-size')) {
        // Hosts map through their recorded sources (CORE_SIZE); Tezos' agreed
        // list publishes its endpoints' whole URLs.
        const size = loaded.exports.__coreSize(value, system === 'tezos' ? world.endpoints ?? [] : []);
        if (size > bounds.replyBytes) throw new Error('result too large');
      }
      return value;
    };
    // Deviation `overall-deadline`: the step's one session ends at its
    // deadline, cancelling what it has outstanding.
    const deadline = (promise) => (!harnessPatch('overall-deadline') ? promise : new Promise((resolve, reject) => {
      const step = stepIndex;
      const timer = setTimeout(() => {
        deadSteps.add(step);
        for (const item of io) if (item.step === step && item.outcome === 'open' && item.kind !== 'event') close(item, 'cancelled');
        reject(Object.assign(new Error('deadline'), { protocol: 'deadline' }));
      }, bounds.deadlineMs);
      promise.then((value) => { clearTimeout(timer); resolve(value); }, (error) => { clearTimeout(timer); reject(error); });
    }));
    // Deviation `memory-budgets`: the step's one session ends when an
    // answer crosses its budget.
    const budget = (promise, call) => {
      if (!harnessPatch('memory-budgets')) return promise;
      if (call.fn !== 'resolveEnsContent') violations.push('memory-budgets: the patch models content lookups');
      // The session's name, kept as the core keeps it: 8 copies of its
      // in-flight key, normalized as fastNormalize does (ENSIP-15 beyond
      // plain ASCII, with the reference's own normalizer).
      const trimmed = String(call.args?.[0] ?? '').trim();
      const lowered = trimmed.toLowerCase();
      let key = lowered;
      if (!/^[a-z0-9-.]+$/.test(lowered)) {
        try {
          key = Module.createRequire(path.join(checkout, 'package.json'))('@adraffy/ens-normalize').ens_normalize(trimmed);
        } catch {
          // Refused by the normalizer: the core never starts the session,
          // which the patch reports as a call ended otherwise.
        }
      }
      charged += Buffer.byteLength(`content:${key}`) * 8;
      return new Promise((resolve, reject) => {
        let ended = false;
        endSession = (error) => {
          ended = true;
          reject(error);
        };
        // Only an answer crossing the budget ends it, as the vector shows.
        promise.then(
          (value) => {
            violations.push('memory-budgets: the session finished under its budget; pick a bound an answer crosses');
            resolve(value);
          },
          (error) => {
            if (!ended) violations.push('memory-budgets: the call ended otherwise; pick a lookup an answer ends');
            reject(error);
          }
        );
      });
    };
    const invoke = ({ fn, args = [] }) => budget(deadline(Promise.resolve().then(() => (fn === '$fetch' ? probeFetch(...args) : system === 'tezos'
      ? loaded.exports[fn](...args, { fetchImpl, endpoints: world.endpoints })
      : loaded.exports[fn](...args)))), { fn, args }).then(replyLimit);

    const steps = [];
    for (const [index, step] of scenario.steps.entries()) {
      if (step.after) await clock.tickAsync(step.after);
      stepIndex = index;
      if (step.world) Object.assign(world, structuredClone(step.world));
      // Deviation `endpoint-retention`: each configuration retires.
      if (harnessPatch('endpoint-retention')) loaded.exports.__configure();
      const at = now();
      for (const event of step.events ?? []) setTimeout(() => fire(event), event.at);
      // A call's `at` starts it that long into the step, as events do.
      const start = (call) => (call.at ? new Promise((resolve) => setTimeout(resolve, call.at)).then(() => invoke(call)) : invoke(call));
      const results = await settleAll((step.calls ?? [step.call]).map(start));
      if (loaded.exports.__ambiguousHost?.()) {
        throw new Error(`scenario ${scenario.id}: core size: one host from several endpoint URLs`);
      }
      steps.push(describe({ at, ...step, results }));
    }
    // Let stragglers finish, so a late answer nobody waits for is recorded
    // as answered rather than left open.
    const limit = Date.now() + MAX_STEP_MS;
    while (clock.countTimers() > 0 && Date.now() < limit) await clock.nextAsync();
    if (violations.length > 0) throw new Error(`scenario ${scenario.id}: unscripted I/O: ${[...new Set(violations)].join('; ')}`);
    // A deviation's patches, and the reference patches (main's later rules,
    // which the core shares), are recorded alike.
    const patched = {
      ...(scenario.deviation ? { deviation: scenario.deviation } : {}),
      ...(patches.length > 0 ? { patches: describe(patches) } : {}),
    };
    return { id: scenario.id, system, seed: scenario.seed ?? 7, ...patched, world: describe(scenario.world), steps, io: describe(io) };
  } finally {
    for (const fn of undo.reverse()) fn();
  }
}

const TEZ_HEAD = 9_000_000;
const TEZ_PROXY = 'KT1F7JKNqwaoLzRsMio1MQC7zv3jG9dHcDdJ';
const TEZ_REGISTRY = 'KT1' + 'Rg'.repeat(16) + 'x';
const tezProxyScript = () => ({
  code: [
    { prim: 'parameter', args: [{ prim: 'unit' }] },
    { prim: 'storage', args: [{ prim: 'pair', args: [{ prim: 'address', annots: ['%contract'] }, { prim: 'address', annots: ['%owner'] }] }] },
  ],
  storage: { prim: 'Pair', args: [{ string: TEZ_REGISTRY }, { string: 'tz1' + 'b'.repeat(33) }] },
});
const TEZ_RECORD_TYPE = {
  prim: 'pair',
  args: [
    { prim: 'map', args: [{ prim: 'string' }, { prim: 'bytes' }], annots: ['%data'] },
    { prim: 'option', args: [{ prim: 'bytes' }], annots: ['%expiry_key'] },
  ],
};
const tezRegistryScript = () => ({
  code: [{
    prim: 'storage',
    args: [{ prim: 'pair', args: [
      { prim: 'big_map', args: [{ prim: 'bytes' }, TEZ_RECORD_TYPE], annots: ['%records'] },
      { prim: 'big_map', args: [{ prim: 'bytes' }, { prim: 'timestamp' }], annots: ['%expiry_map'] },
    ] }],
  }],
  storage: { prim: 'Pair', args: [{ int: '1264' }, { int: '1265' }] },
});
/** A record: `data` maps keys to JSON values (bytes of their JSON text). */
const tezRecord = (data, expiryKey = 'abcd') => ({
  prim: 'Pair',
  args: [
    Object.entries(data).map(([key, value]) => ({ prim: 'Elt', args: [{ string: key }, { bytes: Buffer.from(JSON.stringify(value)).toString('hex') }] })),
    expiryKey ? { prim: 'Some', args: [{ bytes: expiryKey }] } : { prim: 'None' },
  ],
});

// The cache-bytes vector's budget: a cached content result takes about
// 510 bytes, so two fit and three don't, each with a wide margin (the core
// measures its own serialization of the same result).
const CACHE_BYTES = 1280;
const ENDPOINTS = ['https://a.rpc.example', 'https://b.rpc.example', 'https://c.rpc.example', 'https://d.rpc.example'];
const QUORUM_NETWORK = { verification: { order: ['quorum'], preferVerified: false }, quorum: { k: 3, m: 2, timeoutMs: 5000, anchor: 'latest', anchorTtlMs: 30000 } };
const content = (name = 'vitalik.eth') => ({ fn: 'resolveEnsContent', args: [name] });

/** Every scenario, ENS then Tezos. */
function scenarioDefinitions(ethers) {
  const coder = ethers.AbiCoder.defaultAbiCoder();
  const contentAnswer = (contenthash) => ({ data: coder.encode(['bytes', 'address'], [coder.encode(['bytes'], [contenthash]), '0x' + '22'.repeat(20)]) });
  const GOOD = contentAnswer('0xe3010170122073a0d88f400948a45b350423e94a7834ce96ef990fdb5da450d49f8bfed52c1f');
  const EVIL = contentAnswer('0xe40101fa011b20' + 'ee'.repeat(32));
  const lookup = '0x556f1830' + coder.encode(['address', 'string[]', 'bytes', 'bytes4', 'bytes'], [UR, ['https://gw.example/{sender}/{data}.json'], '0x0102', '0xdeadbeef', '0x09']).slice(2);
  const OFFCHAIN = { rpc_error: { code: 3, message: 'execution reverted', data: lookup } };
  const ADDRESS = { data: coder.encode(['bytes', 'address'], [coder.encode(['address'], ['0x' + 'ab'.repeat(20)]), '0x' + '22'.repeat(20)]) };
  const GATEWAY = (delay) => ({ 'gw.example': { delay, body: JSON.stringify({ data: '0xcafe' }) } });
  const lookupVia = (hosts) => ({
    rpc_error: {
      code: 3,
      message: 'execution reverted',
      data: '0x556f1830' + coder.encode(['address', 'string[]', 'bytes', 'bytes4', 'bytes'], [UR, hosts.map((host) => `https://${host}/{sender}/{data}.json`), '0x0102', '0xdeadbeef', '0x09']).slice(2),
    },
  });
  const base = (extra) => ({ endpoints: ENDPOINTS, network: QUORUM_NETWORK, calls: { resolve: GOOD, callback: GOOD }, ...extra });
  const order = (methods, preferVerified = false) => ({ ...QUORUM_NETWORK, verification: { order: methods, preferVerified } });
  const one = (id, world, call = content()) => ({ id, world, steps: [{ call }] });
  return [
    one('quorum-agree', base({})),
    one('quorum-slow-endpoint-head', base({ hosts: { 'b.rpc.example': { delay: 6000 } } })),
    one('quorum-one-liar', base({ hosts: { 'c.rpc.example': { calls: { resolve: EVIL } } } })),
    one('quorum-two-colluding', base({ hosts: { 'c.rpc.example': { calls: { resolve: EVIL } }, 'd.rpc.example': { calls: { resolve: EVIL } } } })),
    one('ccip-fast-gateway', base({ calls: { resolve: OFFCHAIN, callback: GOOD }, gateways: GATEWAY(100) })),
    // FetchRequest's loop: a's first request redirects to r, whose first
    // answer is a 429; the retry after the back-off goes to r, the redirect
    // target (design 0004, Transport).
    one('rpc-redirect-then-429', base({
      hosts: {
        'a.rpc.example': { statuses: [302], location: 'https://r.rpc.example/' },
        'r.rpc.example': { statuses: [429] },
      },
    })),
    // Two chains meet at one host: b's head redirects at 10 ms and a's at
    // 30 ms, both to t, which answers b a 429, then a a 500, then b's
    // retry. Each chain's answer is its own.
    one('rpc-redirect-chains-share-a-host', base({
      hosts: {
        'a.rpc.example': { statuses: [302], location: 'https://t.rpc.example/', delay: 30 },
        'b.rpc.example': { statuses: [302], location: 'https://t.rpc.example/' },
        't.rpc.example': { statuses: [429, 500] },
      },
    })),
    {
      id: 'ccip-slow-gateway-then-another-name',
      world: base({ calls: { resolve: OFFCHAIN, callback: GOOD }, gateways: GATEWAY(6000) }),
      // The gateway recovers: the next name reuses the anchor and the
      // endpoints (no quarantine after a gateway timeout).
      steps: [{ call: content() }, { after: 100, world: { gateways: GATEWAY(10) }, call: content('nick.eth') }],
    },
    // Gateways in list order: an HTTP error and a redirect fall through.
    one('ccip-gateway-errors-fall-through', base({
      calls: { resolve: lookupVia(['gw1.example', 'gw2.example', 'gw3.example']), callback: GOOD },
      gateways: { 'gw1.example': { status: 500 }, 'gw2.example': { redirect: 'https://elsewhere.example/x' }, 'gw3.example': { body: JSON.stringify({ data: '0xcafe' }) } },
    })),
    // Every gateway fails: an error leg, without quarantine.
    one('ccip-all-gateways-fail', base({ calls: { resolve: lookupVia(['gw1.example']), callback: GOOD }, gateways: { 'gw1.example': { status: 500 } } })),
    one('single-source-two-endpoints', base({ endpoints: ENDPOINTS.slice(0, 2) })),
    one('anchor-hash-split', base({ hosts: { 'c.rpc.example': { fork: true }, 'd.rpc.example': { fork: true } } })),
    one('anchor-finalized', base({ network: { ...QUORUM_NETWORK, quorum: { ...QUORUM_NETWORK.quorum, anchor: 'finalized' } } })),
    one('node-errors-agree', base({ calls: { resolve: { rpc_error: { code: -32000, message: 'header not found' } } } })),
    // #656's /rate.?limit/i takes any one character between its words; the
    // pin has no such rule, so these agree into a not-found there, and the
    // core counts them as node failures (deviation node-failures).
    ...[['underscore', 'rate_limit: 429'], ['tab', `rate${String.fromCharCode(9)}limit`], ['colon', 'rate:limit']].map(([form, message]) =>
      one(`node-errors-agree-rate-limit-${form}`, base({ calls: { resolve: { rpc_error: { code: -32000, message } } } }))),
    // A verified answer lives 15 minutes; an unverified one a minute.
    { id: 'cache-boundary-verified', world: base({}), steps: [{ call: content() }, { call: content() }, { after: 899_999, call: content() }, { after: 1, call: content() }] },
    { id: 'cache-boundary-unverified', world: base({ endpoints: ENDPOINTS.slice(0, 2) }), steps: [{ call: content() }, { after: 59_999, call: content() }, { after: 1, call: content() }] },
    {
      // b answers HTTP 503: quarantined for 60 s. An expired entry is
      // dropped before b is retried, so each later failure starts again
      // at 60 s; b rejoins once it recovers.
      id: 'quarantine-expiry-resets',
      world: base({ hosts: { 'b.rpc.example': { status: 503 } } }),
      steps: [
        { call: content('vitalik.eth') },
        { after: 30_000, call: content('nick.eth') },
        { after: 31_000, call: content('brantly.eth') },
        { after: 61_000, call: content('jesse.eth') },
        { after: 61_000, world: { hosts: {} }, call: content('luc.eth') },
        { after: 1_000, call: content('ens.eth') },
      ],
    },
    {
      // Two concurrent lookups both fail on b within one entry: 120 s.
      id: 'quarantine-doubles-on-overlapping-failures',
      world: base({ hosts: { 'b.rpc.example': { status: 503 } }, calls: { resolve: GOOD, 'resolve:addr': ADDRESS, callback: GOOD } }),
      steps: [
        { calls: [content(), { fn: 'resolveEnsAddress', args: ['vitalik.eth'] }] },
        { after: 61_000, call: content('nick.eth') },
        { after: 60_000, call: content('brantly.eth') },
      ],
    },
    {
      // Same label and name share one lookup; content and address don't,
      // and each probes the anchor.
      id: 'dedup-concurrent',
      world: base({ calls: { resolve: GOOD, 'resolve:addr': ADDRESS, callback: GOOD } }),
      steps: [{ calls: [content(), content(), { fn: 'resolveEnsAddress', args: ['vitalik.eth'] }] }],
    },
    { id: 'settings-invalidation', world: base({}), steps: [{ call: content() }, { call: { fn: 'invalidateCachedProvider' } }, { call: content() }] },
    {
      id: 'direct-user-configured',
      world: base({ network: order(['direct']), sources: [{ id: 'mine', coverage: { 1: ENDPOINTS[0] } }], sourceList: [{ id: 'mine', builtin: false }] }),
      steps: [{ call: content() }],
    },
    one('direct-builtin', base({ network: order(['direct']), sources: [{ id: 'pub', coverage: { 1: ENDPOINTS[0] } }], sourceList: [{ id: 'pub', builtin: true }] })),
    ...addressAndReverse(ethers, base, one),
    ...verifiedPaths(ethers, base, one, order, GOOD, lookup),
    ...noColibriNamesScenarios(ethers, base, one, order, GOOD, EVIL),
    ...deviationScenarios(ethers, base, GOOD, lookupVia, contentAnswer),
    ...evmFallbackScenarios(ethers, base, one, order),
    ...evmReverseScenarios(ethers, base, one, order),
    ...tezosScenarios(),
  ];
}

/**
 * Deviation vectors (design 0004, Deviations): the reference patched to do
 * what the core does at a bound (see PATCHES). Bounds are lowered where the
 * real one would take a large vector.
 */
function deviationScenarios(ethers, base, GOOD, lookupVia, contentAnswer) {
  const deviation = (id, world, steps = [{ call: content() }]) => ({ id: `deviation-${id}`, deviation: id, patches: [id], world, steps });
  // Endpoints that fail their eth_call as a node failure (-32603), after
  // answering the anchor.
  const failing = (hosts) => Object.fromEntries(hosts.map((host) => [`${host}.rpc.example`,
    { calls: { resolve: { rpc_error: { code: -32603, message: 'internal error' } } } }]));
  // A long unsupported contenthash: 8,202 hex characters with its 0x.
  const long = (byte) => contentAnswer('0x' + byte.repeat(4100));
  const twoGateways = (first) => ({ resolve: lookupVia(['gw-big.example', 'gw.example']), callback: GOOD, ...first });
  // The direct method on https://a.rpc.example, with another configured
  // URL on the same host.
  const SAME_HOST = {
    endpoints: [...ENDPOINTS, `https://a.rpc.example/${'p'.repeat(1000)}`],
    network: { ...QUORUM_NETWORK, verification: { order: ['direct'], preferVerified: false } },
    sources: [{ id: 'pub', coverage: { 1: ENDPOINTS[0] } }],
    sourceList: [{ id: 'pub', builtin: true }],
  };
  const coder = ethers.AbiCoder.defaultAbiCoder();
  const revert = (data) => ({ rpc_error: { code: 3, message: 'execution reverted', data } });
  const ADDRESS = { data: coder.encode(['bytes', 'address'], [coder.encode(['address'], ['0x' + 'ab'.repeat(20)]), '0x' + '22'.repeat(20)]) };
  // A primary name that isn't normalized: a capital I where vitalik.eth
  // has an l (#75).
  const lookalike = { data: coder.encode(['string', 'address', 'address'], ['vitaIik.eth', '0x' + '22'.repeat(20), '0x' + '33'.repeat(20)]) };
  const reverse = { fn: 'resolveEnsReverse', args: ['0x' + 'ab'.repeat(20)] };
  const via = (methods) => ({ ...QUORUM_NETWORK, verification: { order: methods, preferVerified: false } });
  const offchain = (urls, callData = '0x0102', extraData = '0x09') => revert('0x556f1830' + coder.encode(
    ['address', 'string[]', 'bytes', 'bytes4', 'bytes'], [UR, urls, callData, '0xdeadbeef', extraData]).slice(2));
  // An OffchainLookup whose URL array points every entry at one string,
  // which ethers decodes once per entry.
  const aliasedLookup = (url, copies) => {
    const word = (n) => n.toString(16).padStart(64, '0');
    const pad = (hex) => hex + '0'.repeat((64 - (hex.length % 64)) % 64);
    const urls = word(copies) + word(copies * 32).repeat(copies) + word(url.length) + pad(Buffer.from(url).toString('hex'));
    const bytes = (hex) => word((hex.length - 2) / 2) + pad(hex.slice(2));
    const callData = bytes('0x0102');
    const at = 160 + urls.length / 2;
    const head = UR.slice(2).toLowerCase().padStart(64, '0') + word(160) + word(at) + 'deadbeef'.padEnd(64, '0') + word(at + callData.length / 2);
    return revert('0x556f1830' + head + urls + callData + bytes('0x09'));
  };
  // Sixteen labels of 63 bytes or less: 1,024 bytes with .eth, and one
  // byte more.
  const nameOf = (last) => [...Array(15).fill('a'.repeat(63)), 'a'.repeat(last)].join('.') + '.eth';
  return [
    // An ASCII name one byte over 1,024 is refused before any I/O, like a
    // non-ASCII one; a name of exactly 1,024 bytes resolves.
    deviation('name-length', base({}), [
      { call: content(nameOf(61)) },
      { after: 1000, call: content(nameOf(60)) },
    ]),
    // Three gateway URLs and a bound of two: the reference reaches the
    // working third gateway, the core gives up after two.
    deviation('ccip-urls', base({
      bounds: { ccipUrls: 2 },
      calls: { resolve: lookupVia(['gw-a.example', 'gw-b.example', 'gw.example']), callback: GOOD },
      gateways: { 'gw-a.example': { status: 500 }, 'gw-b.example': { status: 500 }, 'gw.example': { body: JSON.stringify({ data: '0xcafe' }) } },
    })),
    deviation('reply-shortening', base({ calls: { resolve: long('ab'), callback: GOOD } })),
    {
      // Four different long answers: a conflict whose groups carry them.
      ...deviation('reply-shortening', base({
        hosts: Object.fromEntries(['ab', 'cd', 'ef', '12'].map((byte, i) => [new URL(ENDPOINTS[i]).host, { calls: { resolve: long(byte) } }])),
      })),
      id: 'deviation-reply-shortening-groups',
    },
    // An endpoint whose answers outgrow the cap fails as a provider.
    deviation('response-caps', base({ bounds: { answerBytes: 4096 }, hosts: { 'd.rpc.example': { pad: 5000 } } }), [
      { call: content() },
      { after: 1000, call: content('alice.eth') },
    ]),
    {
      // A gateway answer over the cap: the next gateway answers instead.
      ...deviation('response-caps', base({
        bounds: { answerBytes: 4096 },
        calls: twoGateways({}),
        gateways: { 'gw-big.example': { body: JSON.stringify({ data: '0xbeef', pad: 'x'.repeat(5000) }) }, 'gw.example': { body: JSON.stringify({ data: '0xcafe' }) } },
      })),
      id: 'deviation-response-caps-gateway',
    },
    // Two agreed lookups and a set of one: the second aborts the first's
    // prefetch.
    deviation('prefetch-set', base({ bounds: { prefetches: 1 } }), [
      { call: content() },
      { after: 1000, call: content('alice.eth') },
    ]),
    {
      // A set of two. B's prefetch finishes, so C's hand-off still fits
      // beside A; D's then aborts A.
      ...deviation('prefetch-set', base({ bounds: { prefetches: 2 } }), [
        { call: content('a.eth') },
        { after: 1000, world: { prefetchMs: 10 }, call: content('b.eth') },
        { after: 1000, world: { prefetchMs: 0 }, call: content('c.eth') },
        { after: 1000, call: content('d.eth') },
      ]),
      id: 'deviation-prefetch-set-finished',
    },
    {
      // Every endpoint answers at its own pace, so the second lookup's
      // first answer comes before its agreement: the hand-off, and the
      // abort, wait for the agreement.
      ...deviation('prefetch-set', base({ bounds: { prefetches: 1 } }), [
        { call: content() },
        { after: 1000, world: { hosts: { 'b.rpc.example': { delay: 100 }, 'c.rpc.example': { delay: 200 }, 'd.rpc.example': { delay: 300 } } }, call: content('alice.eth') },
      ]),
      id: 'deviation-prefetch-set-late-agreement',
    },
    {
      // Both together: B's prefetch finishes before its wave agrees, so
      // its hand-off keeps nothing and A survives; C's aborts A.
      ...deviation('prefetch-set', base({ bounds: { prefetches: 1 } }), [
        { call: content() },
        { after: 1000, world: { prefetchMs: 10, hosts: { 'b.rpc.example': { delay: 100 }, 'c.rpc.example': { delay: 200 }, 'd.rpc.example': { delay: 300 } } }, call: content('alice.eth') },
        { after: 1000, world: { prefetchMs: 0, hosts: {} }, call: content('bob.eth') },
      ]),
      id: 'deviation-prefetch-set-finished-before-agreement',
    },
    // A 3,000-byte callData makes both gateway requests (GET and POST)
    // too large for an 8 KiB frame.
    deviation('request-size', base({
      bounds: { messageBytes: 8192 },
      calls: { resolve: offchain(['https://gw.example/{sender}/{data}.json', 'https://gw-post.example/lookup'], '0x' + 'ab'.repeat(3000)), callback: GOOD },
      gateways: { 'gw.example': { body: JSON.stringify({ data: '0xcafe' }) }, 'gw-post.example': { body: JSON.stringify({ data: '0xcafe' }) } },
    })),
    {
      // The gateway's 2,500 bytes and 2,000 of extraData: a callback too
      // large for the frame.
      ...deviation('request-size', base({
        bounds: { messageBytes: 8192 },
        calls: { resolve: offchain(['https://gw.example/{sender}/{data}.json'], '0x0102', '0x' + '09'.repeat(2000)), callback: GOOD },
        gateways: { 'gw.example': { body: JSON.stringify({ data: '0x' + 'cd'.repeat(2500) }) } },
      })),
      id: 'deviation-request-size-callback',
    },
    // A 6,000-character unsupported content hash: the result outgrows a
    // 4 KiB reply, so it is never cached and the second lookup resolves
    // again.
    deviation('reply-size', base({ bounds: { replyBytes: 4096 }, calls: { resolve: contentAnswer('0x' + 'ab'.repeat(3000)), callback: GOOD } }), [
      { call: content() },
      { after: 1000, call: content() },
    ]),
    // Three cached results outgrow the byte budget: the first is evicted,
    // so looking it up again resolves anew.
    deviation('cache-bytes', base({ bounds: { cacheBytes: CACHE_BYTES } }), [
      { call: content('a.eth') },
      { after: 1000, call: content('b.eth') },
      { after: 1000, call: content('c.eth') },
      { after: 1000, call: content('a.eth') },
    ]),
    // One 600-character URL referenced eight times: 4,800 decoded bytes
    // from a much smaller lookup.
    deviation('decode-budget', base({
      bounds: { decodeBytes: 4096 },
      calls: { resolve: aliasedLookup(`https://gw.example/{sender}/{data}.json?pad=${'x'.repeat(556)}`, 8), callback: GOOD },
      gateways: { 'gw.example': { body: JSON.stringify({ data: '0xcafe' }) } },
    })),
    // Deviation reduced-quorum-wave: an agreement of fewer than the
    // configured M distinct endpoints (at least 2) is never verified, in
    // either wave. The reference labels each of these verified. With seed 7
    // the first wave is c, b, d of four endpoints, and d, b, c of five.
    ...(() => {
      const NOT_FOUND = { resolve: revert('0x77209fe8'), callback: GOOD }; // ResolverNotFound
      const FIVE = [...ENDPOINTS, 'https://e.rpc.example'];
      const quorumOf = (k, m) => ({ ...QUORUM_NETWORK, quorum: { ...QUORUM_NETWORK.quorum, k, m } });
      const reduced = (suffix, world) => ({ ...deviation('reduced-quorum-wave', world), id: `deviation-reduced-quorum-wave${suffix}` });
      return [
        // K = 3, M = 2: the first wave all fails, and a alone answers in a
        // second wave whose M is 1.
        reduced('', base({ hosts: failing(['b', 'c', 'd']) })),
        reduced('-singleton-not-found', base({ calls: NOT_FOUND, hosts: failing(['b', 'c', 'd']) })),
        // K = 3, M = 3: the first wave all fails, and a and e agree in a
        // second wave whose M is 2.
        reduced('-second-wave', base({ endpoints: FIVE, network: quorumOf(3, 3), hosts: failing(['b', 'c', 'd']) })),
        reduced('-second-wave-not-found', base({ endpoints: FIVE, network: quorumOf(3, 3), calls: NOT_FOUND, hosts: failing(['b', 'c', 'd']) })),
        // K = M = 4 with three endpoints: the first wave's M is 3, and all
        // three agree.
        reduced('-first-wave', base({ endpoints: ENDPOINTS.slice(0, 3), network: quorumOf(4, 4) })),
        reduced('-first-wave-not-found', base({ endpoints: ENDPOINTS.slice(0, 3), network: quorumOf(4, 4), calls: NOT_FOUND })),
      ];
    })(),
    // Deviation cross-wave-agreement: after a first wave that settled with
    // one answer, any endpoint left gets the second wave, and unless it
    // verifies on its own its answers join the first wave's. With seed 7
    // the first wave is c, b, d of four endpoints (a is left), and d, b, c
    // of five (a and e are).
    ...(() => {
      const NOT_FOUND = revert('0x77209fe8'); // ResolverNotFound
      const OTHER = contentAnswer('0xe40101fa011b20' + 'ee'.repeat(32));
      const FIVE = [...ENDPOINTS, 'https://e.rpc.example'];
      const quorumOf = (k, m) => ({ ...QUORUM_NETWORK, quorum: { ...QUORUM_NETWORK.quorum, k, m } });
      // An endpoint whose eth_call never answers: its leg reaches the 5 s
      // deadline.
      const stalled = (host) => ({ [`${host}.rpc.example`]: { calls: { resolve: { hang: true } } } });
      const answering = (host, answer) => ({ [`${host}.rpc.example`]: { calls: { resolve: answer } } });
      const cross = (suffix, world) => ({ ...deviation('cross-wave-agreement', world), id: `deviation-cross-wave-agreement${suffix}` });
      return [
        // The case measured on 2026-12-08: c answers, b fails, d stalls; a
        // alone is left, and its second wave of one agrees with c, so two
        // endpoints agree: verified. The reference ran no second wave.
        cross('', base({ hosts: { ...failing(['b']), ...stalled('d') } })),
        // a answers other data: a conflict of both waves.
        cross('-conflict', base({ hosts: { ...failing(['b']), ...stalled('d'), ...answering('a', OTHER) } })),
        // a has no resolver: its negative against c's data is a conflict.
        cross('-not-found-conflict', base({ hosts: { ...failing(['b']), ...stalled('d'), ...answering('a', NOT_FOUND) } })),
        // c and a have no resolver: negatives agree across the waves.
        cross('-not-found', base({ calls: { resolve: NOT_FOUND, callback: GOOD }, hosts: failing(['b', 'd']) })),
        // a fails too: the first wave stands, its answer unverified.
        cross('-second-wave-errors', base({ hosts: failing(['a', 'b', 'd']) })),
        // K = M = 3: c and a agree, which is fewer than M: unverified.
        cross('-below-m', base({ network: quorumOf(3, 3), hosts: failing(['b', 'd']) })),
        // Five endpoints: d answers. In the second wave, a fails and e
        // agrees with d: verified (the reference kept d's answer alone).
        cross('-second-wave-of-two', base({ endpoints: FIVE, hosts: failing(['a', 'b', 'c']) })),
        // a agrees with d and e doesn't, so the second wave doesn't agree:
        // one answer that differs, in either wave, is a conflict (the
        // reference kept d's answer, unverified).
        cross('-second-wave-split', base({ endpoints: FIVE, hosts: { ...failing(['b', 'c']), ...answering('e', OTHER) } })),
        // K = M = 3 with five endpoints: d answers, and the second wave of
        // a and e (M'' = 2) agrees, too few to verify alone, so it joins
        // d's answer: three agree, verified (the reference, needing three
        // endpoints left, ran no second wave).
        cross('-reduced-second-wave', base({ endpoints: FIVE, network: quorumOf(3, 3), hosts: failing(['b', 'c']) })),
        // The same, a and e agreeing on other data: a conflict.
        cross('-reduced-second-wave-disagrees', base({ endpoints: FIVE, network: quorumOf(3, 3), hosts: { ...failing(['b', 'c']), ...answering('a', OTHER), ...answering('e', OTHER) } })),
      ];
    })(),
    // Unchanged by cross-wave-agreement (CROSS_WAVE_AGREEMENT_UNCHANGED):
    // with five endpoints d answers alone, and a and e agree on other data
    // in the second wave, which verifies on its own, so it is adopted,
    // verified, as the reference adopts it, although d's answer differs;
    // the same with a minority within the second wave.
    ...(() => {
      const OTHER = contentAnswer('0xe40101fa011b20' + 'ee'.repeat(32));
      const SIX = [...ENDPOINTS, 'https://e.rpc.example', 'https://f.rpc.example'];
      const answering = (host, answer, delay) => ({ [`${host}.rpc.example`]: { calls: { resolve: delay ? { ...answer, delay } : answer } } });
      return [
        { id: 'quorum-second-wave-overrules-lone-answer', world: base({ endpoints: [...ENDPOINTS, 'https://e.rpc.example'], hosts: { ...failing(['b', 'c']), ...answering('a', OTHER), ...answering('e', OTHER) } }), steps: [{ call: content() }] },
        // Six endpoints: e answers alone; in the second wave d answers as e
        // did, then f and a agree on other data (50 ms later).
        { id: 'quorum-second-wave-overrules-lone-answer-minority', world: base({ endpoints: SIX, hosts: { ...failing(['b', 'c']), ...answering('f', OTHER, 50), ...answering('a', OTHER, 50) } }), steps: [{ call: content() }] },
      ];
    })(),
    // One session at a time, two callers per session: the third caller of
    // a running session and a second session are both busy.
    deviation('admission', base({ bounds: { sessions: 1, callersPerSession: 2 } }), [
      { calls: [content(), content(), content(), content('alice.eth')] },
    ]),
    {
      // One waiting caller in all: a cache hit is refused while another
      // caller waits.
      ...deviation('admission', base({ bounds: { callers: 1 } }), [
        { call: content() },
        { after: 1000, calls: [content('alice.eth'), content()] },
      ]),
      id: 'deviation-admission-callers',
    },
    {
      // A name of 100 é: the result is 684 UTF-16 units but 784 bytes as
      // the core serializes it, so a 734-byte bound refuses it.
      ...deviation('reply-size', base({ bounds: { replyBytes: 734 } }), [
        { call: content('é'.repeat(100) + '.eth') },
        { after: 1000, call: content('é'.repeat(100) + '.eth') },
      ]),
      id: 'deviation-reply-size-unicode',
    },
    {
      // Two configured URLs on one host: the direct method uses the short
      // one, so its result is 492 bytes as the core holds it (the other
      // URL's 1,000-character path doesn't count), and it is cached. A name
      // of three 100-é labels makes a larger result, which is refused.
      ...deviation('reply-size', base({ ...SAME_HOST, bounds: { replyBytes: 1000 } }), [
        { call: content() },
        { after: 1000, call: content() },
        { after: 1000, call: content(`${'é'.repeat(100)}.${'é'.repeat(100)}.${'é'.repeat(100)}.eth`) },
      ]),
      id: 'deviation-reply-size-same-host',
    },
    {
      // The same world: two 497-byte entries fit 1,000 bytes and a third
      // evicts the oldest, so b.eth is still cached and a.eth is not.
      ...deviation('cache-bytes', base({ ...SAME_HOST, bounds: { cacheBytes: 1000 } }), [
        { call: content('a.eth') },
        { after: 1000, call: content('b.eth') },
        { after: 1000, call: content('c.eth') },
        { after: 1000, call: content('b.eth') },
        { after: 1000, call: content('a.eth') },
      ]),
      id: 'deviation-cache-bytes-same-host',
    },
    {
      // One session at a time. A lifecycle change at 5 ms retires the first
      // lookup's in-flight entry, but it still runs, so a second name at
      // 10 ms is busy.
      ...deviation('admission', base({ bounds: { sessions: 1 } }), [
        {
          calls: [content(), { ...content('alice.eth'), at: 10 }],
          events: [{ at: 5, myotis: { ready: false } }],
        },
      ]),
      id: 'deviation-admission-lifecycle-overlap',
    },
    // One endpoint answers blocks with a null hash: the core counts it as a
    // failed fetch (and quarantines it), so the second lookup's legs avoid it.
    // Myotis' record operation fails as `invalid_argument`: ethers refuses
    // the odd-length revert it proves. With Myotis last, the lookup ends on
    // the core's class text; for a name whose label is too long, the class
    // is dnsEncode's refusal, whose message the core rebuilds. (Colibri's
    // operations drove this until main's #1076: no order reaches them.)
    deviation('verified-failure-text', base({
      network: { ...QUORUM_NETWORK, verification: { order: ['myotis'], preferVerified: false } },
      myotis: { enabled: true, ready: true, calls: { resolve: { revert: '0x123' } } },
    }), [
      { call: content() },
      { after: 1000, call: content(`${'é'.repeat(150)}.eth`) },
    ]),
    deviation('null-block-hash', base({ hosts: { 'c.rpc.example': { nullHash: true } } }), [
      { call: content() },
      { after: 31_000, call: content('alice.eth') },
    ]),
    {
      // The direct method's own anchor: a null hash fails it.
      ...deviation('null-block-hash', base({
        network: { ...QUORUM_NETWORK, verification: { order: ['direct'], preferVerified: false } },
        sources: [{ id: 'pub', coverage: { 1: ENDPOINTS[0] } }],
        sourceList: [{ id: 'pub', builtin: true }],
        hosts: { 'a.rpc.example': { nullHash: true } },
      })),
      id: 'deviation-null-block-hash-direct',
    },
    // Endpoint a fails and is quarantined; a and then e are retired, and a
    // bound of one forgets a's quarantine, so re-adding a tries it again.
    {
      // The same with a cache hit between the changes: retirement is the
      // configuration's, not the next reshuffle's.
      ...deviation('endpoint-retention', base({
        bounds: { retiredEndpoints: 1 },
        hosts: { 'a.rpc.example': { status: 500 } },
      }), [
        { call: content() },
        { after: 1000, world: { endpoints: [ENDPOINTS[1], ENDPOINTS[2], ENDPOINTS[3], 'https://e.rpc.example'] }, call: content() },
        { after: 1000, world: { endpoints: [ENDPOINTS[1], ENDPOINTS[2], ENDPOINTS[3], 'https://f.rpc.example'] }, call: content('c.eth') },
        { after: 1000, world: { endpoints: ENDPOINTS }, call: content('d.eth') },
      ]),
      id: 'deviation-endpoint-retention-cache-hit',
    },
    deviation('endpoint-retention', base({
      bounds: { retiredEndpoints: 1 },
      hosts: { 'a.rpc.example': { status: 500 } },
    }), [
      { call: content() },
      { after: 1000, world: { endpoints: [ENDPOINTS[1], ENDPOINTS[2], ENDPOINTS[3], 'https://e.rpc.example'] }, call: content('b.eth') },
      { after: 1000, world: { endpoints: [ENDPOINTS[1], ENDPOINTS[2], ENDPOINTS[3], 'https://f.rpc.example'] }, call: content('c.eth') },
      { after: 1000, world: { endpoints: ENDPOINTS }, call: content('d.eth') },
    ]),
    // Two endpoints answer their first request with a 429, so the back-off
    // draws random numbers; then the list changes and the pool reshuffles.
    // The reference's reshuffle draws after the back-offs' draws; the core's
    // shuffle has its own stream.
    deviation('random-streams', base({
      hosts: { 'b.rpc.example': { statuses: [429] }, 'c.rpc.example': { statuses: [429] } },
    }), [
      { call: content() },
      { after: 1000, world: { endpoints: [...ENDPOINTS, 'https://e.rpc.example'] }, call: content('alice.eth') },
    ]),
    // Two lookups at once: c fails the content lookup's leg (quarantined)
    // while its slow address leg loses that wave. The reference's
    // abandoned leg settles and clears c's quarantine, so the third lookup
    // uses c; the core cancelled that leg, and c stays quarantined.
    {
      ...deviation('abandoned-exchanges', base({
        calls: { resolve: GOOD, 'resolve:addr': { ...ADDRESS, delay: 50 } },
        hosts: { 'c.rpc.example': { calls: { 'resolve:contenthash': { rpc_error: { code: -32603, message: 'internal error' } }, 'resolve:addr': { ...ADDRESS, delay: 500 } } } },
      }), [
        { calls: [content(), { fn: 'resolveEnsAddress', args: ['vitalik.eth'] }] },
        { after: 1000, call: content('alice.eth') },
      ]),
    },
    // The session's charge: its name (152), its requests, and its answers at
    // twice their bytes and 88 per JSON value or key, an anchor answer only
    // until it is read. The first block answer at 40 ms (423 bytes) crosses
    // 4,000. The session ends there: the other block requests are
    // cancelled.
    deviation('memory-budgets', base({ bounds: { sessionBytes: 4000 } })),
    // Every endpoint answers after a second; the session ends at 300 ms.
    deviation('overall-deadline', base({
      bounds: { deadlineMs: 300 },
      hosts: Object.fromEntries(ENDPOINTS.map((url) => [new URL(url).host, { delay: 1000 }])),
    })),
    // The forward check passed for the name as written, but it isn't its
    // own normalization: shown as UNVERIFIED with its claim, on each path.
    deviation('reverse-normalized', base({ calls: { reverse: lookalike } }), [{ call: reverse }]),
    {
      // Colibri alone: with main's #1076 the quorum answers in its place,
      // and the rule holds there.
      ...noColibriNames(deviation('reverse-normalized', base({
        network: via(['colibri']),
        calls: { reverse: lookalike },
        colibri: { prover: 'https://prover.example', calls: { reverse: lookalike } },
      }), [{ call: reverse }])),
      id: 'deviation-reverse-normalized-colibri',
    },
    {
      ...deviation('reverse-normalized', base({
        network: via(['myotis']),
        myotis: { enabled: true, ready: true, block: 23_456_789, calls: { reverse: lookalike } },
      }), [{ call: reverse }]),
      id: 'deviation-reverse-normalized-myotis',
    },
  ];
}

/**
 * Deviation `evm-fallback` (design 0004, Address on any EVM chain): an ENS
 * name's address on Gnosis (chain 100, coin type 2147483748) is the chain's
 * own record, else the default EVM record (2147483648), else the Ethereum
 * address. `addressReads` are reference scenarios the patch leaves as they
 * are: the reference reads the chain's record once, and the core stops there
 * too (a name with no resolver, an error, a revert that isn't a missing
 * multicoin profile, a conflict); and chain 1's error stays one.
 */
function evmFallbackScenarios(ethers, base, one, order) {
  const coder = ethers.AbiCoder.defaultAbiCoder();
  const GNOSIS = 100;
  const CHAIN = `resolve:addr-multicoin:${0x80000000 + GNOSIS}`;
  const DEFAULT = `resolve:addr-multicoin:${0x80000000}`;
  const ETHEREUM_ACCOUNT = '0x' + 'ab'.repeat(20);
  const DEFAULT_ACCOUNT = '0x' + 'cd'.repeat(20);
  const CHAIN_ACCOUNT = '0x' + 'ef'.repeat(20);
  const urAddress = (address) => ({ data: coder.encode(['bytes', 'address'], [coder.encode(['address'], [address]), '0x' + '22'.repeat(20)]) });
  const urMulticoin = (bytes) => ({ data: coder.encode(['bytes', 'address'], [coder.encode(['bytes'], [bytes]), '0x' + '22'.repeat(20)]) });
  const revert = (data) => ({ rpc_error: { code: 3, message: 'execution reverted', data } });
  const address = (name = 'vitalik.eth', chainId = GNOSIS) => ({ fn: 'resolveEnsAddress', args: chainId === 1 ? [name] : [name, chainId] });
  const deviation = (id, world, steps = [{ call: address() }]) => ({ id: `deviation-evm-fallback-${id}`, deviation: 'evm-fallback', patches: ['evm-fallback'], world, steps });
  const EMPTY = urMulticoin('0x');
  // The Universal Resolver's reverts for a resolver without
  // addr(bytes32,uint256): ResolverError(0x) and
  // UnsupportedResolverProfile(0xf1cb7e06).
  const LACKS_MULTICOIN = ethers.id('ResolverError(bytes)').slice(0, 10) + coder.encode(['bytes'], ['0x']).slice(2);
  const UNSUPPORTED_MULTICOIN = ethers.id('UnsupportedResolverProfile(bytes4)').slice(0, 10) + coder.encode(['bytes4'], ['0xf1cb7e06']).slice(2);
  const RESOLVER_NOT_FOUND = ethers.id('ResolverNotFound(bytes)').slice(0, 10) + coder.encode(['bytes'], ['0x00']).slice(2);
  return [
    // Only the Ethereum address is set: the user's report (Gnosis).
    deviation('ethereum', base({ calls: { 'resolve:addr-multicoin': EMPTY, 'resolve:addr': urAddress(ETHEREUM_ACCOUNT) } })),
    // The default record wins over the Ethereum address.
    deviation('default', base({ calls: { [CHAIN]: EMPTY, [DEFAULT]: urMulticoin(DEFAULT_ACCOUNT), 'resolve:addr': urAddress(ETHEREUM_ACCOUNT) } })),
    // The chain's own record wins over both: one read.
    deviation('chain', base({ calls: { [CHAIN]: urMulticoin(CHAIN_ACCOUNT), [DEFAULT]: urMulticoin(DEFAULT_ACCOUNT), 'resolve:addr': urAddress(ETHEREUM_ACCOUNT) } })),
    // Nothing set: NO_ADDRESS after all three.
    deviation('none', base({ calls: { 'resolve:addr-multicoin': EMPTY, 'resolve:addr': urAddress(ethers.ZeroAddress) } })),
    // A chain record of the zero address is no record, as Myotis reports it.
    deviation('zero', base({ calls: { [CHAIN]: urMulticoin(ethers.ZeroAddress), [DEFAULT]: EMPTY, 'resolve:addr': urAddress(ETHEREUM_ACCOUNT) } })),
    // A default record that isn't an address stops the lookup: the
    // Ethereum address isn't read.
    deviation('default-error', base({ calls: { [CHAIN]: EMPTY, [DEFAULT]: urMulticoin('0x0102'), 'resolve:addr': urAddress(ETHEREUM_ACCOUNT) } })),
    // Through Myotis: three record operations, each verified.
    deviation('myotis', base({
      network: order(['myotis']),
      myotis: { enabled: true, ready: true, block: 23_456_789, calls: { 'resolve:addr-multicoin': EMPTY, 'resolve:addr': urAddress(ETHEREUM_ACCOUNT) } },
    })),
    // Myotis can't read the chain's record, so Direct finds it empty,
    // unverified; Myotis reads the other two. The answer is only as sure as
    // that read: it carries Direct's trust.
    deviation('weakest-trust', base({
      network: order(['myotis', 'direct']),
      sources: [{ id: 'pub', coverage: { 1: 'https://a.rpc.example' } }],
      sourceList: [{ id: 'pub', builtin: true }],
      calls: { [CHAIN]: EMPTY },
      myotis: { enabled: true, ready: true, block: 23_456_789, calls: { [CHAIN]: { unavailable: true }, [DEFAULT]: EMPTY, 'resolve:addr': urAddress(ETHEREUM_ACCOUNT) } },
    })),
    // A resolver from before multicoin records, with only addr(bytes32)
    // and no fallback: the chain's and the default read revert without
    // data, which the Universal Resolver wraps as ResolverError(0x). Neither
    // is a record; the Ethereum address is.
    deviation('old-resolver', base({ calls: { 'resolve:addr-multicoin': revert(LACKS_MULTICOIN), 'resolve:addr': urAddress(ETHEREUM_ACCOUNT) } })),
    // One whose fallback answers with nothing: UnsupportedResolverProfile.
    deviation('unsupported-profile', base({ calls: { 'resolve:addr-multicoin': revert(UNSUPPORTED_MULTICOIN), 'resolve:addr': urAddress(ETHEREUM_ACCOUNT) } })),
    // Through Myotis: its record operations prove the same reverts.
    deviation('old-resolver-myotis', base({
      network: order(['myotis']),
      myotis: { enabled: true, ready: true, block: 23_456_789, calls: { 'resolve:addr-multicoin': { revert: LACKS_MULTICOIN }, 'resolve:addr': urAddress(ETHEREUM_ACCOUNT) } },
    })),
    // The endpoints behind the negative may give either encoding.
    deviation('old-resolver-mixed-encodings', base({
      calls: { 'resolve:addr-multicoin': revert(LACKS_MULTICOIN), 'resolve:addr': urAddress(ETHEREUM_ACCOUNT) },
      hosts: { 'b.rpc.example': { calls: { [CHAIN]: revert(UNSUPPORTED_MULTICOIN) } } },
    })),
    // Through Myotis, a name with no resolver is NO_RESOLVER (main's adapter
    // says `noResolver`): one record operation, where three empty records
    // take three.
    deviation('myotis-no-resolver', base({
      network: order(['myotis']),
      myotis: { enabled: true, ready: true, block: 23_456_789, calls: { resolve: { revert: RESOLVER_NOT_FOUND } } },
    })),
    deviation('myotis-none', base({
      network: order(['myotis']),
      myotis: { enabled: true, ready: true, block: 23_456_789, calls: { 'resolve:addr-multicoin': EMPTY, 'resolve:addr': urAddress(ethers.ZeroAddress) } },
    })),
    // Only the chain's and the default read: the Ethereum read's revert
    // is an error.
    deviation('old-resolver-ethereum-error', base({ calls: { 'resolve:addr-multicoin': revert(LACKS_MULTICOIN), 'resolve:addr': revert(LACKS_MULTICOIN) } })),
    // Each chain has its own cache entry: mainnet reads again, and Gnosis
    // is answered from its own.
    deviation('cache', base({ calls: { 'resolve:addr-multicoin': EMPTY, 'resolve:addr': urAddress(ETHEREUM_ACCOUNT) } }), [
      { call: address() },
      { after: 1000, call: address('vitalik.eth', 1) },
      { after: 1000, call: address() },
    ]),
    ...evmFallbackUnchanged(ethers, base, one, address, urMulticoin, urAddress, revert, ETHEREUM_ACCOUNT, CHAIN, LACKS_MULTICOIN),
  ];
}

/** The reference scenarios `evm-fallback` must leave as they are. */
function evmFallbackUnchanged(ethers, base, one, address, urMulticoin, urAddress, revert, account, chain, lacksMulticoin) {
  const coder = ethers.AbiCoder.defaultAbiCoder();
  // ResolverError(Error("boom")): the resolver's own error.
  const boom = ethers.id('ResolverError(bytes)').slice(0, 10) + coder.encode(['bytes'], [ethers.id('Error(string)').slice(0, 10) + coder.encode(['string'], ['boom']).slice(2)]).slice(2);
  return [
    // No resolver: no record of any kind, so one read.
    one('address-multicoin-no-resolver', base({ calls: { resolve: revert('0x77209fe8') } }), address()),
    // The chain's record isn't an address: an error, not the next record.
    one('address-multicoin-error', base({ calls: { [chain]: urMulticoin('0x0102'), 'resolve:addr': urAddress(account) } }), address()),
    // The resolver reverts the chain's read (not ResolverNotFound): an
    // error too.
    one('address-multicoin-revert', base({ calls: { [chain]: revert('0x12345678'), 'resolve:addr': urAddress(account) } }), address()),
    // The resolver's own error, wrapped as ResolverError(Error("boom")):
    // not the multicoin profile missing.
    one('address-multicoin-resolver-error', base({ calls: { [chain]: revert(boom), 'resolve:addr': urAddress(account) } }), address()),
    // UnsupportedResolverProfile for another profile than
    // addr(bytes32,uint256).
    one('address-multicoin-other-profile', base({
      calls: { [chain]: revert(ethers.id('UnsupportedResolverProfile(bytes4)').slice(0, 10) + coder.encode(['bytes4'], ['0x3b3b57de']).slice(2)), 'resolve:addr': urAddress(account) },
    }), address()),
    // Mixed evidence: the endpoints that agree on the negative give the
    // missing-profile revert and another one. That is an error, whichever
    // finished first: c, then b, then d answer (the legs' order).
    one('address-multicoin-mixed-reverts-missing-first', base({
      calls: { 'resolve:addr-multicoin': revert(lacksMulticoin), 'resolve:addr': urAddress(account) },
      hosts: { 'b.rpc.example': { calls: { [chain]: revert(boom) } } },
    }), address()),
    one('address-multicoin-mixed-reverts-other-first', base({
      calls: { 'resolve:addr-multicoin': revert(lacksMulticoin), 'resolve:addr': urAddress(account) },
      hosts: { 'c.rpc.example': { calls: { [chain]: revert(boom) } } },
    }), address()),
    // Chain 1: the revert of a resolver without the profile stays an error.
    one('address-mainnet-resolver-error', base({ calls: { 'resolve:addr': revert(lacksMulticoin) } }), address('vitalik.eth', 1)),
    // The endpoints disagree on the chain's record: a conflict, not the
    // next record.
    one('address-multicoin-conflict', base({
      calls: { 'resolve:addr': urAddress(account) },
      hosts: Object.fromEntries(ENDPOINTS.map((url, i) => [new URL(url).host, { calls: { [chain]: urMulticoin('0x' + String(i + 1).repeat(40)) } }])),
    }), address()),
  ];
}

// The scenarios the evm-fallback patch must leave unchanged: chain 1, a
// NameNFT name off chain 1, and the reads that stop at the chain's record.
// Generation runs each with the patch too, and fails if anything differs.
const EVM_FALLBACK_UNCHANGED = [
  'address-agree', 'address-zero-is-no-address', 'wns-address-on-l2',
  'address-multicoin-no-resolver', 'address-multicoin-error', 'address-multicoin-revert', 'address-multicoin-resolver-error',
  'address-multicoin-other-profile', 'address-multicoin-mixed-reverts-missing-first', 'address-multicoin-mixed-reverts-other-first',
  'address-mainnet-resolver-error', 'address-multicoin-conflict',
];

// The scenarios the cross-wave-agreement patch must leave unchanged: a
// second wave that verifies on its own is the reference's answer, even
// against the first wave's one answer, and with a minority within it.
// Generation runs each with the patch too, and fails if anything differs.
const CROSS_WAVE_AGREEMENT_UNCHANGED = ['quorum-second-wave-overrules-lone-answer', 'quorum-second-wave-overrules-lone-answer-minority'];

/**
 * Deviation `evm-reverse` (design 0004, Reverse on any EVM chain): an
 * address's primary name on Gnosis (chain 100) comes from the chain's own
 * reverse (coin type 2147483748), else the default reverse (2147483648),
 * else the Ethereum reverse (60), and a claim is shown only if the address
 * lookup on Gnosis gives this address. Gnosis has no reverse resolver of its
 * own, so most worlds give the chain's reverse ResolverNotFound, as there.
 * `EVM_REVERSE_STOPS` are reference scenarios the patch leaves as they are:
 * the lookup stops at the chain's reverse.
 */
function evmReverseScenarios(ethers, base, one, order) {
  const coder = ethers.AbiCoder.defaultAbiCoder();
  const GNOSIS = 100;
  const CHAIN_COIN = 0x80000000 + GNOSIS;
  const DEFAULT_COIN = 0x80000000;
  // The three reverses, and the claimed name's three address records.
  const R_CHAIN = `reverse:${CHAIN_COIN}`;
  const R_DEFAULT = `reverse:${DEFAULT_COIN}`;
  const R_ETHEREUM = 'reverse:60';
  const F_CHAIN = `resolve:addr-multicoin:${CHAIN_COIN}`;
  const F_DEFAULT = `resolve:addr-multicoin:${DEFAULT_COIN}`;
  const F_ETHEREUM = 'resolve:addr';
  // The address looked up, and another one.
  const ACCOUNT = '0x' + 'ab'.repeat(20);
  const OTHER = '0x' + 'cd'.repeat(20);
  const urReverse = (name) => ({ data: coder.encode(['string', 'address', 'address'], [name, '0x' + '22'.repeat(20), '0x' + '33'.repeat(20)]) });
  const urAddress = (address) => ({ data: coder.encode(['bytes', 'address'], [coder.encode(['address'], [address]), '0x' + '22'.repeat(20)]) });
  const urMulticoin = (bytes) => ({ data: coder.encode(['bytes', 'address'], [coder.encode(['bytes'], [bytes]), '0x' + '22'.repeat(20)]) });
  const revert = (data) => ({ rpc_error: { code: 3, message: 'execution reverted', data } });
  // ReverseAddressMismatch(claimed name, the address its record holds).
  const mismatchData = (name, address = '0x') => ethers.id('ReverseAddressMismatch(string,bytes)').slice(0, 10) + coder.encode(['string', 'bytes'], [name, address]).slice(2);
  const mismatch = (name, address) => revert(mismatchData(name, address));
  const NOT_FOUND = ethers.id('ResolverNotFound(bytes)').slice(0, 10) + coder.encode(['bytes'], ['0x00']).slice(2);
  // The Universal Resolver's revert for a resolver without
  // addr(bytes32,uint256): ResolverError(0x).
  const LACKS_MULTICOIN = ethers.id('ResolverError(bytes)').slice(0, 10) + coder.encode(['bytes'], ['0x']).slice(2);
  // ResolverError(Error("boom")): the resolver's own error.
  const BOOM = ethers.id('ResolverError(bytes)').slice(0, 10) + coder.encode(['bytes'], [ethers.id('Error(string)').slice(0, 10) + coder.encode(['string'], ['boom']).slice(2)]).slice(2);
  const EMPTY = urMulticoin('0x');
  const reverse = (chainId = GNOSIS, address = ACCOUNT) => ({ fn: 'resolveEnsReverse', args: chainId === 1 ? [address] : [address, chainId] });
  const ZERO = ethers.ZeroAddress;
  const deviation = (id, world, { steps = [{ call: reverse() }], patches = [] } = {}) => ({
    id: `deviation-evm-reverse-${id}`, deviation: 'evm-reverse', patches: [...patches, 'evm-fallback', 'evm-reverse'], world, steps,
  });
  const MYOTIS = (calls) => ({ enabled: true, ready: true, block: 23_456_789, calls });
  // Each endpoint gives its own answer: a conflict.
  const split = (kind, answer) => Object.fromEntries(ENDPOINTS.map((url, i) => [new URL(url).host, { calls: { [kind]: answer(i) } }]));
  // Gnosis has no chain reverse resolver; the default reverse is empty.
  const NO_CHAIN = { [R_CHAIN]: revert(NOT_FOUND) };
  const MAINNET_ONLY = { ...NO_CHAIN, [R_DEFAULT]: urReverse(''), [R_ETHEREUM]: urReverse('vitalik.eth') };
  // The claimed name sets only its Ethereum address, to ACCOUNT.
  const FORWARD_ETHEREUM = { [F_CHAIN]: EMPTY, [F_DEFAULT]: EMPTY, [F_ETHEREUM]: urAddress(ACCOUNT) };
  return [
    // The user's case: a primary name set on mainnet alone, whose name sets
    // only its Ethereum address. Three reverses, then the name's three
    // address records.
    deviation('ethereum', base({ calls: { ...MAINNET_ONLY, ...FORWARD_ETHEREUM } })),
    // The chain's own reverse, which the Universal Resolver verified with
    // the chain's coin type: shown at once, one read.
    deviation('chain', base({ calls: { [R_CHAIN]: urReverse('vitalik.eth'), [R_DEFAULT]: urReverse('other.eth'), [R_ETHEREUM]: urReverse('other.eth') } })),
    // The zero address's chain reverse names someone whose chain record is
    // an explicit zero, which the Universal Resolver verifies; the address
    // lookup counts a zero record as none (NO_ADDRESS here), so the name
    // is checked like any claim and is UNVERIFIED (#643 round 1). Chain 1
    // keeps the reference's answer (`reverse-zero-address`).
    deviation('zero-address', base({ calls: { [R_CHAIN]: urReverse('vitalik.eth'), [F_CHAIN]: urMulticoin(ZERO), [F_DEFAULT]: EMPTY, [F_ETHEREUM]: urAddress(ZERO) } }), {
      steps: [{ call: reverse(GNOSIS, ZERO) }],
    }),
    // A WNS name the chain's reverse verified: the address lookup gives it
    // no address off chain 1, so UNVERIFIED with no forward read.
    deviation('chain-namenft', base({ calls: { [R_CHAIN]: urReverse('alice.wei'), [R_DEFAULT]: urReverse('vitalik.eth') } })),
    // The default reverse, whose name's default record is this address and
    // whose chain record is empty.
    deviation('default', base({ calls: { ...NO_CHAIN, [R_DEFAULT]: urReverse('vitalik.eth'), [R_ETHEREUM]: urReverse('other.eth'), [F_CHAIN]: EMPTY, [F_DEFAULT]: urMulticoin(ACCOUNT), [F_ETHEREUM]: urAddress(OTHER) } })),
    // No name anywhere: NO_REVERSE after three reverses, and the Ethereum
    // reverse asks no WNS or GNS contract.
    deviation('none', base({ calls: { [R_CHAIN]: urReverse(''), [R_DEFAULT]: urReverse(''), [R_ETHEREUM]: urReverse('') } })),
    // Mainnet's name sets another address for Gnosis, where a send to it
    // goes: it isn't this address's name there.
    deviation('ethereum-other-chain-address', base({ calls: { ...MAINNET_ONLY, ...FORWARD_ETHEREUM, [F_CHAIN]: urMulticoin(OTHER) } })),
    // The chain's reverse claims a name whose chain record is empty, so the
    // Universal Resolver reports a mismatch; its Ethereum address is this
    // one, which the address lookup on Gnosis gives: shown.
    deviation('chain-mismatch-resolves-back', base({ calls: { [R_CHAIN]: mismatch('vitalik.eth'), ...FORWARD_ETHEREUM } })),
    // The chain's reverse claims a name whose chain record is another
    // address: UNVERIFIED, and the default and Ethereum reverses, which
    // name someone else, aren't read.
    deviation('chain-claim-stops', base({ calls: { [R_CHAIN]: mismatch('vitalik.eth', OTHER), [R_DEFAULT]: urReverse('other.eth'), [R_ETHEREUM]: urReverse('other.eth'), ...FORWARD_ETHEREUM, [F_CHAIN]: urMulticoin(OTHER) } })),
    // The default reverse claims a name that resolves elsewhere on Gnosis:
    // UNVERIFIED, and mainnet's name isn't read.
    deviation('default-claim-stops', base({ calls: { ...NO_CHAIN, [R_DEFAULT]: mismatch('vitalik.eth'), [R_ETHEREUM]: urReverse('other.eth'), ...FORWARD_ETHEREUM, [F_ETHEREUM]: urAddress(OTHER) } })),
    // A claimed name with no resolver: the address lookup's NO_ADDRESS, so
    // UNVERIFIED.
    deviation('forward-no-resolver', base({ calls: { ...MAINNET_ONLY, [F_CHAIN]: revert(NOT_FOUND), [F_DEFAULT]: revert(NOT_FOUND), [F_ETHEREUM]: revert(NOT_FOUND) } })),
    // The endpoints disagree on the claimed name's chain record: the
    // address lookup's conflict, so UNVERIFIED.
    deviation('forward-conflict', base({ calls: { ...MAINNET_ONLY, ...FORWARD_ETHEREUM }, hosts: split(F_CHAIN, (i) => urMulticoin('0x' + String(i + 1).repeat(40))) })),
    // The forward check is the address lookup: an old resolver's reverts on
    // the chain's and the default record are no record, and its Ethereum
    // address resolves back.
    deviation('forward-old-resolver', base({ calls: { ...MAINNET_ONLY, [F_CHAIN]: revert(LACKS_MULTICOIN), [F_DEFAULT]: revert(LACKS_MULTICOIN), [F_ETHEREUM]: urAddress(ACCOUNT) } })),
    // The default reverse names someone whose resolver has no multicoin
    // records: the Universal Resolver's check reverts, with no name to
    // check. RESOLUTION_ERROR, and mainnet's name isn't read.
    deviation('default-old-resolver', base({ calls: { ...NO_CHAIN, [R_DEFAULT]: revert(LACKS_MULTICOIN), [R_ETHEREUM]: urReverse('vitalik.eth'), ...FORWARD_ETHEREUM } })),
    // The endpoints disagree on the default reverse: that conflict, with its
    // own trust; mainnet's name isn't read.
    deviation('default-conflict', base({ calls: { ...NO_CHAIN, [R_ETHEREUM]: urReverse('vitalik.eth'), ...FORWARD_ETHEREUM }, hosts: split(R_DEFAULT, (i) => urReverse(`name${i}.eth`)) })),
    // A WNS name resolves on mainnet only: UNVERIFIED with no forward read.
    deviation('namenft-claim', base({ calls: { ...NO_CHAIN, [R_DEFAULT]: mismatch('alice.wei') } })),
    // An unnormalized name: UNVERIFIED with its cause and no forward read,
    // whether the default reverse verified it, the chain's did (at once),
    // or a mismatch claims it; the lookup stops there.
    deviation('unnormalized-default', base({ calls: { ...NO_CHAIN, [R_DEFAULT]: urReverse('vitaIik.eth'), [R_ETHEREUM]: urReverse('vitalik.eth'), ...FORWARD_ETHEREUM } }), { patches: ['reverse-normalized'] }),
    deviation('unnormalized-chain', base({ calls: { [R_CHAIN]: urReverse('vitaIik.eth'), [R_DEFAULT]: urReverse('vitalik.eth'), ...FORWARD_ETHEREUM } }), { patches: ['reverse-normalized'] }),
    deviation('unnormalized-mismatch', base({ calls: { [R_CHAIN]: mismatch('vitaIik.eth'), [R_DEFAULT]: urReverse('vitalik.eth'), ...FORWARD_ETHEREUM } }), { patches: ['reverse-normalized'] }),
    // Through Myotis: three reverse record operations, then the name's
    // three address record operations, each verified.
    deviation('myotis', base({ network: order(['myotis']), myotis: MYOTIS({ ...MAINNET_ONLY, [R_CHAIN]: { revert: NOT_FOUND }, ...FORWARD_ETHEREUM }) })),
    // Through Myotis with no name anywhere: three reverse operations, and no
    // NameNFT call after the Ethereum one.
    deviation('myotis-none', base({ network: order(['myotis']), myotis: MYOTIS({ [R_CHAIN]: { revert: NOT_FOUND }, [R_DEFAULT]: urReverse(''), [R_ETHEREUM]: urReverse('') }) })),
    // Through Myotis, a mismatch on the chain's reverse: the proven revert's
    // claim, then the address lookup.
    deviation('myotis-mismatch-resolves-back', base({ network: order(['myotis']), myotis: MYOTIS({ [R_CHAIN]: { revert: mismatchData('vitalik.eth') }, ...FORWARD_ETHEREUM }) })),
    // Myotis can't read the chain's reverse, so Direct finds it empty,
    // unverified; Myotis reads the rest. The name is only as sure as that
    // read: it carries Direct's trust.
    deviation('weakest-trust', base({
      network: order(['myotis', 'direct']),
      sources: [{ id: 'pub', coverage: { 1: 'https://a.rpc.example' } }],
      sourceList: [{ id: 'pub', builtin: true }],
      calls: { [R_CHAIN]: urReverse('') },
      myotis: MYOTIS({ ...MAINNET_ONLY, [R_CHAIN]: { unavailable: true }, ...FORWARD_ETHEREUM }),
    })),
    // The same for NO_REVERSE, for an UNVERIFIED claim that fails the
    // forward check, and for an unnormalized claim.
    deviation('weakest-trust-none', base({
      network: order(['myotis', 'direct']),
      sources: [{ id: 'pub', coverage: { 1: 'https://a.rpc.example' } }],
      sourceList: [{ id: 'pub', builtin: true }],
      calls: { [R_CHAIN]: urReverse('') },
      myotis: MYOTIS({ [R_CHAIN]: { unavailable: true }, [R_DEFAULT]: urReverse(''), [R_ETHEREUM]: urReverse('') }),
    })),
    deviation('weakest-trust-unverified', base({
      network: order(['myotis', 'direct']),
      sources: [{ id: 'pub', coverage: { 1: 'https://a.rpc.example' } }],
      sourceList: [{ id: 'pub', builtin: true }],
      calls: { [R_CHAIN]: urReverse('') },
      myotis: MYOTIS({ [R_CHAIN]: { unavailable: true }, [R_DEFAULT]: { revert: mismatchData('vitalik.eth') }, ...FORWARD_ETHEREUM, [F_ETHEREUM]: urAddress(OTHER) }),
    })),
    deviation('weakest-trust-unnormalized', base({
      network: order(['myotis', 'direct']),
      sources: [{ id: 'pub', coverage: { 1: 'https://a.rpc.example' } }],
      sourceList: [{ id: 'pub', builtin: true }],
      calls: { [R_CHAIN]: urReverse('') },
      myotis: MYOTIS({ [R_CHAIN]: { unavailable: true }, [R_DEFAULT]: urReverse('vitaIik.eth') }),
    }), { patches: ['reverse-normalized'] }),
    // Each chain has its own cache entry: mainnet reads again, and Gnosis
    // is answered from its own.
    deviation('cache', base({ calls: { ...MAINNET_ONLY, ...FORWARD_ETHEREUM } }), {
      steps: [{ call: reverse() }, { after: 1000, call: reverse(1) }, { after: 1000, call: reverse() }],
    }),
    // Reference scenarios: the lookup stops at the chain's reverse, as the
    // reference does. A conflict; the resolver's own error; the revert of a
    // name whose resolver has no multicoin records; a mismatch without a
    // claimed name.
    one('reverse-multicoin-conflict', base({ calls: MAINNET_ONLY, hosts: split(R_CHAIN, (i) => urReverse(`name${i}.eth`)) }), reverse()),
    one('reverse-multicoin-error', base({ calls: { ...MAINNET_ONLY, [R_CHAIN]: revert(BOOM) } }), reverse()),
    one('reverse-multicoin-old-resolver', base({ calls: { ...MAINNET_ONLY, [R_CHAIN]: revert(LACKS_MULTICOIN) } }), reverse()),
    one('reverse-multicoin-mismatch-no-claim', base({ calls: { ...MAINNET_ONLY, [R_CHAIN]: mismatch('') } }), reverse()),
    // Chain 1 is the reference's: the zero address's primary name, as the
    // Universal Resolver verified it.
    one('reverse-zero-address', base({ calls: { [R_ETHEREUM]: urReverse('vitalik.eth') } }), reverse(1, ZERO)),
  ];
}

// The Gnosis scenarios the evm-reverse patch must leave unchanged. With every
// reverse lookup on chain 1 (found by their steps), generation runs each
// with the patch too, and fails if anything differs.
const EVM_REVERSE_STOPS = ['reverse-multicoin-conflict', 'reverse-multicoin-error', 'reverse-multicoin-old-resolver', 'reverse-multicoin-mismatch-no-claim'];

/** Whether a scenario looks up a reverse on chain 1. */
function reversesOnChainOne(scenario) {
  return scenario.steps.some((step) => (step.calls ?? (step.call ? [step.call] : []))
    .some((call) => call.fn === 'resolveEnsReverse' && (call.args[1] ?? 1) === 1));
}

/** A scenario recorded with main's #1076 (reference patch `no-colibri-names`). */
function noColibriNames(scenario) {
  return { ...scenario, patches: [...(scenario.patches ?? []), 'no-colibri-names'] };
}

/**
 * Main's #1076 (reference patch `no-colibri-names`): the ports of
 * ens-resolver.test.js's "Colibri answers no name lookup (#1076)" tests at
 * NO_COLIBRI_NAMES_REF. Colibri is scripted with forgeries, as there, so the
 * unpatched reference's results show what a public RPC could have made it
 * answer; the next method answers instead, with its own label.
 */
function noColibriNamesScenarios(ethers, base, one, order, GOOD, EVIL) {
  const coder = ethers.AbiCoder.defaultAbiCoder();
  const ACCOUNT = '0x' + 'ab'.repeat(20);
  const FORGED = '0x' + 'ee'.repeat(20);
  const urAddress = (address) => ({ data: coder.encode(['bytes', 'address'], [coder.encode(['address'], [address]), '0x' + '22'.repeat(20)]) });
  const urReverse = (name) => ({ data: coder.encode(['string', 'address', 'address'], [name, '0x' + '22'.repeat(20), '0x' + '33'.repeat(20)]) });
  const nftString = (text) => ({ data: coder.encode(['string'], [text]) });
  const nftAddress = (address) => ({ data: coder.encode(['address'], [address]) });
  const COLIBRI = (calls) => ({ prover: 'https://prover.example', calls });
  const address = (name) => ({ fn: 'resolveEnsAddress', args: [name] });
  const reverse = { fn: 'resolveEnsReverse', args: [ACCOUNT] };
  // A legacy configuration: `primary` alone, as the old settings wrote it.
  const legacy = (primary) => ({ verification: { primary }, quorum: order(['quorum']).quorum });
  return [
    // The old default, a Colibri primary and no order: Myotis, then the quorum.
    noColibriNames(one('no-colibri-names-legacy-default', base({ network: legacy('colibri'), colibri: COLIBRI({ resolve: EVIL }) }))),
    // Send-to-name: Colibri first, the quorum's address.
    noColibriNames(one('no-colibri-names-address', base({
      network: order(['colibri', 'quorum']),
      calls: { resolve: GOOD, 'resolve:addr': urAddress(ACCOUNT) },
      colibri: COLIBRI({ 'resolve:addr': urAddress(FORGED) }),
    }), address('pay.eth'))),
    // Colibri alone: a primary name from the quorum.
    noColibriNames(one('no-colibri-names-alone-reverse', base({
      network: order(['colibri']),
      calls: { reverse: urReverse('vitalik.eth') },
      colibri: COLIBRI({ reverse: urReverse('forged.eth') }),
    }), reverse)),
    // The shipped order, Myotis off: a .wei address through the WNS
    // contract, from the quorum.
    noColibriNames(one('no-colibri-names-default-order-wei', base({
      network: order(['myotis', 'colibri', 'quorum'], true),
      calls: { 'wns:addr': nftAddress(ACCOUNT) },
      colibri: COLIBRI({ 'wns:addr': nftAddress(FORGED) }),
    }), address('alice.wei'))),
    // A WNS primary name and its forward check, from the quorum.
    noColibriNames(one('no-colibri-names-wns-reverse', base({
      network: order(['colibri', 'quorum']),
      calls: { reverse: urReverse(''), 'wns:reverse': nftString('alice.wei'), 'wns:addr': nftAddress(ACCOUNT), 'gns:reverse': nftString('') },
      colibri: COLIBRI({ reverse: urReverse(''), 'wns:reverse': nftString('forged.wei'), 'wns:addr': nftAddress(ACCOUNT), 'gns:reverse': nftString('') }),
    }), reverse)),
    // Direct after Colibri: Direct answers, unverified.
    noColibriNames(one('no-colibri-names-direct', base({
      network: order(['colibri', 'direct']),
      sources: [{ id: 'pub', coverage: { 1: ENDPOINTS[0] } }],
      sourceList: [{ id: 'pub', builtin: true }],
      calls: { resolve: GOOD, 'resolve:addr': urAddress(ACCOUNT) },
      colibri: COLIBRI({ 'resolve:addr': urAddress(FORGED) }),
    }), address('direct.eth'))),
    // Colibri alone, Myotis ready: Myotis answers first.
    noColibriNames(one('no-colibri-names-alone-myotis', base({
      network: order(['colibri']),
      myotis: { enabled: true, ready: true, block: 23_456_789, calls: { resolve: GOOD } },
      colibri: COLIBRI({ resolve: EVIL }),
    }))),
  ];
}

/** Myotis and Colibri, alone, in the method order, and across transitions. */
function verifiedPaths(ethers, base, one, order, GOOD, lookup) {
  const coder = ethers.AbiCoder.defaultAbiCoder();
  const notFound = ethers.id('ResolverNotFound(bytes)').slice(0, 10) + coder.encode(['bytes'], ['0x00']).slice(2);
  const COLIBRI = (calls) => ({ prover: 'https://prover.example', calls });
  return [
    one('myotis-verified', base({ network: order(['myotis', 'colibri', 'quorum']), myotis: { enabled: true, ready: true, calls: { resolve: GOOD } } })),
    one('myotis-not-ready-falls-to-quorum', base({ network: order(['myotis', 'quorum']), myotis: { enabled: true, ready: false } })),
    // Main's #1076: Colibri answers no name, so each of its scenarios below
    // is recorded with the reference patch, its answer the next method's.
    noColibriNames(one('colibri-verified', base({ network: order(['colibri', 'quorum']), colibri: COLIBRI({ resolve: GOOD }) }))),
    noColibriNames(one('colibri-resolver-not-found', base({ network: order(['colibri', 'quorum']), colibri: COLIBRI({ resolve: { revert: notFound } }) }))),
    // A label of 150 é (300 bytes) through each verified method alone:
    // its adapter's universalResolverCall refuses it in dnsEncode, and
    // that error is what the lookup ends with.
    {
      id: 'myotis-label-over-255-bytes',
      world: base({ network: order(['myotis']), myotis: { enabled: true, ready: true, calls: { resolve: GOOD } } }),
      steps: [
        { call: content(`${'é'.repeat(150)}.eth`) },
        { after: 1000, call: { fn: 'resolveEnsAddress', args: [`${'é'.repeat(150)}.eth`] } },
      ],
    },
    noColibriNames({
      id: 'colibri-label-over-255-bytes',
      world: base({ network: order(['colibri']), colibri: COLIBRI({ resolve: GOOD }) }),
      steps: [
        { call: content(`${'é'.repeat(150)}.eth`) },
        { after: 1000, call: { fn: 'resolveEnsAddress', args: [`${'é'.repeat(150)}.eth`] } },
      ],
    }),
    noColibriNames(one('colibri-unavailable-falls-to-quorum', base({ network: order(['colibri', 'quorum']), colibri: COLIBRI({ resolve: { unavailable: true } }) }))),
    // Colibri with ethers' built-in CCIP-Read, and two operations at once:
    // every raw call belongs to its own operation.
    noColibriNames(one('colibri-ccip', base({
      network: order(['colibri']),
      colibri: COLIBRI({ resolve: { revert: lookup }, callback: GOOD }),
      gateways: { 'gw.example': { delay: 50, body: JSON.stringify({ data: '0xcafe' }) } },
    }))),
    noColibriNames({
      id: 'colibri-concurrent',
      world: base({ network: order(['colibri']), colibri: COLIBRI({ resolve: GOOD }) }),
      steps: [{ calls: [content(), content('nick.eth')] }],
    }),
    one('myotis-ccip', base({
      network: order(['myotis', 'quorum']),
      myotis: { enabled: true, ready: true, calls: { resolve: { revert: lookup }, callback: GOOD } },
      gateways: { 'gw.example': { delay: 50, body: JSON.stringify({ data: '0xcafe' }) } },
    })),
    {
      // Availability changes during the operation's gateway fetch, between
      // its raw calls. MyotisProvider checks the epoch the operation started
      // with before each call, so the callback is never sent: the operation
      // fails (`error`), the order continues to quorum, and the attempt,
      // which crossed the change, restarts through Myotis.
      id: 'myotis-lifecycle-between-calls',
      world: base({
        network: order(['myotis', 'quorum']),
        myotis: { enabled: true, ready: true, calls: { resolve: { revert: lookup }, callback: GOOD } },
        gateways: { 'gw.example': { delay: 50, body: JSON.stringify({ data: '0xcafe' }) } },
      }),
      steps: [{ call: content(), events: [{ at: 30, myotis: { ready: true } }] }],
    },
    // Quorum can only reach one source (two endpoints): unverified, held
    // while Myotis is tried, which then answers verified.
    one('prefer-verified-holds-unverified', base({ endpoints: ['https://a.rpc.example', 'https://b.rpc.example'], network: order(['quorum', 'myotis'], true), myotis: { enabled: true, ready: true, calls: { resolve: GOOD } } })),
    {
      // Myotis becomes ready while quorum is resolving: the result is
      // discarded and the lookup restarts, now through Myotis.
      id: 'myotis-ready-mid-flight',
      world: base({ network: order(['myotis', 'quorum']), myotis: { enabled: true, ready: false, calls: { resolve: GOOD } } }),
      steps: [{ call: content(), events: [{ at: 30, myotis: { ready: true } }] }],
    },
    {
      // Three transitions, each during an attempt: the lookup gives up.
      id: 'lifecycle-flapping',
      world: base({}),
      steps: [{ call: content(), events: [{ at: 30, myotis: { ready: false } }, { at: 75, myotis: { ready: false } }, { at: 100, myotis: { ready: false } }] }],
    },
  ];
}

/** Address and reverse lookups, ENS and WNS/GNS. */
function addressAndReverse(ethers, base, one) {
  const coder = ethers.AbiCoder.defaultAbiCoder();
  const ACCOUNT = '0x' + 'ab'.repeat(20);
  const urAddress = (address) => ({ data: coder.encode(['bytes', 'address'], [coder.encode(['address'], [address]), '0x' + '22'.repeat(20)]) });
  const urMulticoin = (bytes) => ({ data: coder.encode(['bytes', 'address'], [coder.encode(['bytes'], [bytes]), '0x' + '22'.repeat(20)]) });
  const urReverse = (name) => ({ data: coder.encode(['string', 'address', 'address'], [name, '0x' + '22'.repeat(20), '0x' + '33'.repeat(20)]) });
  const mismatch = ethers.id('ReverseAddressMismatch(string,bytes)').slice(0, 10) + coder.encode(['string', 'bytes'], ['claimed.eth', '0x']).slice(2);
  const nftString = (text) => ({ data: coder.encode(['string'], [text]) });
  const nftAddress = (address) => ({ data: coder.encode(['address'], [address]) });
  const nftBytes = (bytes) => ({ data: coder.encode(['bytes'], [bytes]) });
  const address = (name, chainId) => ({ fn: 'resolveEnsAddress', args: chainId === undefined ? [name] : [name, chainId] });
  const reverse = { fn: 'resolveEnsReverse', args: [ACCOUNT] };
  const revert = (data) => ({ rpc_error: { code: 3, message: 'execution reverted', data } });
  const reverseLookup = (urls, extraData) => revert('0x556f1830' + coder.encode(
    ['address', 'string[]', 'bytes', 'bytes4', 'bytes'], [UR, urls, '0x0102', '0xdeadbeef', extraData]).slice(2));
  const GOOD_URL = Buffer.from('https://gw.example/{sender}/{data}.json').toString('hex');
  const FAIL_URL = Buffer.from('https://gw-fail.example/{sender}/{data}.json').toString('hex');
  // An OffchainLookup whose URL array claims `count` entries and holds none.
  const hugeCountLookup = (count) => {
    const word = (n) => BigInt(n).toString(16).padStart(64, '0');
    const head = UR.slice(2).toLowerCase().padStart(64, '0') + word(160) + word(192) + 'deadbeef'.padEnd(64, '0') + word(256);
    return revert('0x556f1830' + head + word(count) + word(2) + '0102'.padEnd(64, '0') + word(1) + '09'.padEnd(64, '0'));
  };
  // An OffchainLookup whose URLs are raw bytes (hex), so one can be
  // invalid UTF-8.
  const rawReverseLookup = (urls) => {
    const word = (n) => n.toString(16).padStart(64, '0');
    const pad = (hex) => hex + '0'.repeat((64 - (hex.length % 64)) % 64);
    const strings = urls.map((hex) => word(hex.length / 2) + pad(hex));
    let offset = urls.length * 32;
    const offsets = strings.map((encoded) => { const at = offset; offset += encoded.length / 2; return word(at); });
    const array = word(urls.length) + offsets.join('') + strings.join('');
    const bytes = (hex) => word((hex.length - 2) / 2) + pad(hex.slice(2));
    const callData = bytes('0x0102');
    const at = 160 + array.length / 2;
    const head = UR.slice(2).toLowerCase().padStart(64, '0') + word(160) + word(at) + 'deadbeef'.padEnd(64, '0') + word(at + callData.length / 2);
    return revert('0x556f1830' + head + array + callData + bytes('0x09'));
  };
  return [
    one('address-agree', base({ calls: { resolve: urAddress(ACCOUNT) } }), address('vitalik.eth')),
    // Base's own record: the core names it (deviation `evm-fallback`).
    { ...one('address-multicoin-base', base({ calls: { resolve: urMulticoin(ACCOUNT) } }), address('vitalik.eth', 8453)), deviation: 'evm-fallback', patches: ['evm-fallback'] },
    one('address-zero-is-no-address', base({ calls: { resolve: urAddress(ethers.ZeroAddress) } }), address('vitalik.eth')),
    {
      // A label of 150 é is 300 bytes: ethers' dnsEncode(name, 255) refuses
      // it in every leg, with its own message. One of exactly 255 bytes
      // resolves.
      id: 'ens-label-over-255-bytes',
      world: base({}),
      steps: [
        { call: content(`${'é'.repeat(150)}.eth`) },
        { after: 1000, call: { fn: 'resolveEnsAddress', args: [`${'é'.repeat(150)}.eth`] } },
        { after: 1000, call: content(`${'a'.repeat(255)}.eth`) },
      ],
    },
    one('reverse-agree', base({ calls: { reverse: urReverse('vitalik.eth') } }), reverse),
    one('reverse-mismatch', base({ calls: { reverse: { rpc_error: { code: 3, message: 'execution reverted', data: mismatch } } } }), reverse),
    one('reverse-ens-empty-then-wns', base({ calls: { reverse: urReverse(''), 'wns:reverse': nftString('alice.wei'), 'wns:addr': nftAddress(ACCOUNT), 'gns:reverse': nftString('') } }), reverse),
    one('reverse-ens-and-wns-empty-then-gns', base({ calls: { reverse: urReverse(''), 'wns:reverse': nftString(''), 'gns:reverse': nftString('bob.gwei'), 'gns:addr': nftAddress(ACCOUNT) } }), reverse),
    // Reverse error outcomes agree on ethers' composed message (design
    // 0004, Errors): callbacks with different data conflict, legacy
    // envelopes differing only in info.error.data agree, and invalid URLs
    // at different indexes are different identities (those at the same
    // index agree).
    one('reverse-callbacks-differ', base({
      calls: { callback: { rpc_error: { code: 3, message: 'execution reverted', data: '0xdeadbeef' } } },
      hosts: Object.fromEntries(ENDPOINTS.map((url, i) => [new URL(url).host, { calls: { reverse: reverseLookup([`https://gw.example/{sender}/{data}.json`], `0x0${i}`) } }])),
      gateways: { 'gw.example': { body: JSON.stringify({ data: '0xcafe' }) } },
    }), reverse),
    one('reverse-legacy-envelopes-agree', base({
      hosts: Object.fromEntries(ENDPOINTS.map((url, i) => [new URL(url).host, { calls: { reverse: { rpc_error: { code: 3, message: 'execution reverted', data: { legacy: `envelope ${i}` } } } } }])),
    }), reverse),
    // Odd-length revert data: spelunkData accepts it, getBytes refuses it,
    // and each node's error carries its own value, so the votes conflict.
    one('reverse-odd-revert-data-conflicts', base({
      hosts: Object.fromEntries(ENDPOINTS.map((url, i) => [new URL(url).host, { calls: { reverse: { rpc_error: { code: 3, message: 'execution reverted', data: `0x${String(i + 1).repeat(3)}` } } } }])),
    }), reverse),
    // OffchainLookups whose URL count is near 2^53: ethers' message prints
    // the offset as a double, and the counts differ, so the votes conflict.
    one('reverse-huge-lookup-counts-conflict', base({
      hosts: Object.fromEntries(ENDPOINTS.map((url, i) => [new URL(url).host, { calls: { reverse: hugeCountLookup(2n ** 53n - 1n - BigInt(2 * i)) } }])),
    }), reverse),
    one('reverse-invalid-urls-at-different-indexes', base({
      hosts: Object.fromEntries(ENDPOINTS.map((url, i) => [new URL(url).host, { calls: { reverse: rawReverseLookup(i % 2 === 0 ? ['ffff', GOOD_URL] : [FAIL_URL, 'ffff']) } }])),
      gateways: { 'gw-fail.example': { status: 500 }, 'gw.example': { body: JSON.stringify({ data: '0xcafe' }) } },
    }), reverse),
    one('reverse-wns-claim-fails-forward-then-gns-empty', base({ calls: { reverse: urReverse(''), 'wns:reverse': nftString('alice.wei'), 'wns:addr': nftAddress('0x' + 'cd'.repeat(20)), 'gns:reverse': nftString('') } }), reverse),
    one('gns-content', base({ calls: { 'gns:contenthash': nftBytes('0xe3010170122073a0d88f400948a45b350423e94a7834ce96ef990fdb5da450d49f8bfed52c1f') } }), content('bob.gwei')),
    one('wns-content', base({ calls: { 'wns:contenthash': nftBytes('0xe3010170122073a0d88f400948a45b350423e94a7834ce96ef990fdb5da450d49f8bfed52c1f') } }), content('alice.wei')),
    one('wns-address-on-l2', base({}), address('alice.wei', 8453)),
    // Through Myotis: the ENS reverse is a record operation; WNS calls are
    // the resolver's own NameNFT operations, with the optimistic block.
    one('myotis-reverse-then-wns', base({
      network: { ...QUORUM_NETWORK, verification: { order: ['myotis'], preferVerified: false } },
      myotis: { enabled: true, ready: true, block: 23_456_789, calls: { reverse: urReverse(''), 'wns:reverse': nftString('alice.wei'), 'wns:addr': nftAddress(ACCOUNT) } },
    }), reverse),
    {
      // Availability changes during the WNS forward check of a Myotis
      // reverse. readMyotisReverse catches that failure itself, keeps the
      // unverified claim and tries GNS; tryMyotisReverse's check around the
      // whole method then throws MYOTIS_LIFECYCLE_CHANGED, and the lookup
      // restarts through Myotis at once, with no quorum I/O.
      id: 'myotis-reverse-lifecycle-forward-check',
      world: base({
        network: { ...QUORUM_NETWORK, verification: { order: ['myotis', 'quorum'], preferVerified: false } },
        myotis: { enabled: true, ready: true, block: 23_456_789, calls: { reverse: urReverse(''), 'wns:reverse': nftString('alice.wei'), 'wns:addr': nftAddress(ACCOUNT), 'gns:reverse': nftString('') } },
        calls: { reverse: urReverse(''), 'wns:reverse': nftString('alice.wei'), 'wns:addr': nftAddress(ACCOUNT), 'gns:reverse': nftString('') },
      }),
      steps: [{ call: reverse, events: [{ at: 25, myotis: { ready: true } }] }],
    },
    one('myotis-wns-content', base({
      network: { ...QUORUM_NETWORK, verification: { order: ['myotis'], preferVerified: false } },
      myotis: { enabled: true, ready: true, block: 23_456_789, calls: { 'wns:contenthash': nftBytes('0xe3010170122073a0d88f400948a45b350423e94a7834ce96ef990fdb5da450d49f8bfed52c1f') } },
    }), content('alice.wei')),
    // A NameNFT call that doesn't succeed is a failed operation; the
    // order moves on to quorum.
    one('myotis-wns-call-unavailable', base({
      network: { ...QUORUM_NETWORK, verification: { order: ['myotis', 'quorum'], preferVerified: false } },
      myotis: { enabled: true, ready: true, block: 23_456_789, calls: { 'wns:contenthash': { unavailable: true } } },
      calls: { 'wns:contenthash': nftBytes('0xe3010170122073a0d88f400948a45b350423e94a7834ce96ef990fdb5da450d49f8bfed52c1f') },
    }), content('alice.wei')),
    one('myotis-wns-call-revert', base({
      network: { ...QUORUM_NETWORK, verification: { order: ['myotis', 'quorum'], preferVerified: false } },
      myotis: { enabled: true, ready: true, block: 23_456_789, calls: { 'wns:contenthash': { revert: '0x12345678' } } },
      calls: { 'wns:contenthash': nftBytes('0xe3010170122073a0d88f400948a45b350423e94a7834ce96ef990fdb5da450d49f8bfed52c1f') },
    }), content('alice.wei')),
    // Availability changes in the middle of each kind of operation.
    {
      id: 'myotis-record-lifecycle-mid-operation',
      world: base({
        network: { ...QUORUM_NETWORK, verification: { order: ['myotis', 'quorum'], preferVerified: false } },
        myotis: { enabled: true, ready: true, calls: { resolve: urAddress(ACCOUNT) } },
        calls: { resolve: urAddress(ACCOUNT) },
      }),
      steps: [{ call: address('vitalik.eth'), events: [{ at: 5, myotis: { ready: true } }] }],
    },
    {
      id: 'myotis-call-lifecycle-mid-operation',
      world: base({
        network: { ...QUORUM_NETWORK, verification: { order: ['myotis', 'quorum'], preferVerified: false } },
        myotis: { enabled: true, ready: true, block: 23_456_789, calls: { 'wns:contenthash': nftBytes('0xe3010170122073a0d88f400948a45b350423e94a7834ce96ef990fdb5da450d49f8bfed52c1f') } },
        calls: { 'wns:contenthash': nftBytes('0xe3010170122073a0d88f400948a45b350423e94a7834ce96ef990fdb5da450d49f8bfed52c1f') },
      }),
      steps: [{ call: content('alice.wei'), events: [{ at: 5, myotis: { ready: true } }] }],
    },
  ];
}

/** Tezos Domains: the pinned resolver with a scripted node per endpoint. */
function tezosScenarios() {
  const T = ['https://t1.tez.example', 'https://t2.tez.example', 'https://t3.tez.example'];
  const SITE = 'ipfs://bafybeigdyrzt5sfp7udm7hu76uh7y26nf3efuylqabf3oclgtqy55fbzdi/';
  const base = (extra) => ({ endpoints: T, record: tezRecord({ 'web:content_url': SITE, 'td:ttl': 600 }), expiry: '2030-01-01T00:00:00Z', ...extra });
  const tez = (name = 'alice.tez') => ({ fn: 'resolveTezosDomain', args: [name] });
  const one = (id, world, steps = [{ call: tez() }]) => ({ id, system: 'tezos', world, steps });
  return [
    one('tezos-agree', base({}), [{ call: tez() }, { after: 1000, call: tez() }, { after: 60_000, call: tez('bob.tez') }]),
    one('tezos-one-liar', base({ hosts: { 't2.tez.example': { record: tezRecord({ 'web:content_url': 'https://evil.example/' }) } } })),
    one('tezos-head-outlier', base({ hosts: { 't3.tez.example': { level: TEZ_HEAD - 61 } } })),
    one('tezos-heads-scattered', base({ hosts: { 't1.tez.example': { level: TEZ_HEAD - 200 }, 't3.tez.example': { level: TEZ_HEAD + 200 } } })),
    one('tezos-anchor-split', base({ hosts: { 't2.tez.example': { fork: true } } })),
    one('tezos-two-down', base({ hosts: { 't1.tez.example': { fail: true }, 't2.tez.example': { hang: true } } }), [{ call: tez() }, { after: 1000, call: tez() }]),
    one('tezos-all-down', base({ hosts: { 't1.tez.example': { fail: true }, 't2.tez.example': { fail: true }, 't3.tez.example': { fail: true } } }), [{ call: tez() }, { after: 1000, call: tez() }]),
    one('tezos-expired', base({ expiry: '2020-01-01T00:00:00Z' })),
    // 24:00 with a nonzero fraction, however small, is NaN in V8: ignored.
    one('tezos-expiry-midnight-fraction', base({ expiry: '2020-01-01T24:00:00.0001Z' })),
    one('tezos-expiry-unparseable', base({ expiry: 'not a date' })),
    one('tezos-redirect', base({ record: tezRecord({ 'web:redirect_url': 'https://alice.example/' }) })),
    one('tezos-no-website', base({ record: tezRecord({ 'td:ttl': 60 }, null) })),
    // No td:ttl: the result has `ttl` present and undefined.
    one('tezos-no-website-no-ttl', base({ record: tezRecord({}) })),
    one('tezos-no-record', base({ record: null }), [{ call: tez() }, { after: 29_999, call: tez() }, { after: 1, call: tez() }]),
    one('tezos-registry-script-fails', base({ hosts: { 't1.tez.example': { scriptFail: true } } })),
    one('tezos-invalid-name', base({}), [{ call: tez('alice.eth') }]),
    // No anchor hash at all, and no successful lookup: distinct errors.
    one('tezos-no-anchor', base({ hosts: Object.fromEntries(T.map((url) => [new URL(url).host, { anchorFail: true }])) })),
    one('tezos-all-lookups-fail', base({ hosts: Object.fromEntries(T.map((url) => [new URL(url).host, { scriptFail: true }])) })),
    // A lookup failing on cached discovery rediscovers once, then gives up.
    one('tezos-cached-discovery-lookup-fails', base({}), [
      { call: tez() },
      { after: 1000, world: { hosts: { 't1.tez.example': { recordFail: true } } }, call: tez('bob.tez') },
    ]),
    // Promise.all: one node's chain id fails while its header hangs; the
    // head fetch fails at once instead of waiting for the header.
    one('tezos-head-chain-fails-header-hangs', base({ hosts: { 't1.tez.example': { chainFail: true, headerHang: true } } })),
    // Deviation vectors (see deviationScenarios): a past expiry in a
    // format only V8 reads, and a node whose answers outgrow the cap.
    { ...one('deviation-tezos-expiry', base({ expiry: 'Wed, 01 Jan 2020 00:00:00 GMT' })), deviation: 'tezos-expiry', patches: ['tezos-expiry'] },
    { ...one('deviation-response-caps-tezos', base({ bounds: { answerBytes: 4096 }, hosts: { 't3.tez.example': { pad: 5000 } } })), deviation: 'response-caps', patches: ['response-caps'] },
    // A head conflict: its groups publish hosts, the core holds
    // references, so it is 401 bytes, not 353, and a 377-byte bound
    // refuses it.
    {
      ...one('deviation-reply-size-tezos-conflict', base({ bounds: { replyBytes: 377 }, hosts: { 't1.tez.example': { level: TEZ_HEAD - 200 }, 't3.tez.example': { level: TEZ_HEAD + 200 } } })),
      deviation: 'reply-size',
      patches: ['reply-size'],
    },
    // A result too large to reply is never cached: the second lookup
    // resolves again.
    {
      ...one('deviation-reply-size-tezos-uncached', base({ bounds: { replyBytes: 400 } }), [{ call: tez() }, { after: 1000, call: tez() }]),
      deviation: 'reply-size',
      patches: ['reply-size'],
    },
  ];
}

function loadFakeTimers(checkout) {
  return Module.createRequire(path.join(checkout, 'package.json'))('@sinonjs/fake-timers');
}

// The scenarios main's #1076 changes (reference patch `no-colibri-names`):
// every one a discovery run found among the rest, and the ports of main's
// tests. Generation fails if one is missing or doesn't name the patch.
const NO_COLIBRI_NAMES_SCENARIOS = [
  'colibri-verified', 'colibri-resolver-not-found', 'colibri-label-over-255-bytes',
  'colibri-unavailable-falls-to-quorum', 'colibri-ccip', 'colibri-concurrent',
  'deviation-reverse-normalized-colibri',
  'no-colibri-names-legacy-default', 'no-colibri-names-address', 'no-colibri-names-alone-reverse',
  'no-colibri-names-default-order-wei', 'no-colibri-names-wns-reverse', 'no-colibri-names-direct',
  'no-colibri-names-alone-myotis',
];

async function buildNamingReplay(checkout, ethers, meta) {
  const FakeTimers = loadFakeTimers(checkout);
  const definitions = scenarioDefinitions(ethers);
  const same = (a, b) => JSON.stringify(a) === JSON.stringify(b);
  for (const id of NO_COLIBRI_NAMES_SCENARIOS) {
    const scenario = definitions.find((d) => d.id === id);
    if (!scenario?.patches?.includes('no-colibri-names')) throw new Error(`scenario ${id}: missing, or without no-colibri-names`);
  }
  // Chain 1's reverses, and the Gnosis stops, unpatched by evm-reverse.
  const reverseUnchanged = new Set(definitions.filter((d) => EVM_REVERSE_STOPS.includes(d.id)
    || (reversesOnChainOne(d) && !d.patches?.includes('evm-reverse'))).map((d) => d.id));
  for (const id of EVM_REVERSE_STOPS) {
    if (definitions.find((d) => d.id === id)?.patches?.length !== undefined) throw new Error(`scenario ${id}: evm-reverse must leave it unpatched`);
  }
  if (reverseUnchanged.size < 20) throw new Error(`only ${reverseUnchanged.size} scenarios pin chain 1's reverse`);
  const out = [];
  for (const scenario of definitions) {
    const run = await runScenario(checkout, ethers, FakeTimers, scenario);
    if (scenario.patches?.length) {
      // The patches must show: the unpatched reference differs in its
      // results or its I/O.
      const plain = await runScenario(checkout, ethers, FakeTimers, { ...scenario, deviation: undefined, patches: [] });
      if (same(plain.steps, run.steps) && same(plain.io, run.io)) throw new Error(`patched scenario ${scenario.id}: the patches change nothing`);
      // So must each reference patch on its own.
      for (const id of scenario.patches.filter((patch) => PATCHES[patch]?.(BOUNDS).reference)) {
        const without = await runScenario(checkout, ethers, FakeTimers, { ...scenario, patches: scenario.patches.filter((patch) => patch !== id) });
        if (same(without.steps, run.steps) && same(without.io, run.io)) throw new Error(`patched scenario ${scenario.id}: ${id} changes nothing on its own`);
      }
      run.unpatched = plain.steps.map((step) => step.results);
    }
    if (EVM_FALLBACK_UNCHANGED.includes(scenario.id)) {
      if (scenario.patches?.length) throw new Error(`scenario ${scenario.id}: evm-fallback must leave it unpatched`);
      const patched = await runScenario(checkout, ethers, FakeTimers, { ...scenario, patches: ['evm-fallback'] });
      if (!same(patched.steps, run.steps) || !same(patched.io, run.io)) throw new Error(`scenario ${scenario.id}: the evm-fallback patch changes it`);
    }
    if (reverseUnchanged.has(scenario.id)) {
      const extra = ['evm-fallback', 'evm-reverse'].filter((patch) => !scenario.patches?.includes(patch));
      const patched = await runScenario(checkout, ethers, FakeTimers, { ...scenario, patches: [...(scenario.patches ?? []), ...extra] });
      if (!same(patched.steps, run.steps) || !same(patched.io, run.io)) throw new Error(`scenario ${scenario.id}: the evm-reverse patch changes it`);
    }
    if (CROSS_WAVE_AGREEMENT_UNCHANGED.includes(scenario.id)) {
      if (scenario.patches?.length) throw new Error(`scenario ${scenario.id}: cross-wave-agreement must leave it unpatched`);
      const patched = await runScenario(checkout, ethers, FakeTimers, { ...scenario, patches: ['cross-wave-agreement'] });
      if (!same(patched.steps, run.steps) || !same(patched.io, run.io)) throw new Error(`scenario ${scenario.id}: the cross-wave-agreement patch changes it`);
    }
    out.push(run);
  }
  for (const id of [...EVM_FALLBACK_UNCHANGED, ...CROSS_WAVE_AGREEMENT_UNCHANGED, ...EVM_REVERSE_STOPS]) {
    if (!definitions.some((d) => d.id === id)) throw new Error(`scenario ${id}: missing`);
  }
  return { meta, scenarios: out };
}

module.exports = { buildNamingReplay, runScenario, scenarioDefinitions, loadFakeTimers, PATCHES, NO_COLIBRI_NAMES_SCENARIOS, __toCore, revertData };
