# 0004: Name resolution sessions in the core

**Status:** proposed. Builds on [0001](0001-freedom-cored.md) (process, framing, deadlines) and [0003](0003-naming.md) (codecs and the resolution architecture). It specifies the protocol that 0003's [architecture](0003-naming.md#resolution-architecture) left open, and answers every item of [What design 0004 must satisfy](0003-naming.md#what-design-0004-must-satisfy) (see [Traceability](#traceability)).

**Ground truth** is the replay harness: `vectors/naming-replay.json` runs the pinned resolvers through scripted worlds, and its scenario IDs are cited below in `code`.
- **The oracle:** freedom-browser `fb540328` (the `meta` of the vectors), with its ethers 6.17.0 and `@sinonjs/fake-timers` 15.4.0. A rule main took later is applied to it as a [reference patch](#reference-patches): today, main's #1076, which takes Colibri out of name resolution.
- **Conflicts:** where this document and a vector disagree, the vector wins and the document has a bug.

## Summary

A name lookup becomes a **session** in `freedom-cored`. The session is a sans-I/O state machine in `fc-naming`:
- **main → core:** a `naming.*` request starts or joins a session.
- **core → main:** the session asks main for each I/O it needs, using 0001's support for requests in both directions:
  - `shell.rpc`, `shell.tezos`, `shell.gateway`: HTTP;
  - `shell.verified`: one call proven by Myotis (Colibri runs none: [main's #1076](#mains-1076-colibri-answers-no-name));
  - `shell.prefetch`.
- **The core decides everything else:** which endpoints, which block, deadlines, quarantine, agreement, trust labels, the result, and its cache lifetime.

Main stays a transport and verifier host:
- it maps opaque endpoint references to URLs;
- it performs HTTP through the Electron session's network stack;
- it runs Myotis, and proves the calls the core asks for;
- it turns replies into today's IPC result shapes.

## Goals and non-goals

**Goals**
- **Parity** with the pinned resolvers, observable through the replay vectors: the requests made, their order and timing, cancellations, cache lifetimes, and results with key presence and order.
- **Every deviation** is listed in [Deviations](#deviations) with its failure and cache behavior and a boundary vector.
- **Bounded resources:** every queue, cache, answer, request, decode, session and reply has a byte, count or time bound that sits above every valid case, with a defined result when exhausted.
- **The core is never given an endpoint URL** (0003 decision 3, [as refined below](#secrets)). Server diagnostics stay out of its logs, replies and crash reports.

**Non-goals**
- **New trust semantics** (0003's open question 1), and new record types.
- **Myotis' own networking** (roadmap 3.3): it runs in main as today. Colibri resolves no names ([main's #1076](#mains-1076-colibri-answers-no-name)).
- **Mobile drivers.** The machine is platform-neutral, and what it asks of a host is the same on a phone: HTTP requests, and one proven call at a time. The drivers are the apps' own.

## The protocol

### Methods main calls

All accept caller kinds `chrome` and `shell`. Each resolution carries `private: bool`: the core redacts the name in its logs (`redactForLog`), as today's private-window handlers do.

| Method | Params | Result | Replaces |
|---|---|---|---|
| `naming.configure` | a [configuration snapshot](#configuration) | `{ ens, tezos, lifecycle }` (the new generations; `reset: "providers"` advances the lifecycle) | registry reads, `invalidateCachedProvider` |
| `naming.availability` | `{ ready, enabled }` | `{ lifecycle }` | `myotisManager.onAvailabilityTransition` |
| `naming.resolve_content` | `{ name, private }` | a [resolution reply](#replies) | `resolveEnsContent` |
| `naming.resolve_address` | `{ name, chain_id, private }` | a resolution reply | `resolveEnsAddress` |
| `naming.resolve_reverse` | `{ address, chain_id, private }` | a resolution reply | `resolveEnsReverse` |
| `naming.resolve_tezos` | `{ name, private }` | a resolution reply | `resolveTezosDomain` |
| `naming.invalidate_content` | `{ name }` | `{ evicted: bool }` | `invalidateEnsContent` |
| `naming.invalidate_tezos` | `{ name? }` | `{}` | `invalidateTezosDomain` |

### Admission

This section amends 0001's admission rules for naming.
- **A separate pool:** naming requests don't take 0001's 64 vault-work slots. They have their own limits: at most **32 running sessions** and **256 waiting callers** in all, and at most **64 callers per session**.
- **Every caller counts,** including one answered from the cache or one that joins a running session. The core answers a request over a limit with `busy` at once and keeps nothing for it.
- **The writer:** the naming thread has its own share of 0001's writer, 8 MiB of queued frames, apart from the event loop's. Naming traffic therefore never takes the room that vault and control replies need. Past its share, naming's replies and cancels wait in the naming thread, and its `shell.*` requests wait in their FIFO, where a cancel still removes them; this is never a protocol failure. At shutdown, the event loop closes naming's request admission before it acknowledges, so no `shell.*` request follows the acknowledgement; the waiting replies and cancels still go to the writer, within 0001's bounded drain, and queued requests are dropped unsent. Main itself holds at most 256 naming requests outstanding, which bounds the replies that can wait.
- **The reader:** a frame forwarded to the naming thread keeps its reader credit until that thread has handled it. 0001's bound on unhandled frames therefore covers naming's mailbox too, and that bound counts bytes as well as frames.
- **Arguments:** an `attempts_used` of three or more, or a `deadline_ms` over 120 s, is `invalid_argument`. Main never sends either.
- **One terminal reply per caller:** a result, `resolution_failed`, `cancelled` or `deadline`. The naming thread decides races between `cancel`, the caller's deadline and the result in the order it processes them; the first wins.
- **Two deadlines:**
  - **The caller's:** 120 s from its admission, or the `deadline_ms` it carries ([Generations](#generations)). On expiry that caller alone gets `deadline` and is detached.
  - **The session's:** 120 s from the session's start. On expiry the session ends: its outstanding I/O is cancelled, its remaining callers get `deadline`, and nothing is cached. This is deviation `overall-deadline`; main's hang watchdog follows 0001: deadline + 15 s.
- **Cancel and caller deadlines detach a caller.** The session keeps running without callers, as today's shared promise does, and caches its result within its own deadline and budget. It still counts as a running session.
- **Threading:** the naming machine runs on its own thread in `freedom-cored`, so vault control traffic never waits on naming work. 0001's I/O task only forwards frames.

### Generations

Three counters, each owned by the core and only ever increasing within a core process:

| Generation | Advanced by | Scopes |
|---|---|---|
| `ens` | `naming.configure` with an ENS change | ENS sessions, caches, pool, anchor; `shell.rpc`, `shell.gateway`, `shell.prefetch` |
| `tezos` | `naming.configure` with a Tezos change | Tezos sessions and caches; `shell.tezos` |
| `lifecycle` | `naming.availability`, and `reset: "providers"` (today's `clearEnsResolutionCaches`) | ENS attempts; `shell.verified` |

- **Requests:** every `shell.*` request carries the generations of the attempt that made it. Main answers a request whose generation is no longer current with `stale_generation` and performs nothing. An endpoint removed from the configuration is never contacted again, and a Tezos request is unaffected by an ENS change.
- **A configuration change ends its scope's sessions:** when `naming.configure` advances the ENS (or Tezos) generation, that scope's running sessions end at once. Their outstanding I/O is cancelled, and nothing of theirs runs again, so they write no shared state: caches, quarantine, the anchor, Tezos discovery, the shuffle, prefetches. A late reply can't recreate the state of an endpoint that is gone. Their callers' replies carry the generations they ran under: `resolution_failed`, `Name resolution configuration changed while resolving <name>`, which main discards and resubmits with the attempts left. In the reference, such a resolution runs on, and its result is cached and returned.
- **Replies:** every resolution reply carries the generations its result was computed under, and `attempts`, the lifecycle attempts it used.
- **Attempts:**
  - **One budget:** a caller has three lifecycle attempts in all (`resolveAcrossStableLifecycle`), whether the core restarts an attempt or main sends the request again.
  - **Overtaken replies:** a reply can still be overtaken in the pipe. When a reply's generation is older than main's current one for that scope, main discards it. It sends the request again only with attempts left, carrying `attempts_used` and the caller's remaining `deadline_ms`. Otherwise it reports today's `Myotis availability changed repeatedly while resolving <name>`.
  - **A resubmitted request:** the core starts it with the remaining attempts and deadline. One whose `attempts_used` is already three fails at once with the "changed repeatedly" error, as it would at a restart (Tezos: `Tezos configuration changed repeatedly while resolving <name>`).
  - **Immediate replies** (a cache hit, `busy`, an invalid input) carry the `attempts` the caller came with, so a resubmission never regains spent attempts.
  - **Allowances are per caller.** A caller's attempts are counted from its join point, including the attempt it joined. Before the session starts another attempt, each caller that has used its allowance fails with the "changed repeatedly" error, and other callers are unaffected. The session restarts while any caller has allowance left; without callers it uses its own three attempts from its start.
- **Late replies:** a `shell.*` reply for a request the core has cancelled is valid, because main sends exactly one terminal reply per request. The core drops it. A second reply for one request is a protocol error (0001).
- **A core restart** (crash or hang watchdog) loses the attempt accounting, so nothing is resubmitted:
  - every pending naming request fails with today's thrown-resolution shape, message `Name resolution restarted` (deviation `core-restart`);
  - main sends `naming.configure` and `naming.availability` to the new core before any new request;
  - main abandons the dead core's `shell.*` work and cancels it locally.
  - Resolutions are reads, so there is nothing to reconcile.

### Requests the core makes

Main implements these. Each carries its attempt's generations and a `deadline_ms`, the time left until its session's deadline; a request still queued at that deadline completes in the core as `timeout`, unsent. The core cancels with 0001's `cancel`; main aborts and still sends one terminal reply.

| Method | Params | Main does | Reply |
|---|---|---|---|
| `shell.rpc` | `{ endpoint, body }` | one exchange with ethers' `FetchRequest` policy: redirects, 429 back-off, expiry (see [Transport](#transport)) | `{ status, body }` or a [transport error](#transport-errors) |
| `shell.tezos` | `{ endpoint, method, path, body? }` | GET or POST `endpoint URL + path` | `{ status, body }` or a transport error |
| `shell.gateway` | `{ url, method, body? }` | `netGatewayFetch` with today's flags | `{ status, body }` or a transport error |
| `shell.verified` | a [verified operation](#verified-operations), with `generations`, `deadline_ms` and `serves` | one proven call | its outcome |
| `shell.prefetch` | `{ uri }` | `prefetchGatewayUrl(uri)` | `{}` when it ends (finished, failed, its 10 s timer, or cancelled) |

- **Request bodies** travel as text: JSON-RPC and gateway bodies are ASCII JSON.
- **Response bodies** travel as base64, so the core sees exactly the bytes main received.
- **The message must fit:** the requests whose size an answer can drive are measured before they are made. Those are a CCIP-Read callback (its call data, as a hex string) and a gateway request (its URL and POST body). The core measures those payload strings as serialized JSON strings, plus a 4 KiB reserve. The reserve covers the protocol envelope (method, IDs, generations, deadline) and a callback's fixed JSON-RPC wrapper; it is conservative. A request over 0001's 1 MiB frame by that measure is never made, as `request-size` states (see [Bounds](#bounds)). Every other request (an RPC call built from the core's own small data, a Tezos request, a verified operation) is checked when it is serialized for sending: one over the frame then completes locally as `too_large`.
- **Gateway flags:** `redirect: 'error'` at the fetch level, `credentials: 'omit'`, `useSessionCookies: false`, `cache: 'no-store'`, `bypassCustomProtocolHandlers: true`, and `Accept: application/json`. Every gateway request in the vectors records them.

### Verified operations

Main runs Myotis, and proves **one call per request**. What a name lookup needs besides, the core does itself: the calls to the Universal Resolver, CCIP-Read, and what the answers mean. It is the code the [legs](#legs-waves-and-agreement) run, with Myotis in the endpoint's place.

| Operation | Main runs | Reply |
|---|---|---|
| `{ myotis: "call", to, data }` | `myotisManager.ethCall` at `latest`, then `getStatus()` | `{ result_hex, optimistic_block_number }`, `{ revert }` (the revert data Myotis proves), or `{ failure }` |

**On the wire,** for any host (addresses and bytes are `0x` and lowercase hex of whole bytes, both ways):

```json
{ "type": "request", "id": 7, "method": "shell.verified",
  "params": { "myotis": "call", "to": "0xeeeeeeee14d718c2b47d9923deab1335e144eeee", "data": "0x9061b923…",
              "generations": { "lifecycle": 1 }, "deadline_ms": 118000, "serves": [41] } }

{ "type": "response", "id": 7, "result": { "result_hex": "0x0000…", "optimistic_block_number": 24012345 } }
{ "type": "response", "id": 7, "result": { "revert": "0x556f1830…" } }
{ "type": "response", "id": 7, "result": { "failure": "timeout" } }
```

- **`optimistic_block_number`** is a number, or `null` where Myotis names no head.
- **`revert` is for a proven revert only:** the call ran on proven state and reverted, with this data (`0x` when it had none). The core draws conclusions from it: a name has no resolver, a gateway must be asked. Whatever keeps Myotis from proving the call (no peers, no head, a contract it can't fetch) is a `failure`.
- **`deadline_ms`** is what is left of the lookup, not of Myotis' own time (`myotis_timeout_ms`). When that runs out first, the host gets the request's cancellation, as for any request the core stops waiting for.

**Until 2026-12 main ran a lookup's record operation whole** (`{ myotis: "record", method, name?, address?, coin_type }`: ethers' Universal Resolver call over a `MyotisProvider`, with ethers' own CCIP-Read, in `myotis-resolver.js`). Every other host would have had to write the same lookup again, with its own reading of a revert. The operation is gone, and so is main's file.
- **The recorded lookups are the same.** Each makes the calls and gateway requests the reference made inside its operation, in its order and at its times, and has its result. The vectors still record the reference's operations; [Replay](#replay) says how the driver plays them. Where no vector reaches, a lookup now follows the legs' rules instead of ethers' (deviation `verified-lookup`).
- **A `call` answers `{ revert }`** since then. An older main answers a proven revert `{ failure: "error" }`; the core then reads neither a missing resolver nor an `OffchainLookup` through Myotis, and the order goes on to the next method. An older core still asks for `record`, which this main refuses. The two ship together.

**No Colibri operations** ([main's #1076](#mains-1076-colibri-answers-no-name)). The pinned reference also ran `{ colibri: "resolve", name, call_data, resolver }` (`resolveCallViaColibri`, the Universal Resolver or a NameNFT call through Colibri) and `{ colibri: "reverse", address, coin_type }` (`resolveReverseViaColibri`). Main no longer runs either: it refuses them, as it refuses a malformed operation, and the core never asks.

- **Main runs no epoch check of its own.** A success is forwarded as a success, and the checks between a lookup's calls and after them are the core's ([Verified methods](#verified-methods)).
- **Myotis' manager guards its own calls.** One that crosses a change of availability throws `MYOTIS_UNAVAILABLE` (`verifiedRequest`), which is `{ failure: "lifecycle" }`.
- **`failure`** is a closed set of classes (`unavailable`, `lifecycle`, `timeout`, `too_large`, `invalid_argument`, `error`) and carries no text. `lifecycle` is today's `MYOTIS_UNAVAILABLE` from `verifiedRequest`; `invalid_argument` is an argument main or Myotis refuses. The method that made the call handles a failure as today's code handles that error ([Verified methods](#verified-methods)).
- **Reply size:** main serializes each reply first. One whose response wouldn't fit a frame (1 MiB, the envelope and the largest ID included), such as a large return or revert, is replaced by `{ failure: "too_large" }`: a method error, so the order continues (deviation `verified-reply-size`).
- **Revert data** goes as bytes the core reads: `0x` and whole bytes, checked in constant stack. Revert data that is anything else (an odd digit, a `0X`) is `{ failure: "invalid_argument" }`; sent as a revert, the core would refuse it as a malformed reply.
- **Provenance:** a `revert` is the verifier's proven revert data. The core records which verifier produced it.
- **Bounds:** Main bounds physical work: at most 8 operations per verifier are running, counted until the verifier's promise actually settles, not when the core cancels. Beyond that, main answers `{ failure: "unavailable" }` at once.
- **`serves`** (freedom-core #285): each operation's params also name the requests of main's it serves, by the IDs main gave them. They are the lookups waiting on the session that made it (`naming.resolve_*`, and a `dweb.open` waiting for its name), in increasing order, as they are when the operation's frame is made.
  - **Each is still pending at main** when the operation arrives. A lookup leaves its session as its reply is made (a cancel, its own deadline, its attempts spent), and the core writes that reply before any request it makes afterwards. A lookup that joins the session after the frame is made isn't named: the operation was asked before it came, so it carries nothing of it.
  - **Empty** when no lookup waits any more: they have all left, and the session runs on for its cache.
  - **Main attributes the operation from it** (freedom-browser #1058, a private window's Colibri store). The operation is private when any request it names was sent from a private window, when it names none, or when it names one main doesn't know. It then runs in the private session those requests share, or is refused when they share none. An operation without `serves`, from an older core, counts as private. Naming runs no Colibri operation, so only chain data's ([0005](0005-chain-data.md#verified-operations)) depend on it today; both carry it alike.
  - **No negotiation and no version change:** main's executors read only the members they know, so an older main ignores it, and the protocol stays at version 2.

### Replies

A resolution reply is one of:
- `{ result, undefined_keys, generations, attempts }`:
  - `result` is today's result object, keys in today's order.
  - `undefined_keys` lists the top-level keys that are present with the value `undefined` (Tezos `ttl`, an address `error`). They appear in `result` as `null` placeholders, and main sets them back to `undefined`. A marker value inside `result` would be ambiguous, because Tezos `ttl` is arbitrary JSON from the chain.
- the error `resolution_failed`, with `data: { message, generations, attempts, block_disagreement? }`: today's thrown resolution. Main builds today's IPC error object from it:
  - content: `{ type: 'error', name, reason: 'RESOLUTION_ERROR', error }`;
  - address and reverse: the `success: false` shapes;
  - Tezos: `{ type: 'error', reason, system: 'tezos' }`.

**Endpoint references in results.** Where today's results name endpoints, the core writes `{ "ref": "<endpoint>" }` and main substitutes, in exactly these places:
- **ENS** `trust.agreed[]`, `trust.dissented[]`, `trust.queried[]`, `groups[].urls[]`: the host (`hostOf`, today's helper, which returns the input when it doesn't parse).
- **Tezos** `trust.agreed[]`: the URL, since today's Tezos results carry full URLs. Tezos `groups[].urls[]`: the host.

Literal labels such as Myotis' `myotis-p2p` are plain strings and never substituted. Main keeps a reference's mapping while any request or reply can still name it.

## Configuration

`naming.configure` replaces the whole snapshot and returns the generations. A part that changed advances its own generation.

```jsonc
{ "reset": "providers",            // "none" | "providers": today's invalidateCachedProvider
  "rpc": [ { "endpoint": "e3", "provider": 0 }, … ], // effective order, ≤ 64 entries
  "direct": { "endpoint": "e3", "user_configured": true },   // or null
  "prover": { "endpoint": "p1", "zk": true },                // or null
  "policy": { "order": ["myotis", "quorum"], "prefer_verified": false },
  "quorum": { "k": 3, "m": 2, "timeout_ms": 5000, "anchor": "latest", "anchor_ttl_ms": 30000 },
  "myotis_enabled": true,
  "myotis_timeout_ms": 5000,                                 // optional
  "tezos": [ "t1", "t2", "t3" ] }
```

- **Main computes the inputs as today:**
  - `rpc` is `getEffectiveRpcEndpoints()` (with `ETH_RPC` prepended, deduplicated case-insensitively), its first 64 in that order (deviation `rpc-endpoints`): the core refuses a longer list;
  - `direct` is `getDirectRpcCandidate(1)` (the first registry endpoint, ignoring `ETH_RPC`);
  - `policy` is `resolutionPolicy()` (including the legacy `primary` mapping). Since main's #1076 it never names Colibri; an order that still does skips it in the core too, as any unknown method;
  - `prover` is the Colibri prover as before. Naming no longer uses it; a change still advances the ENS generation;
  - `quorum` is the raw `network.quorum` values;
  - `tezos` is `getRpcEndpoints()` (with `TEZOS_RPC` prepended).
- **How long Myotis may take in one lookup** (`myotis_timeout_ms`, 1 or more; new) is the host's choice. Without it, Myotis has as long as the lookup, which is what desktop does and what the vectors record.
  - **It holds for the whole session** ([Sessions](#sessions)): every call, every gateway, every read of a lookup that makes several (an address or a primary name off chain 1), and every attempt that the session restarts when Myotis' availability changes. A caller that joins a running session shares what is left of it.
  - **A new session has the whole time again.** Main sends a lookup again when a change of configuration or availability overtook its reply, and that starts one, unless another caller's is running. It happens at most twice ([Generations](#generations)), and the caller's `deadline_ms` keeps running over all of it.
  - **Once it is used up,** the read under way fails with `timeout`, and so does each later read of that lookup, before it asks Myotis anything. The order goes on, so the next method answers them.
  - **Why the core counts it:** the host sees single calls, and can't tell which lookup they belong to. A phone's network often keeps Myotis waiting for peers, and its app has given Myotis 5 s so far.
  - A new value advances no generation: it changes no answer. Lookups under way take it at their next read, and what Myotis took in them before counts, limit or not.
- **Each provider once in a quorum** (freedom-browser #1097): main names the provider each `rpc` endpoint reaches (`provider`, a number of main's choosing; absent, a provider of its own), and keeps every URL in the list, deduplicated only as text, as `getEffectiveRpcEndpoints` does since #1097. The anchor's heads, the quorum's size check and its waves take the available endpoints with each provider once, at its first in the shuffled order (`getQuorumProviders`); a second wave asks only providers the first didn't. The single-source path, which claims no agreement, takes any available endpoint, so it fails over to a second endpoint at a provider whose first is down. Every entry names its provider, or none does (an older main): a snapshot with some named and some not is `invalid_argument`, since one left out would count as a provider of its own. A repeated endpoint keeps its first entry's provider. A regrouping is an ENS change: the generation advances, running lookups end, and the pool, the anchor and the caches go, as `reset: "providers"` has them go, since what they hold was verified under the old grouping.
- **Each endpoint once:** the core keeps an `rpc` or `tezos` reference listed again only in its first place. Main's lists are deduplicated already, so this never changes what main sends; it keeps one endpoint from counting twice in a quorum, as two legs or two anchor heads, if a list ever repeats one.
- **The core applies today's clamps and defaults** where today's code applies them. `resolveViaQuorum` clamps K and M from 1, `getPinnedBlock` from 2, and then the anchor's effective M.
- **References are derived:** a reference is a keyed hash of the URL, under a key main generates per core process. A re-added URL gets back its reference, so quarantine (keyed by reference) survives a list change, as today's URL-keyed map does. Main keeps the reverse mapping for the 1,024 most recent references, which is far more than a configuration ever holds.
- **Reads happen where today's code reads:** a session reads the current snapshot at the same points today's code calls `registry.getNetwork` and `getEndpoints`.
- **The shuffle** is recomputed when the joined `rpc` reference list changes (today's `sourceKey`).
- **`reset: "providers"`** is today's `invalidateCachedProvider`:
  - it clears the shuffle, quarantine and anchor;
  - it clears the content, address and reverse caches and the in-flight table;
  - it advances `lifecycle`;
  - it leaves Tezos alone (`settings-invalidation`).
- **`naming.availability`** is today's Myotis transition listener, for chain 1:
  - it clears the content, address and reverse caches and the in-flight table, and advances `lifecycle`;
  - it keeps the anchor, the shuffle and quarantine, and doesn't touch Tezos (`myotis-ready-mid-flight`, `lifecycle-flapping`).

## The ENS machine

The rules below restate the reference, so a reviewer can check them against the code. The vectors are what the implementation is tested against.

### Pool and quarantine

- **Available endpoints** are the shuffled `rpc` list minus the quarantined ones. Checking an entry deletes it once expired, so its failure count restarts (`quarantine-expiry-resets`).
- **A failure** increments the entry's count and sets its cooldown to `min(60 s × 2^(count−1), 600 s)` from now. Only failures that overlap within one entry's lifetime double it (`quarantine-doubles-on-overlapping-failures`).
- **A success** deletes the entry.
- **The shuffle** is Fisher–Yates over the machine's random source, `j = floor(r × (i + 1))`, from the last index down.
- **The random source is one stream, consumed in the reference's order:** shuffles and ethers' 429 back-off (see [Transport](#transport)). Replay feeds it the recorded seed through mulberry32.

### The anchor

`getPinnedBlock`, run when the quorum method needs a block:
1. **Clamps:** `K = clamp(k or 3, 2, 9)`, `M = clamp(m or 2, 2, K)`. The deadline is `timeout_ms or 5000`. The tag is `anchor or "latest"`, and the TTL is `anchor_ttl_ms` if it is a number, else 30 s.
2. **Cache:** a cached anchor with the same tag and an unexpired TTL is returned.
3. **Too few endpoints:** below 3 available endpoints, there is no anchor (the caller degrades).
4. **Heads:** every available endpoint is asked for its head at once, each request under its own deadline.
   - For `finalized`, the request is `eth_getBlockByNumber("finalized", false)`, and `null` is a failure. Otherwise it is `eth_blockNumber`.
   - A failure marks quarantine. After all settle, each success clears quarantine (`quorum-agree`, `quorum-slow-endpoint-head`).
5. **Median:** below 3 heads, there is no anchor. Otherwise the upper median, `sorted[floor(n/2)]`.
6. **Target:** the median minus the depth: 8 for `latest`, 32 for `latest-32`, 0 for `finalized`, 8 for any other tag.
7. **Hashes:** the head responders are asked for the block hash at the target (`eth_getBlockByNumber(target, false)`). A failure marks quarantine.
8. **Agreement:**
   - **Buckets:** responses are bucketed by hash in response-list order. The winner is the first bucket with the strictly largest size.
   - **Threshold:** `max(min(M, available), floor(hashes/2) + 1)`.
   - **Win:** the winners are marked successful and the anchor is cached.
   - **Otherwise it throws** `Could not reach hash quorum at block N (largest bucket X of Y responses, need ≥T)`, which ends the quorum method: it asks no single source instead (`anchor-hash-split`). The order goes on to its next method.
   - **When the endpoints contradicted each other,** the lookup's `resolution_failed` says so in `block_disagreement: { largest, answered, needed }`: the most endpoints with one hash for the target block, those that gave any for it, and how many had to agree. [`dweb.open`](0006-dweb-transports.md#dwebopen) has it beside its error plan.
     - **What it means:** servers returned different hashes for the same block height, and too few agreed. That happens while a server catches up or the chain reorganizes, and when a server is wrong or lies. So a host can warn there, where another failure only asks to try again.
     - **When a later method** of the order fails too, the lookup has that method's message, and keeps this beside it. When one answers, the lookup has its answer alone.
     - **Not a contradiction:** a server that has no such block, or answers for another height, and the same hash in the other hex case.

### Legs, waves and agreement

**A leg** is one call to one endpoint at the pinned block hash, under one deadline (`timeout_ms`) that covers the RPC call, its CCIP gateway fetches and its callback calls (`ccip-slow-gateway-then-another-name`). Its outcome follows the [classification](#classification):
- **`data`** (raw return bytes): clears quarantine.
- **`not_found` `NO_RESOLVER`:** a `ResolverNotFound` or `ResolverNotContract` revert. Clears quarantine.
- **`error` without quarantine:** the deadline expired after a gateway was used, or `CCIP_GATEWAY_FAILED` (`ccip-all-gateways-fail`). Quarantine is cleared.
- **`error` with quarantine:** a provider failure, or the deadline before any gateway.
- **`not_found` `NO_CONTENTHASH`** with the error: any other revert or answer. Clears quarantine.

**A wave** runs its legs at once.
- **Early agreement:** after each leg settles, a data bucket of size ≥ M ends the wave as `agreed_data`; otherwise a negative bucket (by reason) of size ≥ M ends it as `agreed_not_found`.
- **Losing legs** are cancelled, and their HTTP requests with them (deviation `abandoned-exchanges`; today they run on).
- **Prefetch:** the first `data` of a wave starts a [prefetch](#prefetch). Any outcome other than `agreed_data` cancels it.

**Without agreement**, the settled wave classifies:
- **`all_errored`:** no semantic answer at all.
- **`unverified_data` / `unverified_not_found`:** exactly one semantic answer.
- **`conflict`:** two or more answers that disagree.

**`resolveViaQuorum`:**
1. **Clamps:** `K = clamp(k or 3, 1, 9)`, `M = clamp(m or 2, 1, K)`. No available endpoint throws `No available RPC providers for ENS consensus resolution`.
2. **Single source:** fewer than 3 available endpoints, `K < 3` or `M < 2` → the [single source](#single-source-and-direct) on the first available endpoint (`single-source-two-endpoints`).
3. **Anchor:** no anchor → single source on the first *now* available endpoint, or the first one from before. A hash split throws.
4. **Refresh:** the available list is re-read. Below 3 → single source as in 3.
5. **First wave:** the first `min(K, available)` endpoints, with `M' = min(M, K')`.
6. **Second wave:** after an `all_errored` or unverified first wave, the endpoints the first wave didn't use (re-read). It needs at least 1 of them, after either (deviation `cross-wave-agreement`: the reference asked an unverified first wave for M'). The wave runs with `K'' = min(K, remaining)` and `M'' = min(M, K'')`, and ends early on its own M'' like any wave. There is no third wave.
   - **After `all_errored`,** the second wave replaces the first.
   - **After an unverified first wave,** a second wave that verifies on its own replaces the first, as in the reference. Otherwise its answers join the first wave's one answer, as [Agreement across waves](#agreement-across-waves) describes; the reference kept the first wave's answer.
   - **Reduced thresholds:** a wave's threshold drops to the endpoints it has. After an `all_errored` wave, a second wave of one endpoint has M'' = 1, and one of two under M = 3 has M'' = 2. Likewise, a first wave with fewer than M available endpoints has M' < M. Rule 7 never labels what such a wave agrees on alone `verified`.
7. **The result** comes from the adopted wave, or from both waves joined. Trust `k` is the adopted wave's queried count and `m` its M; for joined waves, `k` counts both waves' endpoints and `m` is the first wave's M':
   - `agreed_data` → `data`, and `agreed_not_found` → `not_found` with the first agreer's error. Each is `verified` only when at least M distinct endpoints agree, in one wave or across both: the configured M after rule 1's clamps, and never fewer than 2, whatever the wave's own threshold.
   - **A smaller agreement** gives the same result, `unverified` (deviation `reduced-quorum-wave`). Its trust reads the wave's `k` and `m` with `achieved: false`, and it is cached as an unverified result. The reference labels it `verified`.
   - `all_errored` → throws `All N RPC providers failed for <name>`;
   - unverified → that one answer, `unverified`;
   - `conflict` → `conflict` with `dissented` = `queried` (for joined waves, both waves' endpoints).

### Agreement across waves

**Amendment, 2026-12-08 (deviation `cross-wave-agreement`).** The user's ENS send on 2026-12-08 resolved slowly and came back `unverified`. Measured against the browser's built-in mainnet pool with freedom-cored 0.41.0, the first wave was blastapi, 1rpc and flashbots: blastapi answered, flashbots refused the call (HTTP 403) and 1rpc stalled to the 5 s leg deadline. Only publicnode was left, and rule 6 ran a second wave after an unverified first wave only with M' = 2 endpoints left. So blastapi's answer came back alone, `unverified`, although asking publicnode at the same pinned block could have given two distinct providers' agreement. Half of that pool is dead, and the browser drops those endpoints separately; a better pool still leaves this case, one failed leg away.

**The rule.** The deviation only adds verifications where the reference returns `unverified`; it never turns an answer that is `verified` without it into a conflict. After a first wave that settled with exactly one answer, any endpoint left gets the second wave (rule 6), and then:
- **The second wave verifies on its own:** it agreed at its own M'' (tolerating a minority within the wave, as any wave does), with the configured M (at least 2) of distinct endpoints. It replaces the first wave, as the reference does, even when the first wave's one answer differs. A dissent at the pinned block from one endpoint of the first wave is no stronger evidence than a minority within a wave, which the reference tolerates; and an endpoint that answers one call with junk (`0x` where it should fail) would otherwise block a send the reference verified. A second wave smaller than M agrees on fewer and can't verify alone; after an unverified first wave of M or more endpoints the reference runs none (it needs M' = M endpoints left), so that case is this rule's alone.
- **No answer in the second wave** (every leg failed): the first wave stands, its answer `unverified`, as before.
- **Otherwise** (a second wave of one, one smaller than M, or one that didn't agree), its answers join the first wave's, and the two waves are judged as one set of answers, all asked at the anchor's block hash. The reference kept the first wave's answer, `unverified`.
  - **Every answer the same:** data by its bytes, and a negative by its reason alone, as a wave's buckets compare them (so two `NO_CONTENTHASH` answers agree whatever their errors, and `NO_RESOLVER` against `NO_CONTENTHASH` is a disagreement). The endpoints that gave it agree, the first wave's first and then the second wave's in the order they answered. Rule 7 labels the agreement `verified` only with the configured M (at least 2) of distinct endpoints, across both waves. Under the default M = 2, the first wave's answer and one more endpoint's are enough; under M = 3, the two are `unverified`, as a reduced wave's agreement is.
  - **Any answer different,** in either wave: a `conflict` of both waves' answers, failing closed exactly as a conflict within one wave does. Its groups are both waves' buckets; it is cached for 10 s. A prefetch the second wave kept for its own agreement is cancelled.
  - **The trust** queries both waves' endpoints (`k` is their count) with the first wave's M' as `m`, and `agreed` names the endpoints that agreed, across both waves.
- **Each endpoint counts once.** The second wave runs only on endpoints the first didn't use, and the configuration lists each endpoint once ([Configuration](#configuration)); a repeat of an answer an endpoint already gave would be dropped.

Nothing else changes: the single source, the anchor, quarantine, the clamps of K and M, the second wave's size and threshold, the leg deadline, CCIP-Read and the trust object's shape. After an `all_errored` first wave the second wave still replaces it.

**Why the security property holds.** A second wave that verifies on its own is the reference's own `verified`, unchanged. For joined waves, `verified` claims that at least max(M, 2) distinct providers returned identical bytes for the same lookup at one pinned block, a block hash the anchor's own hash quorum corroborated. That claim doesn't depend on the legs running at once:
- **One block:** every leg of both waves calls at the anchor's block hash, and CCIP callbacks go to the same endpoint at the same hash. A second-wave leg starts up to one leg deadline later, but reads the same state.
- **Distinct providers:** the second wave's endpoints are ones the first wave didn't ask, and pooling counts each endpoint once. So "two providers agree" still means two.
- **No winner out of disagreement:** joined waves accept no disagreement at all. One different answer, data or negative, in either wave, is a conflict, where a single wave lets an M-sized bucket win over a minority. So a liar can't contribute to a `verified` answer it contradicts, and joining never picks a side.
- **The same bar for a liar:** a false `verified` still takes max(M, 2) endpoints returning the same false bytes. A lone liar whose wave-mates failed now meets the next endpoint's honest answer and becomes a conflict, where the reference showed its answer `unverified`.

What it costs: a lone first-wave answer with one endpoint left waits for one more leg, at most the leg deadline (5 s), before it is answered; and where the waves are joined, an honest endpoint that disagrees with a broken one in the other wave gives a conflict rather than the reference's unverified answer. No answer that is `verified` without the deviation changes.

**The vectors** (`cross-wave-agreement`; `generate.js generate`, nothing hand-edited; the reference patched in memory as [Deviations](#deviations) describes): the measured case, four endpoints with c answering, b failing and d stalled, then a alone confirming, `verified` (`deviation-cross-wave-agreement`); a answering other data (`-conflict`, whose second-wave prefetch is cancelled) or no resolver (`-not-found-conflict`); negatives agreeing across the waves (`-not-found`); a failing too, so the first wave stands (`-second-wave-errors`); two agreeing under K = M = 3, `unverified` (`-below-m`); with five endpoints, a second wave of two where one fails and one agrees (`-second-wave-of-two`), or where they split (`-second-wave-split`); and under K = M = 3, a second wave of two that agrees, too few to verify alone, joining the first wave's answer (`-reduced-second-wave`: three agree, verified) or disagreeing with it (`-reduced-second-wave-disagrees`). Two reference scenarios pin the boundary, and generation fails if the patch changes them: a second wave that verifies on its own replaces a different lone answer (`quorum-second-wave-overrules-lone-answer`), with a minority within it (`-minority`). A discovery run of every other ENS scenario with the patch found none it changes, and the core replays all of them unchanged.

### Single source and direct

- **Single source:** one endpoint answers the head, then the block at head − depth, under **one** shared deadline, then one leg. The trust is `unverified` (k = m = 1). A leg error throws it; an anchor failure throws `Single-provider anchor fetch failed: …`.
- **`direct`:** the same against the configured direct endpoint, with trust `user-configured` when it is user-configured, else `unverified`. Any failure returns *unavailable*, so the next method runs (`direct-user-configured`, `direct-builtin`).

### Verified methods

- **Myotis:**
  - **When:** enabled and ready.
  - **ENS lookups** go through the Universal Resolver, each of their calls a `{ myotis: "call" }`: the first, then up to 10 CCIP-Read rounds ([CCIP-Read](#ccip-read)). An answer is judged as a leg's:
    - no record, and the zero address, re-encode to today's empty ABI forms;
    - no resolver is `NO_RESOLVER` for an address, as from the quorum, and no record for content, as the reference has it through Myotis;
    - any other revert is an error of the method, `execution reverted`;
    - so is every failure, `verified call failed: <class>`.
  - **Each call runs at Myotis' own head,** so a lookup's calls can read different blocks, as they did in main's adapter. A lookup's trust therefore names no block (`block: null`, as the vectors have it).
  - **Between its calls** the core checks that Myotis is still as ready as when the lookup began. A change makes the next call, or the one it overtook, a failure (`myotis-lifecycle-between-calls`).
  - **WNS/GNS calls** use `{ myotis: "call" }`. Their trust takes the reply's `optimistic_block_number`, as `tryMyotisContractPath` reads it today.
  - **Trust:** `verified`, `method: myotis`, finality `optimistic`: every call runs at the optimistic head (`myotis-verified`, `myotis-ccip`).
- **Colibri is no method** ([main's #1076](#mains-1076-colibri-answers-no-name)). The pinned reference ran its ENS, reverse and NameNFT lookups through `{ colibri: … }` and labelled them `verified` with `method: colibri`. An order that names Colibri skips it now, and the next method answers with its own label (`colibri-verified`, `colibri-resolver-not-found`, `colibri-unavailable-falls-to-quorum`, `no-colibri-names-*`).
- **A Myotis method and its operations:** a method (`tryMyotisPath`, `tryMyotisReverse`) runs one or more calls. A forward lookup is one Universal Resolver lookup. A reverse is another and then, for WNS and GNS in turn, a reverse call and a forward check.
  - **A failed operation** is handled where today's code handles that error. A failed WNS or GNS forward check is caught inside the reverse: the claim stays unverified, and the next system is tried. Any other failure leaves the method.
  - **The method-wide check:** when the method ends without an error escaping, the core compares Myotis' readiness and epoch, as the last `naming.availability` gave them, against their values when the method began (today's `MYOTIS_LIFECYCLE_CHANGED` in `tryMyotisPath` and `tryMyotisReverse`). On a change the method order is aborted at once, and the session restarts.
  - **An error that leaves the method** is a method error, and the order continues. If the attempt crossed a change, it is discarded at its end and the session restarts ([Sessions](#sessions)).
- **Lifecycle vectors:**
  - **A forward operation fails on a change:** `myotis-record-lifecycle-mid-operation`, `myotis-call-lifecycle-mid-operation`, `myotis-lifecycle-between-calls`. It falls back to quorum, then restarts.
  - **A reverse's forward check fails on a change:** `myotis-reverse-lifecycle-forward-check`. GNS is tried, the method-wide check fails, and the lookup restarts through Myotis at once with no quorum I/O.
  - **The ordering:** main sends `naming.availability` from the transition itself, ahead of any later reply on the same connection, so the core's check sees every change the reference's would.

### Method order

`consensusResolve`:
- **The order:** each method in `policy.order` runs in turn.
- **Unavailable:** a method that is unavailable (disabled, not ready, not configured) continues the order.
- **A thrown error:** it is recorded and the order continues. A lifecycle change rethrows.
- **`prefer_verified`:** with it set, the first `unverified` answer is held and the order continues. Anything else is accepted at once.
- **The end:** the held answer, else the last error, else `No enabled name-resolution method could resolve <name>` (`prefer-verified-holds-unverified`).

### Content, address and reverse

These follow `doResolveEnsContent`, `doResolveEnsAddress` and `doResolveEnsReverse` exactly. The vectors fix every branch:
- **Content:**
  - NameNFT names (`.wei`, `.gwei`) call their contract directly (`wns-content`, `gns-content`).
  - Conflicts and decoded results are cached.
  - **`NO_CONTENTHASH` with an error is not cached.**
  - The empty contenthash is `EMPTY_CONTENTHASH`.
  - Undecodable or unparseable bytes are `unsupported`.
- **Address:**
  - On chain 1 the record is Ether's, coin type 60 (`addr(node)`). On any other EVM chain the core reads the chain's own record, then the default EVM record, then the Ethereum address, and takes the first one set (deviation `evm-fallback`, [Address on any EVM chain](#address-on-any-evm-chain)). A NameNFT name off chain 1 is `CHAIN_UNSUPPORTED`, cached, with **no I/O** (`wns-address-on-l2`).
  - `NO_CONTENTHASH` becomes `RESOLUTION_ERROR`, and it **is** cached.
  - The zero address and empty bytes are `NO_ADDRESS` (`address-*`).
- **Reverse:**
  - **ENS:** through the UR's `reverse`, as an `(outcome, detail)` agreement value. A `ReverseAddressMismatch` is `UNVERIFIED` with the claimed name (`reverse-*`).
  - **Only a normalized ENS name is the address's name** (deviation `reverse-normalized`, #75). The forward check hashes the claimed name as written, so an owner of an unnormalized name such as `vitaIik.eth` (a capital I) passes it, and the name renders like `vitalik.eth`. The core shows a name only when it is its own ENSIP-15 normalization; any other is `UNVERIFIED` with the claimed name and `Reverse record for <address> claims a name that isn't normalized`, with the trust the answer had, and a last member `unverifiedCause: "unnormalized"`. The cause lets the wallet say why: such a name usually does resolve back, so the warning for a name that doesn't would read as a false alarm. This holds for the quorum and Myotis paths alike (`deviation-reverse-normalized`, `-myotis`; `-colibri` is an order of Colibri alone, which the quorum now answers). WNS and GNS claims are normalized before their forward check already. The reference had the same gap. freedom-browser main took the same rule and the same `unverifiedCause` in #756 (94b0af4e), but the vectors stay pinned to fb540328, so the rule stays a deviation from it.
  - **Off chain 1:** the chain's own reverse, then the default reverse, then the Ethereum reverse, and a claimed name is shown only if the address lookup for that chain gives this address (deviation `evm-reverse`, [Reverse on any EVM chain](#reverse-on-any-evm-chain)). There is no WNS or GNS fallback there.
  - **WNS, then GNS:** on chain 1, an ENS `NO_REVERSE` falls back to WNS, then GNS, through **the same method** that produced the ENS answer. A claim is checked by a forward `addr` through that method too. A failed forward check leaves the claim unverified, and the next system is tried (`reverse-ens-empty-then-wns`, `reverse-ens-and-wns-empty-then-gns`, `reverse-wns-claim-fails-forward-then-gns-empty`; through Myotis, [Verified methods](#verified-methods)).
  - **Provisional:** a result that is `unverified` or `UNVERIFIED`.
  - **Error outcomes** agree by their [agreement identity](#errors-agreement-and-text), not by display text.

### Address on any EVM chain

**Amendment, 2026-12-06 (deviation `evm-fallback`).** The user tested the integration build on macOS: in the wallet's send screen on Gnosis, an ENS name that has an address showed "No address set for <name>". In their words: "i was on gnosis network but of course ens names are always resolved through eth mainnet". The reference, and the core with it, asked only the destination chain's ENSIP-11 coin type, `0x80000000 + chain`. Most names set only coin type 60, so nearly every send off chain 1 failed.

**The rule.** Chain 1 is unchanged: one read of `addr(node)`, coin type 60. On any other EVM chain X, the lookup (on Ethereum mainnet, as before) reads in order and takes the first record set:
1. **The chain's own record,** `addr(node, 0x80000000 + X)` ([ENSIP-11](https://docs.ens.domains/ensip/11)). A name that sets an address for X gets that one.
2. **The default EVM record,** `addr(node, 0x80000000)` ([ENSIP-19](https://docs.ens.domains/ensip/19), "Default Address": when no address is stored for an EVM coin type, `addr(node, coinType)` should return the default). Most deployed resolvers predate ENSIP-19 and don't fall back themselves, so the core asks.
3. **The Ethereum address,** `addr(node)`, the same read chain 1 makes. ENSIP-19 doesn't define this step; it is the user's expectation, and the address most names set.

`NO_ADDRESS` comes only when all three are empty.

**How each read is judged.** Each read is the chain's read as before: the same method order, the same verified paths (Myotis, the quorum, Direct), the same session, its deadline and its budget. No read skips verification.
- **Empty:** empty bytes and the zero address are no record, as they were `NO_ADDRESS`. A name that stores the zero address for X to refuse sends there falls through like any empty record.
- **No resolver:** a name with no resolver (`ResolverNotFound`, `ResolverNotContract`) has no record of any kind, so the lookup stops at once with `NO_ADDRESS` (`address-multicoin-no-resolver`). Through Myotis too (`deviation-evm-fallback-myotis-no-resolver`: one lookup, where three empty records take three, `-myotis-none`).
- **A resolver without multicoin records** (decided 2026-12-06, closing open question 4): a resolver from before ENSIP-9 has no `addr(bytes32,uint256)`, so the chain's read and the default read revert. Those two reads count such a revert as no record, and the lookup moves on: an old name on an old resolver gets its Ethereum address (`deviation-evm-fallback-old-resolver`, `-unsupported-profile`, `-old-resolver-myotis`). Through the quorum, only when every endpoint behind the negative gives such a revert; the two encodings agree with each other (`-old-resolver-mixed-encodings`). The quorum agrees on a negative by its reason alone, so endpoints that give this revert and another one can still agree: that is an error, whichever finished first (`address-multicoin-mixed-reverts-missing-first`, `-other-first`; Codex, #623 round 1). The revert is recognised by its exact data, never by text: `UnsupportedResolverProfile(0xf1cb7e06)`, the Universal Resolver's answer when the call returns nothing, or `ResolverError` with empty data, its answer when the resolver reverts without any, as a contract without the function and without a fallback does. Through Myotis it is the proven revert of the record operation. The Ethereum read, and chain 1, treat it as the error it was (`-old-resolver-ethereum-error`, `address-mainnet-resolver-error`). So does any other data: `ResolverError` carrying the resolver's own error, or another profile (`address-multicoin-resolver-error`, `-other-profile`).
- **Stops:** a conflict, any other revert (`RESOLUTION_ERROR`), or a record that isn't an address stops the lookup with that answer; the next record isn't read (`address-multicoin-conflict`, `-revert`, `-error`, `deviation-evm-fallback-default-error`). A thrown error ends the session as before.

**The answer.** A success names the record it used, after `address`: `record: "chain" | "default" | "ethereum"`. Chain 1's answers have no `record`, so they are as before. Main and the renderer pass it through; the send screen shows a quiet note when it isn't `chain` ("Using <name>'s Ethereum address"), not a warning.

**Trust.** The answer carries the trust of the read it used, unless an earlier read has a lower level (`unverified` below `user-configured` below `verified`): then the first read with the lowest level. An address taken from the Ethereum record rests on the reads that found the chain's own record and the default one empty: if Direct alone said the chain's record was empty, the answer is no surer than Direct (`deviation-evm-fallback-weakest-trust`). `NO_ADDRESS` takes its trust the same way. A conflict or an error carries its own read's trust. The cache keeps the answer under the chain's key (`<chain>:<name>`) for its level's TTL; chain 1's entry is its own (`deviation-evm-fallback-cache`).

**Reverse.** The reverse lookup off chain 1 had the same gap, and has the same kind of fallback: [Reverse on any EVM chain](#reverse-on-any-evm-chain).

**The vectors** (`evm-fallback`; `generate.js generate`, nothing hand-edited): Gnosis (chain 100) with only coin type 60 set gives `ethereum` (`deviation-evm-fallback-ethereum`); only the default record gives `default` (`-default`); the chain's own record wins over both, in one read (`-chain`, and `address-multicoin-base` on Base); nothing set is `NO_ADDRESS` after three reads (`-none`); a zero chain record falls through (`-zero`); Myotis makes three record operations (`-myotis`); an old resolver gives `ethereum` (`-old-resolver`, `-unsupported-profile`, `-old-resolver-myotis`, `-old-resolver-mixed-encodings`) and its Ethereum read's revert stays an error (`-old-resolver-ethereum-error`); through Myotis, a missing resolver is one read (`-myotis-no-resolver`) and three empty records three (`-myotis-none`); plus `-default-error`, `-weakest-trust` and `-cache`. The reference scenarios on chain 1 (`address-agree`, `address-zero-is-no-address`, `address-mainnet-resolver-error`), `wns-address-on-l2` and the eight `address-multicoin-*` stops (the two mixed-revert orders among them) are unpatched; generation runs each with the patch too and fails if it changes anything, so chain 1 is pinned unchanged. The patch carries the revert data of every endpoint behind a not-found outcome to the address driver, has Myotis' record operation answer the old resolver's revert on a multicoin read as `noRecord`, and has main's adapter answer an address record with no resolver `noResolver`, which `tryMyotisEnsPath` reads as `NO_RESOLVER`.

### Reverse on any EVM chain

**Amendment, 2026-12-10 (deviation `evm-reverse`).** The reverse lookup had the address lookup's gap ([Address on any EVM chain](#address-on-any-evm-chain)). Off chain 1 the reference asked the Universal Resolver's `reverse` for coin type `0x80000000 + X` alone. That reads the chain's reverse name ([ENSIP-19](https://docs.ens.domains/ensip/19): `<address>.<coinTypeHex>.reverse`, whose resolver falls back to the default name only on chains that post state to L1) and checks the claimed name forward with that same coin type. So a primary name set only on mainnet showed nothing on most chains, and a name whose address is set only for coin type 60 didn't resolve back. The send screen asks with the transfer's chain (`naming.resolve_reverse { address, chain_id }`).

**The rule.** Chain 1 is unchanged: one reverse for coin type 60, then WNS and GNS. On any other EVM chain X the lookup reads these reverses in order, each through the Universal Resolver's `reverse` on Ethereum mainnet, as before:
1. **The chain's own reverse,** coin type `0x80000000 + X`.
2. **The default reverse,** coin type `0x80000000`: ENSIP-19's `<address>.default.reverse`, the primary name for every EVM chain that has none of its own.
3. **The Ethereum reverse,** coin type 60, the read chain 1 makes, without its WNS and GNS fallback. A NameNFT name resolves on mainnet only (`CHAIN_UNSUPPORTED` off chain 1, `wns-address-on-l2`), so it can never be chain X's name.

The first reverse that names someone decides. Only a reverse with no name (`NO_REVERSE`) moves on, and `NO_REVERSE` comes only when all three are empty.

**The forward check.** A name is shown only when the address lookup for chain X ([Address on any EVM chain](#address-on-any-evm-chain): the chain's record, the default one, the Ethereum address, with their stops) would give this address.
- **A name the chain's reverse verified** is shown at once. The Universal Resolver found its chain record, `addr(node, 0x80000000 + X)`, equal to this address, and a set chain record is what the address lookup takes first.
  - **Except the zero address** (Codex, #643 round 1): the Universal Resolver verifies a name whose chain record is an explicit zero, but the address lookup counts a zero record as none and so never gives the zero address. Such a name is checked like any other claim, and is `UNVERIFIED` (`deviation-evm-reverse-zero-address`). Chain 1 keeps the reference's answer (`reverse-zero-address`).
  - **And a WNS or GNS name,** which the address lookup gives no address off chain 1: it is `UNVERIFIED`, with no forward read (`-chain-namenft`).
- **Any other claimed name** runs that address lookup in the same session. That covers a name the default or the Ethereum reverse verified, whose check used another coin type (its chain record may name another address). It also covers a name any reverse claimed with `ReverseAddressMismatch`: the record for that reverse's coin type may be empty while a later one matches.
  - The name is shown if the lookup gives this address (compared without case).
  - Any other answer (another address, `NO_ADDRESS`, a conflict, an error) makes it `UNVERIFIED` with the claim and "does not forward-verify".
  - The lookup's answer isn't cached as an address, and the address cache isn't read.
- **No forward read** is made for an unnormalized claim, which is `UNVERIFIED` with `unverifiedCause: "unnormalized"` (deviation `reverse-normalized`), whichever reverse made it and whether or not the Universal Resolver verified it. Nor is one made for a WNS or GNS claim, which is `UNVERIFIED`.

**Edge cases** (decided 2026-12-10, each with its vector):
- **A claim that fails stops the lookup.** A chain or default reverse that names someone whose address lookup on X doesn't give this address is `UNVERIFIED`, and the later reverses aren't read (`deviation-evm-reverse-chain-claim-stops`, `-default-claim-stops`). ENSIP-19 reads the default name only when the chain's is empty. A name the address's owner set for this chain, even a stale one, outranks a name they set elsewhere. Falling through would let an older default or mainnet name speak for the address where the reference shows a warning. A mismatch without a claimed name is `UNVERIFIED` as before, and stops too (`reverse-multicoin-mismatch-no-claim`).
- **No resolver** (`ResolverNotFound`, `ResolverNotContract`) is no name for that reverse, as the reference reads it (`noRecord`), and the next reverse is read.
  - Unlike the address lookup's, each reverse reads another name: a missing resolver for the chain's reverse name says nothing of the default or mainnet one. Most chains, Gnosis among them, have no chain reverse resolver at all; the vectors script the chain's reverse that way.
  - The core reads the revert as the reference does, by its selector, so it doesn't tell a reverse name with no resolver from a claimed name with no resolver. Such a name forward-resolves nowhere, so nothing a fall-through lets in can pass the forward check.
  - A claimed name with no resolver met by the forward check is `NO_ADDRESS` there, so `UNVERIFIED` (`-forward-no-resolver`).
- **Old resolvers without multicoin records:**
  - **On the chain's and the default reverse,** the Universal Resolver checks a claim with `addr(bytes32,uint256)`, which an old resolver lacks. Its revert (`UnsupportedResolverProfile`, `ResolverError`) carries no name. The core can't check that claim, and it may not skip a claim either: it is `RESOLUTION_ERROR`, as it is on that reverse today, and the lookup stops (`reverse-multicoin-old-resolver`, `deviation-evm-reverse-default-old-resolver`).
  - **The forward check** follows the address lookup's rule: on the chain's and the default record such a revert is no record. So an old name with a mainnet primary name resolves back through its Ethereum address (`-forward-old-resolver`).
- **Conflicts and errors** stop the lookup with that reverse's answer and its own trust, as the address lookup's do (`reverse-multicoin-conflict`, `reverse-multicoin-error`, `deviation-evm-reverse-default-conflict`). A conflict or error in the forward check makes the claim `UNVERIFIED` (`-forward-conflict`). A thrown error ends the session as before, from a reverse or from the forward check, and nothing is cached.
- **Through Myotis:**
  - Each reverse is one Universal Resolver lookup, and so is each address record the forward check reads.
  - The Ethereum reverse makes no NameNFT call off chain 1 (`-myotis-none`).
  - A proven `ReverseAddressMismatch` is a claim like the quorum's (`-myotis-mismatch-resolves-back`).
  - `tryMyotisReverse`'s method-wide check holds for each reverse and `tryMyotisPath`'s for each forward read. An attempt that crosses a change restarts the whole lookup.

**The answer.** A success names the reverse it used, before `trust`: `record: "chain" | "default" | "ethereum"`, as the address lookup's does. Chain 1's answers have no `record`, so they are byte for byte as before. Main passes it through; the send screen can show a quiet note when it isn't `chain`.

**Trust.** Each reverse is read as the chain's reverse was before: the same method order and `prefer_verified`, the same verified paths, session, deadline and budget.
- **Composition,** as the address lookup's: a success, `NO_REVERSE` and an `UNVERIFIED` carry the trust of the last read they rest on, unless an earlier read has a lower level; then they carry the first read with the lowest level.
  - The reads are the reverses in order, then the forward check.
  - The forward check counts as one read, with its answer's trust.
  - A mainnet name that only Direct found the chain's reverse empty for is no surer than Direct (`-weakest-trust`).
- **A conflict or an error** carries its own read's trust.
- **The cache** keeps the answer under `<chain>:<address>` for its TTL (`UNVERIFIED` 60 s). Chain 1's entry is its own (`-cache`).

**The vectors** (`evm-reverse`; `generate.js generate`, nothing hand-edited; on Gnosis, chain 100):
- **Each reverse:** the user's case, a mainnet name whose Ethereum address resolves back after three reverses and three address records (`deviation-evm-reverse-ethereum`); the chain's own reverse, in one read (`-chain`); the default reverse (`-default`); nothing set, `NO_REVERSE` after three reverses (`-none`).
- **The forward check:** a mainnet name that sets another address for Gnosis (`-ethereum-other-chain-address`); the zero address and a WNS name verified by the chain's reverse (`-zero-address`, `-chain-namenft`); a mismatched chain claim that resolves back (`-chain-mismatch-resolves-back`); `-forward-no-resolver`, `-forward-conflict` and `-forward-old-resolver`; a WNS claim (`-namenft-claim`); unnormalized claims, verified on the default reverse, verified on the chain's, or claimed by a mismatch (`-unnormalized-default`, `-unnormalized-chain`, `-unnormalized-mismatch`, each with `reverse-normalized` too).
- **The stops:** `-chain-claim-stops`, `-default-claim-stops`, `-default-old-resolver` and `-default-conflict`.
- **Myotis, trust and the cache:** `-myotis`, `-myotis-none`, `-myotis-mismatch-resolves-back`; Direct's unverified read of the chain's reverse under a success, `NO_REVERSE`, a claim that fails its check and an unnormalized one (`-weakest-trust`, `-weakest-trust-none`, `-weakest-trust-unverified`, `-weakest-trust-unnormalized`); and `-cache`.
- **Pinned unchanged:** four reference scenarios on Gnosis stop at the chain's reverse, as the reference does (`reverse-multicoin-conflict`, `-error`, `-old-resolver`, `-mismatch-no-claim`). Generation runs them, and every reverse lookup on chain 1 (`reverse-zero-address` among them), with the patch too, and fails if anything differs. A discovery run of every other ENS scenario with the patch found none it changes.
- **The patch** (`evm-reverse`, which needs `evm-fallback`) runs each reverse through the pinned resolver's own method order, uncached, with Myotis' Ethereum reverse asking ENS alone off chain 1. Its forward check is `evm-fallback`'s address lookup, uncached.

### Caches and TTLs

**Lifetimes** (`ttlForResult`; `cache-boundary-*`):

| Result | TTL |
|---|---|
| reason `UNVERIFIED` | 60 s |
| trust `verified` or `user-configured` | 15 min |
| trust `unverified` | 60 s |
| trust `conflict` | 10 s |
| no trust | 15 min |

- **Three caches:** content (by name), address (by `chain:name`, or `name` on chain 1), and reverse (by lowercased address, or `chain:address`).
- **Bounds:** each holds at most 500 entries and 8 MiB. Over either bound, expired entries go first, then the oldest by insertion (`capCache`).
- **A hit** needs `now < expiresAt`, exactly: a hit at +899,999 ms, a miss at +900,000 ms.
- **Caching happens after the reply passes its size check.** A result that can't be sent is never cached.

### Sessions

- **The key** is today's in-flight key, `content|addr|reverse` + the cache key. A same-key lookup joins the running session, and different keys don't share, so content and address of one name each anchor (`dedup-concurrent`).
- **Lifecycle restarts** (`resolveAcrossStableLifecycle`):
  - Attempts follow the [per-caller allowances](#generations): no caller's allowance caps another's.
  - An attempt that crosses a `lifecycle` change, whether it succeeded or threw, is discarded. Its cached result is removed if it is still the cached one, and the session restarts.
  - Past the last attempt, it throws `Myotis availability changed repeatedly while resolving <name>`.
  - The in-flight table is cleared at each change, so a lookup after the change starts a new session rather than joining the old one.
- **Termination:** a session ends at its result, its deadline or its budget ([Admission](#admission), [Bounds](#bounds)). Its outstanding I/O is cancelled then, losing legs included. A surviving prefetch is the exception: it is handed out of the session first ([Prefetch](#prefetch)).
- **Abandoned exchanges:** whenever the core stops waiting for an exchange (agreement, a leg's or a gateway's deadline, the session's end), it cancels it, and main ends it promptly. In the reference, an abandoned ethers request runs on: it can even retry after a 429, after its leg has timed out (deviation `abandoned-exchanges`).
- **Verifier work** keeps counting in main until the adapter settles, whatever the session does.
- **Timers** run on the daemon's monotonic clock and fire without waiting for a message: deadlines, quarantine, cache expiry, the anchor TTL.

### Classification

How a failed exchange is classified. The core's rules are ordered, and the first that matches decides. The reference is freedom-browser `fb540328`, and the node-failure rule is freedom-browser#656 at `e055b4e7`. Rows marked † differ from the reference; they make up deviation `classification`.

**Is it a provider failure?** (the core's replacement for `isProviderError`)

| # | Core rule | The reference |
|---|---|---|
| 1 | Transport `timeout`, `refused`, `too_large`: **yes** | yes (`TIMEOUT`, `SERVER_ERROR`) |
| 1a | `unsent`, a request the core never sent (over the frame): the leg fails, but **the endpoint isn't marked** either way, since it never saw the request † | — (the reference sends any size) |
| 2 | Transport `network`, any socket-level failure: **yes** † | yes when the socket error's message matches the text rule (`ECONNREFUSED`, `ENOTFOUND`, `ETIMEDOUT`); otherwise no. A reset (`ECONNRESET`, "socket hang up") is semantic |
| 3 | HTTP non-2xx once ethers' `FetchRequest` is done: **yes** | yes (`SERVER_ERROR`) |
| 4 | Body not UTF-8 or not JSON, no response for the request's id, or an `error` member that isn't an object: **yes** † | no (`UNSUPPORTED_OPERATION`, `BAD_DATA`), unless the composed message matches the text rule below |
| 5 | A node error with code −32603, with or without revert data: **yes** | yes |
| 5a | A call exception with revert data ethers extracted (`spelunkData`): **no** | no, unless the composed message matches the text rule |
| 6 | A node error with revert evidence (code 3 or −32015; `data` as even-length hex or `Reverted 0x…`, its `0x` in either case as `isRevertData` reads it; a message mentioning a revert): **no** † | yes when its message matches `/no response/` (and #656 keeps that) |
| 7 | A node error whose code is one of #656's node-failure codes or freedom-browser#1543's −32602, or whose message matches #656's patterns (as its regex reads them: `rate.?limit` takes any one UTF-16 unit but a line terminator between its words, so `rate_limit`), #1543's (`block <hex> not found`, `hex string without 0x prefix`: a node refusing the block-hash pin before any call runs), `/no response/` or `timeout`: **yes**. A status's digits (`502`, `503`, `504`, `429`) in the message are not matched: statuses are rule 3 | the pin: only `/no response/` and the text rule; #656: its codes and patterns too; #1543: −32602 and its two patterns too |
| 8 | Any other node error (`out of gas`, `invalid opcode`, …): **no** | no, unless the composed message matches the text rule |
| 9 | A result ethers' formatting refuses (not hex, missing, a malformed block): **yes** † | the text rule decides, so `"timeout"` or `"0x429"` counts and `"junk"` doesn't |
| 10 | Anything else: **no** | the text rule decides |

**The reference's text rule:** the pattern `502`, `503`, `504`, `429`, `timeout`, `ECONNREFUSED`, `ENOTFOUND` or `ETIMEDOUT` (case-insensitive) against ethers' composed message, which embeds the request and the offending value but not the node's own message. Main's 46b3d891, after #656, matches the four statuses only digit-bounded, with hex runs removed first, so a name whose calldata contains `429` no longer reads as a provider failure there.

**The core matches text only in rule 7:** the node's own message, when nothing says the call reverted. It never matches a status's digits there.
- **The message is read as `String(message || '')`:** a refusal inside an array still counts, joined as `String` joins it. One `String` can't convert (an object with its own `toString` key) is a failure †, in either direction: the endpoint is quarantined and casts no vote. The reference's classifier throws there. On a forward lookup its leg rejects, casting no vote and marking no provider. On a reverse lookup `universalResolverReverseCall` classifies inside its own catch, so the `TypeError` reaches `runQuorumLeg` as an unknown semantic error: the provider is marked healthy and the leg votes `NO_CONTENTHASH` (deviation `classification`). The code and the data are checked for revert evidence first, as `hasRevertEvidence` does, before the message is converted.
- **A status is a field:** a non-2xx answer is rule 3, and a JSON-RPC code 429 is one of #656's codes.
- **The message is the node's free text:** calldata or an address it echoes, a gas figure or a reason can contain `429` or `503`. Read as a status, it would quarantine an honest endpoint.

Rule 2 uses socket codes, not text.

**Per operation**, in the reference's order:
- **Forward legs** (`runQuorumLeg`):
  1. The deadline after a gateway was used, or `CCIP_GATEWAY_FAILED`: `error` without quarantine.
  2. A resolver-not-found revert: `NO_RESOLVER`. That is the selector `ResolverNotFound` or `ResolverNotContract` in the revert data ethers extracted, else in the node's `data` string. It is also an `Error(string)` reason naming either, which is what the reference's message match can see.
  3. A provider failure, or the leg's deadline before any gateway: `error` with quarantine.
  4. Otherwise `NO_CONTENTHASH`, with the error.
- **The reverse call** (`universalResolverReverseCall`) checks first, then hands to the leg's rules:
  1. A provider failure or `CCIP_GATEWAY_FAILED`: rethrown, to the leg's rules.
  2. A resolver-not-found revert: `noRecord`.
  3. `ReverseAddressMismatch` (the selector, or an `Error(string)` reason naming it): `mismatch`, with the claimed name.
  4. Otherwise an `error` outcome, keyed by its [agreement identity](#errors-agreement-and-text).
- **Anchor requests:** any failure is a failure.
- **Tezos:** any failed request fails that endpoint's step, as today.

**Revert evidence beats text, never codes:** rule 5 (−32603) precedes both extracted revert data and revert evidence, as in the reference and #656.

### Errors: agreement and text

- **Agreement identity.** Legs agree on bytes. Today a reverse `error` outcome encodes ethers' full message. For every error the reverse wrapper encodes (the ones that aren't provider failures), that message is built only from the call and the answer, never from the node's text:
  - **a call exception:** its short message, the revert data ethers extracted, and the failing call's `to` and `data` (the callback, after CCIP-Read);
  - **a deferred ABI error:** where it was accessed (`deferred error during ABI decoding triggered accessing index 0`), not the value inside;
  - **a decoding error:** ethers' message for it, with its value and location;
  - **the resolver's own errors** (`CCIP sender does not match the Universal Resolver`, …): their fixed text.

  The core reproduces that message exactly and encodes it, so legs agree and disagree exactly where the reference's do. Vectors: callbacks with different data, legacy envelopes that differ only in `info.error.data`, and invalid URLs at different indexes.
- **Display text** is separate. Fields that today carry an ethers or node message carry the class's short message instead:
  - sanitized like `sanitizeErrorDetail` (URLs → `<url>`, hex over 64 bytes shortened, 240 characters);
  - never the node's text (deviation `error-text`).
  This applies to `error` on `not_found` and `RESOLUTION_ERROR` results, to reverse `RESOLUTION_ERROR` details, and to `resolution_failed` messages. The reproduced message is used only for agreement, never shown.
- **Server text** is used for rule 7's patterns and then dropped. It is never logged, cached, compared or put into a reply. See [Secrets](#secrets).

### CCIP-Read

- **One loop** for the pinned legs (quorum, single source, direct) and for Myotis:
  - **The rounds:** at most 10. A lookup that asks for one more fails; any other revert of the tenth callback is read as such (the reference's loop gave up there without looking, deviation `verified-lookup`). Each round needs an `OffchainLookup` revert whose sender is the Universal Resolver, else today's error. A leg's callback goes to **the same endpoint at the same block hash** (`ccip-fast-gateway`); Myotis' is its next proven call (`myotis-ccip`).
  - **Gateways** are tried in list order, 15 s each, through `shell.gateway`:
    - The [codec](0003-naming.md#codecs) decides a URL's eligibility (`https`, no credentials, not an IP, a dotted host with no empty label, not `.localhost`/`.local`/`.internal`), the GET or POST shape, and the answer's validity. Main refuses the same URLs again, failing closed.
    - **Resolved addresses (main, #76):** a host name says nothing of where it points. `127.0.0.1.nip.io` or a LAN resolver's `router.lan` reach the local network, and the request comes from main, where Chromium's Private Network Access doesn't apply. The core can't check this, because it resolves no names. So main checks every address a gateway connection would use:
      - **The policy is [design 0007's](0007-ipfs-service.md#addresses),** the one policy for untrusted destinations. That covers its IPv4 and IPv6 tables, its rules for IPv6 forms that embed IPv4, and its [NAT64 prefix states](0007-ipfs-service.md#network-specific-nat64-prefixes). So `fec0::1` is refused, and `2002:a00:1::1` (6to4) and `2a00:1::5efe:a00:1` (ISATAP) are refused as the `10.0.0.1` they embed.
      - **No gateway is a configured target.** A contract names them, so 0007's exemption for configured endpoints never applies, even to a host the user configured for something else.
      - **NAT64 prefixes:** main learns them as 0007 describes, with the same states, by asking for `ipv4only.arpa` from the resolvers the OS gives Node (`dns.getServers()`).
        - While the prefixes aren't known, an IPv6 address outside 0007's fixed forms is refused. IPv4 addresses and the fixed forms are judged as always, so a dual-stack gateway is still reached over IPv4.
        - Main reads only the effective resolvers, not each interface's own. So a prefix that only an interface's resolver advertises, behind a manual setting, a VPN or a local resolver, is outside the check. 0007's [What the gate can't see](0007-ipfs-service.md#what-the-gate-cant-see) lists that limit with the others, which apply here too.
      - **At connect time:** the check runs in the connection's own resolution step, and the connection goes to an address that passed. Main dials a clearnet gateway with Node's `https` and a checking `lookup`. An answer with no passing address fails the gateway. A separate lookup before the fetch would leave DNS rebinding open.
      - **TLS trust on that path:**
        - The certificate is verified against the gateway's own host name (SNI and the certificate's name), with verification never relaxed.
        - The roots are Node's bundled set plus the roots Node's system API exposes (`tls.getCACertificates('system')`). So a locally installed root, such as an enterprise's, is trusted where the OS's store, as Node reads it, holds it. That is not always where Chromium finds it: on Linux, Node reads OpenSSL's certificate file and directory, while Chromium also reads its NSS database.
        - What differs from Chromium's verifier is deviation `ccip-gateway-tls`: its own root store and distrust decisions, Certificate Transparency, CRLSets, and local trust sources that Node doesn't read.
        - Main's tests check that the dial carries both root sets and the gateway's name, and that a gateway whose certificate chains to no trusted root is refused.
      - **Routes:**
        - A clearnet gateway goes `DIRECT`; the Tor PAC routes only `.onion`. A clearnet gateway that the session would send through a proxy is refused, because main can't check where the proxy connects.
        - An `.onion` gateway keeps its separately authorized route, through the PAC to Arti, and is never resolved locally. It is refused while that route isn't on the session, as today.
      - **Redirects stay refused** (`redirect: 'error'`), so no hop needs a check.
      - **Every gateway fetch is covered.** The loop asks for each gateway through `shell.gateway`, whichever source runs the calls, and main has one gateway fetch: `shell.gateway` in its `naming-shell.js`, which keeps the reference's URL policy (`ccip-fetch.js`).
      - **A refusal** is `refused`, so the next gateway is tried.
      - **Tests:** main's tests use the cases generated from 0007's table. These include site-local, 6to4, ISATAP, both NAT64 forms and the IPv4-mapped spellings.
    - An HTTP error, a redirect or an invalid answer moves on to the next URL (`ccip-gateway-errors-fall-through`).
  - **Bounds:** at most 32 URLs are tried per round (deviation `ccip-urls`).
- **NameNFT calls** never use CCIP-Read.

### Prefetch

- **Start:** the first `data` of a content wave starts a prefetch of the decoded `ipfs://` or `bzz://` URI (never `ipns://`). A decoding failure starts nothing.
- **Cancel:** any wave outcome other than `agreed_data` cancels it, and so does a conflict of joined waves, for the second wave's prefetch ([Agreement across waves](#agreement-across-waves)).
- **Survival:** after `agreed_data`, the prefetch is handed from the session to the machine's own prefetch set, so it survives the session's end. That includes a result that later rejects the answer, and a session deadline. Main bounds it with today's 10 s timer.
- **Bounds:** at most one per wave, and at most 32 in the machine's set. Over that, the oldest is cancelled. It never blocks a session.

## The Tezos machine

`resolveTezosDomain`, with its own caches and sessions (keyed by the lowercased name):
1. **Validation:** an invalid name is `not_found` `invalid .tez domain`, uncached (`tezos-invalid-name`).
2. **Heads:** the first 3 endpoints are asked for `chain_id` and the head header at once, 8 s each. A wrong chain or level ≤ 8 is a failure. No head is the error `all Tezos RPC providers failed`, uncached (`tezos-all-down`).
3. **Head agreement:** heads more than 60 levels from the lower median are excluded. If at most half remain, the result is a head `conflict`, uncached (`tezos-head-outlier`, `tezos-heads-scattered`).
4. **Anchor:**
   - The anchor level is the minimum retained level − 8.
   - **No hash at all** is the error `Tezos RPC providers could not anchor a block`, uncached.
   - **Buckets:** hashes are bucketed in order. If the largest bucket isn't a strict majority, the result is an anchor `conflict`, uncached (`tezos-anchor-split`).
5. **Lookups:** the anchor's endpoints run at once:
   - **Discovery:**
     - the proxy script, then the registry script, each POST with `unparsing_mode: "Readable"`;
     - it is cached per endpoint for 10 min (the second name in `tezos-agree` skips it);
     - a lookup that fails on **cached** discovery drops the entry, rediscovers **once**, and looks up again;
     - an endpoint whose discovery fails drops out of the lookups (`tezos-registry-script-fails`).
   - **The record:** HTTP 404 is `null`, which gives `not_found` `domain record not found` (`tezos-no-record`).
   - **The expiry** is fetched only when `%expiry_key` is `Some` with non-empty bytes.
     - **`None`:** gives `expiry: null` with no request (`tezos-no-website`).
     - **Missing:** a missing expiry record is a failure.
     - **Expired:** an expiry at or before now is `not_found` `domain record expired` (`tezos-expired`).
     - **Unreadable:** an expiry `Date.parse` can't read is ignored (`tezos-expiry-unparseable`).
   - **Website records:** `web:redirect_url` wins over `web:content_url`, then `td:ttl` is read. Undecodable metadata is `unsupported` `invalid Tezos Domains metadata: …`, with the message after the prefix being the core's (0003's codec deviation).
   - **No successful lookup** is the error `Tezos Domains registry lookup failed`, uncached.
6. **Agreement:**
   - **Grouping:** results are grouped by today's semantic key (`type`, `reason`, `protocol`, `uri`, `decoded`, `basePath`, `redirect`, `expiry`, `ttl`).
   - **Conflict:** if several groups exist and the largest isn't a strict majority, the result is a `conflict`, uncached.
   - **Otherwise the winner:** `verified` when ≥ 2 agree, else `unverified`, with `agreed` listing its endpoints.
7. **Cache:**
   - **Non-`ok` results:** 30 s (`tezos-no-record`).
   - **Unverified ones:** 30 s (`tezos-two-down`).
   - **Verified ones:** the record's `td:ttl` seconds when finite and positive, else 5 min, capped at 1 h and at the time left before expiry, and at least 1 s.
   - **Not cached:** errors and conflicts.

**Expiry parsing:** the core accepts the RFC 3339 timestamps Tezos RPC returns in Readable mode. Any other string is treated as unreadable, where V8 would also try its legacy, time-zone-dependent formats (deviation `tezos-expiry`).

## Transport

- **One request per HTTP request:** each JSON-RPC request travels alone. The reference never batches here, because every leg and probe uses its own ephemeral provider.
- **Request bodies:** the core writes them, `{ "jsonrpc": "2.0", "id", "method", "params" }`, with today's params:
  - `eth_blockNumber []`;
  - `eth_getBlockByNumber [hex or tag, false]`;
  - `eth_call [{ to, data }, blockHashOrTag]`.
- **Response handling:** the core parses the body as ethers' `JsonRpcProvider` does, including a batch-shaped array answer, and classifies it as [above](#classification).
- **ethers' `FetchRequest` policy, run by main:** one `shell.rpc` is one exchange. Main runs it in its own loop, not ethers' class, because `FetchRequest.redirect()` builds a new request without its `getUrlFunc`, which would send a redirected hop through Node's networking. The loop reproduces `FetchRequest.#send` exactly:
  - up to 12 attempts;
  - 301/302/307/308 followed with method and body kept, and https → http refused;
  - HTTP 429 retried after `250 × trunc(r × 2^attempt)` ms, or after a positive integer `Retry-After` read as milliseconds;
  - the 300 s expiry checked before each attempt's back-off;
  - 300 s of socket inactivity per attempt.

  Every hop goes through the session's network stack and is checked against the endpoint policy and the onion gate. A refused hop ends the exchange as `refused` (deviation `rpc-redirects`: today hops aren't checked). Main's own tests run the loop against ethers' `FetchRequest` on the same scripted answers.
- **Cancellation is prompt:** a back-off wait is abortable. On `cancel` or the request's deadline, main ends the exchange (socket and timer), then sends the one terminal reply. An exchange counts toward the core's 256 outstanding requests until that reply, so nothing outlives the bound.
- **Random streams:** the shuffle's random source belongs to the core and the back-off's to main. In the reference they are one `Math.random`, so a 429 changes later shuffles; separate streams are deviation `random-streams`. Its vectors give ethers' back-off its own seeded stream in the harness, so replay stays exact.
- **Tezos:**
  - no 429 retry, as today's `fetch`;
  - **redirects are refused** (deviation `tezos-redirects`: today `fetch` follows them).
- **The session's network stack:** main sends `shell.rpc` and `shell.tezos` through the Electron session's network stack, as 0003 decided:
  - **Clearnet:** `DIRECT` under today's PAC.
  - **Onion:** the onion gate applies to every host and hop. There is no empty or `DIRECT` route and no `DIRECT` fallback.
  - **Other protections:** no credentials, no cookies, and no HTTP cache.
  - **What changes:** today these requests leave through Node's own stack (deviation `transport`).

### Secrets

This refines 0003 decision 3. That decision's wording, "the core never sees an endpoint URL", is the configuration rule. 0003 now points here.
- **Configuration:** the core is never given an endpoint URL. It knows endpoints by reference only, and main maps references back.
- **Diagnostics:** a server can return error text containing its own URL or key, for example by echoing the request. No scanner finds those reliably: JSON escapes hide them, and short keys collide with ordinary data. So diagnostic text is confidential in the core. It is used only for [classification](#classification), then dropped, and never logged, cached, compared across requests or put into a reply.
- **Published semantic fields:** a record's own data is published as today, even when it happens to equal an endpoint's URL: a Tezos website URI, a contenthash, a name. The reference does the same, and it isn't the core's to filter.
- **Crashes:** `freedom-cored` disables core dumps, and its crash reports carry no heap contents.

### Transport errors

Main's terminal reply for an I/O request is a result or one of these:
- `timeout`: the request's deadline, which the core sets, or 300 s of inactivity;
- `network`: DNS, connect, TLS or a reset;
- `refused`: the URL or a redirect hop failed main's policy;
- `too_large`: the answer exceeded the request's byte cap;
- `cancelled`;
- `stale_generation`.

No error carries a URL or a server's text. The core has one class of its own, `unsent`: a request it never sent because it was over 0001's frame. Main never reports it.

## Bounds

**Messages and bodies.** Every message fits 0001's 1 MiB frame. For a callback or a gateway request the core measures its payload strings, serialized, plus a 4 KiB reserve; any other request is checked as serialized; for a reply, the serialized result:

| What | Bound | Exhausted |
|---|---|---|
| a CCIP-Read callback (its call data) or gateway request (its URL and POST body) | its payload strings serialized, plus 4 KiB, ≤ 1 MiB | never made: a gateway fails and the next URL is tried; a callback fails its leg as `CCIP_GATEWAY_FAILED`. Today these were sent (deviation `request-size`) |
| any answer body (RPC, Tezos, gateway) | 720 KiB, which is 960 KiB in base64 | `too_large`: a provider failure for RPC, a failed Tezos endpoint, or the next gateway (deviation `response-caps`) |
| a resolution reply, a result or a thrown message | 960 KiB serialized | `resolution_failed: result too large`, never cached (deviation `reply-size`) |

Measured valid answers sit well below the 720 KiB cap:

| Answer | Measured |
|---|---|
| `eth_getBlockByNumber(n, false)`, 10 recent mainnet blocks | 14.7–25.3 KB |
| the same, worst case at today's 60 M gas: ~2,857 transfers | ~200 KB |
| Tezos Domains proxy and registry scripts | 2.5 KB, 22.6 KB |
| CCIP gateway answers | a few KB |

**Shortening in replies.**
- **Conflict groups:** a `resolvedData` longer than 8,192 hex characters is shortened to its first 4,096 and last 4,096 characters. Today's renderer shows only a value's first 16 and last 10 characters, and its exact matches have fixed short lengths, so nothing it shows changes.
- **Unsupported results:** the same applies to `contentHash` (deviation `reply-shortening`).

**Memory.** What a session can come to hold is bounded by what it is charged for, conservatively, from the moment each part arrives or is made until the session ends. A session is charged for:
- **its name and key:** 8 copies of its in-flight key, reserved at admission; a session that can't reserve them doesn't start;
- **its requests:** their payload strings, as each is made; one whose charge crosses is never made;
- **its answers:** each body at what its parsed JSON can hold, counted before it is parsed by a pass that allocates nothing: its bytes, its text's bytes again (more when invalid UTF-8 is replaced), 88 bytes per JSON value or key (an object member's 56-byte slot and a 32-byte allocation), and 80 bytes per escaped surrogate (`\uD800` to `\uDFFF`), as much as a string's list of lone surrogates can hold for each. A text that isn't JSON counts a value per two bytes. A block of 1,000 transaction hashes, about 69 KB, is so charged about 230 KB (its body and a 160 KB parse); the flat 32 bytes per byte this replaced charged 2.2 MB, and eight such blocks ended a lookup (#73). A verifier's result is still charged at 32 bytes per byte of its serialized size;
  - **an anchor answer** (`eth_blockNumber`, `eth_getBlockByNumber`, the only requests that ask for them) is read for a number or a hash as it is taken, and its charge goes then. So the anchor holds one block at a time, whatever the endpoint count: 64 endpoints with the 200 KB worst-case block fit;
  - **one answer charged over 1 MiB** is refused: its request fails as `too_large`, the endpoint's failure, and the session goes on. A valid answer is far below it (the 200 KB block is charged about 660 KB), so only a pathological one meets it, and one lying endpoint can no longer spend a whole lookup's budget (#73);
- **its aliasing decodes' output** (an `OffchainLookup`'s URLs and data);
- **the cached state it copies:** a Tezos discovery taken from the cache, as its tree (the registry's record type is the chain's own JSON), charged before the copy is made;
- **its replies:** each caller's own copy of the result or error message, as the larger of its tree (as allocated) and its serialized form, including the replies a configuration change or a spent lifecycle allowance makes. A reply stays counted as output after its session ends, until it is written. A reply past the budget is `budget` instead. A session that spends its budget, on a reply or anything else, cancels the prefetches it handed off.

Everything a session retains derives from those: copies of its name, values parsed from its answers, and decodes that can't alias, which never outgrow their input:

| Budget | Bound | Exhausted |
|---|---|---|
| one ABI decode with an array (an `OffchainLookup`'s URLs): output bytes | 4 MiB | the decode fails as malformed (`BUFFER_OVERRUN`, "decode budget exceeded"): the leg fails as for any lookup that won't decode (deviation `decode-budget`) |
| one decode: reads | 0003's 1024× ABI read cap, JSON depth 512, Micheline depth and node count | as above |
| one answer: its charge | 1 MiB | the answer is refused: its request fails as `too_large`, a provider failure that quarantines the endpoint; the session goes on |
| one session: its charge | 16 MiB | the session ends at once, its I/O cancelled (a request whose charge crosses is never sent; an answer that crosses is dropped): its callers get `resolution_failed: budget`, and nothing is cached (a result whose replies cross is taken back) |
| all sessions: their charges | 64 MiB | the session whose charge crosses it ends the same way; new sessions get `busy` until the total falls below 48 MiB |
| the writer: naming frames queued for the pipe | 8 MiB | further frames wait in the naming thread, and `shell.*` requests in their FIFO |
| caches | 500 entries and 8 MiB each | eviction (deviation `cache-bytes`) |
| Tezos discovery entries | one per configured endpoint | — |
| endpoint state (quarantine, discovery) for endpoints no longer configured | the 64 most recently retired | the oldest retired entries are dropped (deviation `endpoint-retention`); a re-added endpoint within that bound keeps its state |
| surviving prefetches | 32 | the oldest is cancelled |

**Lifetimes:** a session's charge is released when it ends, however it ends, but its replies stay counted in the total until they are written. The machine counts every reply it makes until the naming thread takes it. The naming thread then reports what waits in its share of the writer (8 MiB) and its own queue before every poll and every admission. Sessions so can't fill the room unwritten replies hold: with the total full, new sessions are `busy` and running ones end with `budget`, both small replies. Separately, past 16 MiB waiting, new lookups get `busy` at once.

The 4 MiB decode budget caps aliasing: an `OffchainLookup` whose URL array repeats one 64 KiB string 2,047 times decodes to about 128 MiB today. The core refuses it. Only an array can alias. Every other decode (an ABI result with one dynamic field, JSON, Micheline, base64, hex) reads its input once, so its output never exceeds its input, which the answer cap bounds.

**Work.**
- **I/O per session** is bounded by its structure:
  - anchor probes ≤ the endpoint count (≤ 64);
  - legs ≤ 9 per wave, two waves;
  - one gateway at a time per leg, ≤ 32 URLs per round, ≤ 10 rounds;
  - ≤ 3 Tezos endpoints, one rediscovery each;
  - one prefetch per wave.
- **Outgoing I/O:** at most 256 core → main requests are outstanding. More wait, first in, first out, in the core, and their bytes count against their session. Their deadlines keep running, and an expired one is never sent.
- **CPU:** each event's work is bounded by the decode budgets. The naming thread keeps it away from vault control.
- **Verifiers:** at most 8 operations each, counted until physical completion ([Verified operations](#verified-operations)).

## Deviations

Each deviation gets a boundary vector in the implementation PR, generated from the same harness with the reference patched in memory where the deviation has no natural trigger. Each patch is recorded in its vector. 0003's codec deviations (`name-length`, `json-depth`, and the core's JSON error text) still apply; its lone-surrogate deviations are gone, as strings now keep them (#95).

`name-length` applies to sessions on both of `fastNormalize`'s paths: a name over 1,024 bytes, trimmed or normalized, is refused with `name exceeds 1024 bytes` before any I/O. The ASCII path, which skips ENSIP-15, used to skip the check too, and a long name's calls then outgrew the frame and quarantined every endpoint (#74; `deviation-name-length`).

| ID | Today | The core | Failure and cache behavior |
|---|---|---|---|
| `overall-deadline` | no overall bound; a stalled Colibri worker can take minutes (a 60 s liveness check, 60 s more before abandonment, then one retry) | 120 s per resolution method | `deadline`; nothing cached |
| `admission` | unbounded callers and lookups | 32 sessions, 256 callers, 64 per session | `busy`; nothing retained |
| `abandoned-exchanges` | an exchange nobody waits for (a losing leg, a timed-out leg) runs on: it finishes, can retry after a 429, and its late settlement still clears or marks quarantine | cancelled when the core stops waiting, with no late requests or health changes | later lookups can see a different quarantine set; requests the reference made after the cancellation don't happen. Vectors: a slow losing leg across three lookups, and a leg timing out during a 429 back-off |
| `rpc-stall` | ethers holds every JSON-RPC request 10 ms (its batch stall) | sent at once | none; replay adds the 10 ms back |
| `request-size` | requests of any size are sent | a callback or gateway request over the frame (its payload strings plus 4 KiB) is never made | the next gateway, or the leg fails as `CCIP_GATEWAY_FAILED`; not cached |
| `response-caps` | none for JSON-RPC; 5 MiB Tezos; 4 MiB gateways | 720 KiB each | `too_large`: a provider failure, a failed endpoint, or the next gateway |
| `reply-size` | unbounded | 960 KiB | `resolution_failed: result too large`; not cached |
| `reply-shortening` | full `resolvedData` and `contentHash` | first + last 4,096 hex characters when longer | none in the renderer |
| `decode-budget` | unbounded | 4 MiB of output per ABI decode with an array | malformed, per the decode's caller |
| `cache-bytes` | 500 entries per cache | also 8 MiB per cache | eviction |
| `ccip-urls` | every URL in the lookup | the first 32 | the rest aren't tried |
| `ccip-gateway-tls` | a gateway's certificate is checked by Chromium's verifier, under the session's policy | a clearnet gateway's certificate is checked by Node's `https`, against Node's bundled roots and the roots its system API exposes, for the gateway's host name ([CCIP-Read](#ccip-read)) | a certificate that Chromium's own root store, Certificate Transparency or CRLSets would judge differently, or one that chains to a root only Chromium reads (on Linux, a root only in the NSS database), changes whether that gateway answers; a refusal moves on to the next gateway |
| `monotonic-time` | TTLs, quarantine and deadlines on `Date.now()` | the monotonic clock; Tezos expiry still compares wall time | none unless the wall clock jumps |
| `error-text` | ethers' full message, which embeds node text and request data | the class's short message, sanitized | same branches; [agreement](#errors-agreement-and-text) unchanged |
| `classification` | rules 3, 6 and 9 of [Classification](#classification), and text matched in ethers' composed messages, status digits included; a node message `String` can't convert rejects a forward leg (no vote, no provider marked) and makes a reverse leg vote `NO_CONTENTHASH` with its provider marked healthy | the core's rules; a status comes only from the answer's status, never from text: not from the node's own message, and the core composes no message; a node message `String` can't convert is a failure in either direction | a malformed answer quarantines; a revert never does; a message `String` can't convert never votes |
| `reduced-quorum-wave` | a wave with fewer endpoints than the configured M lowers its threshold to them, and its agreement is labelled `verified`: a second wave of one endpoint after the first all errored (`k: 1, m: 1, achieved: true`), two endpoints in a second wave under K = M = 3, or a first wave of three endpoints under K = M = 4 | `verified` only with the configured M of distinct agreeing endpoints, and at least 2; a smaller agreement is returned `unverified`, as a single source's answer is | a reduced wave's answer is never verified on its own, and it is cached as unverified (`deviation-reduced-quorum-wave`, `-singleton-not-found`, `-second-wave`, `-second-wave-not-found`, `-first-wave`, `-first-wave-not-found`) |
| `cross-wave-agreement` | after a first wave with one answer, a second wave runs only with M' endpoints left, and replaces the first only when it agrees on its own; otherwise the first wave's one answer stays `unverified` | any endpoint left gets the second wave. One that verifies on its own replaces the first, as in the reference; otherwise its answers join the first wave's at the anchor's block: the same answer from the configured M (at least 2) distinct endpoints across both waves is `verified`, and any different answer, in either wave, is a `conflict` of both, whose trust queries both waves ([Agreement across waves](#agreement-across-waves)) | a lone first-wave answer is verified by one more endpoint under M = 2; where the waves are joined, a disagreement fails closed as a conflict (cached 10 s) where the reference kept the unverified answer, and cancels the second wave's prefetch; no answer that is verified without it changes (`deviation-cross-wave-agreement`, `-conflict`, `-not-found-conflict`, `-not-found`, `-second-wave-errors`, `-below-m`, `-second-wave-of-two`, `-second-wave-split`, `-reduced-second-wave`, `-reduced-second-wave-disagrees`; unchanged: `quorum-second-wave-overrules-lone-answer`, `-minority`) |
| `null-block-hash` | a block whose hash is `null` (ethers' formatter accepts one, for pending blocks) is a hash vote like any other; when the chosen anchor's hash is `null`, the legs call at `latest`, where CCIP-Read takes ethers' built-in path | the hash fetch fails, as for a missing block | that endpoint is out of the hash vote and quarantined; the single-source anchor fails, so `direct` is unavailable |
| `evm-fallback` | an address off chain 1 is the chain's ENSIP-11 record alone; a name that sets only its Ethereum address is `NO_ADDRESS` there | the chain's record, then the default EVM record (ENSIP-19), then the Ethereum address; a success names the one it used (`record`) and carries the weakest trust of the reads it rests on ([Address on any EVM chain](#address-on-any-evm-chain)) | up to two more reads in the same session; a conflict, an error or no resolver stops at the read that met it, but a resolver without multicoin records is no record on the chain's and the default read |
| `evm-reverse` | a primary name off chain 1 is the chain's ENSIP-19 reverse alone, checked with the chain's coin type; a name set only on mainnet, or whose address is set only for coin type 60, shows nothing | the chain's reverse, then the default reverse, then the Ethereum reverse; a claim is shown only if the address lookup for the chain gives this address, and a success names its reverse (`record`) with the weakest trust of the reads it rests on ([Reverse on any EVM chain](#reverse-on-any-evm-chain)) | up to two more reverses and three forward reads in the same session; a claim that fails its check, a conflict or an error stops at the reverse that met it; `UNVERIFIED` is cached 60 s |
| `reverse-normalized` | an ENS primary name is shown as the reverse record returns it, normalized or not | only a name that is its own ENSIP-15 normalization; any other is `UNVERIFIED` with its claim and `unverifiedCause: "unnormalized"` | a lookalike primary name is never shown as the address's name |
| `node-failures` | node errors can agree into a verified not-found (`node-errors-agree`) | freedom-browser#656's rule, with #1543's code and patterns | until the reference pin includes it |
| `transport` | Node's HTTP stack | the session's network stack | `.onion` endpoints work under Tor, and a missing route fails closed (`refused`) |
| `rpc-redirects` | hops followed without checks | each hop checked against the endpoint policy and the onion gate | a refused hop is a provider failure |
| `tezos-redirects` | `fetch` follows redirects | refused | the endpoint fails for that lookup |
| `tezos-expiry` | V8's legacy `Date.parse` formats | RFC 3339 only | an unreadable expiry is ignored, as today's `NaN` |
| `verified-bounds` | no limit on concurrent adapter work | 8 operations per verifier | `{ failure: "unavailable" }`; the order continues |
| `verified-reply-size` | any size | a verified reply whose response wouldn't fit a frame (1 MiB) is `{ failure: "too_large" }` | a method error; the order continues |
| `memory-budgets` | unbounded | 16 MiB charged per session, 64 MiB in all, 1 MiB per answer (charges as in [Bounds](#bounds)), 8 MiB of queued frames | the session ends with `resolution_failed: budget`, or a new one gets `busy`; not cached. An answer over 1 MiB fails its own request as `too_large` instead |
| `rpc-endpoints` | every effective endpoint is in the pool | the first 64, in effective order | the rest are never tried; today's builtin pool is far smaller, so only a user adding more sees it |
| `endpoint-retention` | quarantine and discovery entries live for the process | 64 retired endpoints kept | an endpoint re-added after 64 others were retired has forgotten its quarantine |
| `socket-failures` | a socket reset is semantic; other socket errors count when their message matches | every socket-level failure is a provider failure | the endpoint is quarantined |
| `random-streams` | the 429 back-off and the shuffle draw from one `Math.random` | separate streams | later shuffles don't depend on earlier back-offs; vectors seed the back-off apart |
| `core-restart` | — (no separate process) | pending naming requests fail when the core restarts | `RESOLUTION_ERROR`; nothing cached |
| `prefetch-set` | unbounded | 32 surviving prefetches | the oldest is cancelled |
| `verified-failure-text` | a failed verified operation throws the adapter's own error | the core sees the failure class alone, and the method throws `verified call failed: <class>`; a label over 255 bytes is refused before any call, with ethers' message, which the core rebuilds | the same failure, with the class's text where the order ends on it (`deviation-verified-failure-text`: an odd-length revert Myotis proves, then a label over 255 bytes) |
| `verified-lookup` | through Myotis, ethers' built-in CCIP-Read runs a lookup: 10 calls in all, so 9 gateway rounds, and its own parser, which refuses an `OffchainLookup` whose callback selector has padding or that has one bad URL among good ones. Main's fetcher tries every URL and takes answers up to 4 MiB. A WNS or GNS call that Myotis proves reverted throws the adapter's error. A leg's loop throws `CCIP recursion limit exceeded` for whatever the tenth callback reverts with | one loop for Myotis and the legs: 10 rounds, and the revert of the tenth callback is read. Through Myotis, the legs' parser and bounds (`ccip-urls`, `request-size`, [Bounds](#bounds)). Such a call throws `execution reverted` | Myotis answers some lookups that fell through to the next method, and fails some with over 32 gateways or a very large gateway answer. Myotis proves the calls either way, so no answer is less verified. A failure's text shows only where the order ends on it (`fc-naming`'s `tests/myotis.rs`; no recorded lookup reaches any of it) |

## Replay

The Rust machine runs each scenario of `naming-replay.json`:
- **Inputs:** the recorded seed (through mulberry32), the world and the steps;
- **Clock:** a virtual millisecond clock starting at the recorded epoch;
- **Driver:** a test driver that plays main. It answers each request with the recorded `answer` of the reference exchange it matches: endpoint, method and params, at the matching start time. A request the reference never made fails the test.

**The driver reproduces three reference artifacts:**
- **The ethers stall:** it delays a JSON-RPC request's first send by 10 ms before matching it. Retries inside the exchange carry no stall.
- **The exchange loop:** one `shell.rpc` consumes the reference's exchanges for that request, redirects and 429 retries included.
- **Verified operations:** the driver plays main. The harness records each adapter operation (`resolveRecord`, `ethCall`, and in the pinned reference's runs `resolveCallViaColibri` and `resolveReverseViaColibri`) next to the raw exchanges it made. A record operation is one of the reference's, not of the core's, so the driver replaces it by the calls and gateway requests inside it, and expects each of those of the core, one after the other. A NameNFT call keeps the outcome the operation recorded (its block, a lifecycle failure), except for a revert, which the reference reported as `error`: the driver answers it as main does now, with the data the raw call recorded. No recorded scenario has a Colibri operation since [main's #1076](#mains-1076-colibri-answers-no-name).
- **Configuration:** the driver plays main's `resolutionPolicy`: the order it gives the core is the world's known methods once each, or the legacy order from `primary` when none is left, as main computes it.
- **Order:** answers are delivered in the reference's timer order, using the executor's external events.

**Compared exactly:**
- every result, with key order and present-`undefined` keys;
- every settlement time;
- every I/O request: endpoint, method, params, start time, and the time it was answered, cancelled or left open.

**Vectors the implementation adds:**
- a redirect followed by a 429 (the retry goes to the redirect target), and concurrent 429s, shuffles and cancellations under deviation `random-streams`;
- reverse error outcomes that differ only in callback data (they conflict), legacy envelopes that differ only in `info.error.data` (they agree), and invalid gateway URLs at different indexes;
- one boundary vector per deviation;
- the scenarios a [reference patch](#reference-patches) changes, and the ports of main's tests for it.

Main's own behavior (pipe overtakes, crashes, per-caller allowances, `FetchRequest` over the session stack) is tested in the daemon and the browser, since the reference has no such seam.

**Compared by rule:**
- **Deviations:** the fields a deviation covers are compared under its rule.
- **Abandoned exchanges:** the end times and rejection records of exchanges the core cancelled are excluded. So are the reference's requests that belong to an exchange the core had already cancelled, such as a 429 retry after a leg's deadline. A scenario where such an exchange would change later quarantine is an `abandoned-exchanges` vector with expected values of its own.
- **Prefetch:** start and the machine's cancellation are compared. End times are main's (the 10 s timer) and are not compared.

## Reference patches

A rule freedom-browser's main took after the pinned commit is applied to the pinned resolver in memory, so that a scenario records main's behaviour without moving the pin (design 0005 does the same, Replay). Unlike a deviation's, the core agrees with main. A patched scenario names the patch in `patches` and no `deviation`; it records the patch (its edits) and the pinned reference's results (`unpatched`), and generation fails unless the patch changes its results or its I/O on its own. When main's change merges, the citation moves to main's commit; no vector needs to change unless the code does.

### Main's #1076: Colibri answers no name

**The bug** (freedom-browser #1076, found by the Codex review of freedom-browser #1048 and #1049, round 4). In privacy mode (`privacy_mode: "basic"`, which Freedom always sets), Colibri 3.0.3 runs a lookup's Universal Resolver or NameNFT `eth_call` locally, on contract code it fetches from one of its built-in public `eth_rpc` servers and never compares with the proven code hash (`call_ctx.c`'s `call_account_get_code`, `eth_account.c`). A call that reads no storage fetches no proof and is accepted (`verify_call.c`'s `verify_call_result_and_finish`). So one of those servers could return any address, name or revert, and the reference labelled it `verified` with `method: colibri` and a sync-committee proof. Send-to-name used the address as the recipient, with the verified checkmark. It is the naming side of freedom-browser #1060 ("calls without proofs"), which design 0005's router fixes for chain data (freedom-core #279).

**The rule** (reference patch `no-colibri-names`; freedom-browser main's fix: #1082, head `0da2215b`):
- **Colibri leaves the known methods:** `resolutionPolicy` keeps `myotis`, `quorum` and `direct`, so an order that names Colibri skips it, and the next method answers with its own label.
- **A legacy Colibri primary,** and an order that names no other method, take Myotis and then the quorum.
- **`resolveWithMethod` and `resolveEnsReverseWithMethod`** lose their Colibri branches. Main deletes the Colibri paths they called; the patch leaves them, unreachable.
- **The core:** `VerifiedOp` has no Colibri operation, `with_method` and `ens_reverse_with` treat `colibri` as unavailable, and no result carries Colibri trust. Main refuses `{ colibri: … }` operations (integration's `naming-verified.js`, freedom-browser #1083), so an older core gets no answer to label either.

**The vectors** (`generate.js generate`, nothing hand-edited; `NO_COLIBRI_NAMES_SCENARIOS` lists them, and generation fails if one is missing):
- **Six scenarios change and are recorded patched,** each with the pinned reference's Colibri results as `unpatched`: `colibri-verified`, `-resolver-not-found`, `-label-over-255-bytes`, `-unavailable-falls-to-quorum`, `-ccip` and `-concurrent`. The quorum answers in Colibri's place, or, for an order of Colibri alone, Myotis (off in these worlds) and then the quorum. A discovery run over every other ENS scenario found no other change.
- **`deviation-reverse-normalized-colibri`** takes both patches: the quorum answers its reverse, and the rule holds there.
- **Seven `no-colibri-names-*` scenarios** port main's "Colibri answers no name lookup (#1076)" tests, with Colibri scripted to forge, as there: the legacy default (a Colibri primary, no order), send-to-name with Colibri first, a primary name with Colibri alone, a `.wei` address in the shipped order, a WNS primary name and its forward check, Direct after Colibri (unverified), and Colibri alone with Myotis ready (Myotis answers).
- **`verified-failure-text`** was pinned through Colibri's operations. Its vector now drives Myotis: an odd-length revert is `invalid_argument` with the core's class text, and a label over 255 bytes is the rebuilt refusal. `deviation-verified-failure-text-namenft` and `-order` are gone: they needed a Colibri operation, and Myotis' NameNFT calls return a failure as a status, which the patch doesn't model.

**What comes next:** Colibri can serve names again only once a release binds the code it runs, and the whole call, to authenticated state. Design 0014's Colibri service lists `eth_call` operations for the future service; it needs the matching amendment, so that it serves no naming call either.

## Traceability

Every item of 0003's [What design 0004 must satisfy](0003-naming.md#what-design-0004-must-satisfy):

| 0003 requirement | Here | Vectors |
|---|---|---|
| Result, trust and error schemas with key presence; present `undefined`; TTLs and non-cacheable cases | [Replies](#replies), [Caches and TTLs](#caches-and-ttls), [Tezos](#the-tezos-machine) | every scenario; `cache-boundary-*`, `tezos-no-record`, `tezos-no-website-no-ttl` |
| Frames, queued I/O and drain, decoding budgets, aggregate bounds, vault responsiveness, answer caps | [Admission](#admission), [Bounds](#bounds) | `request-size`, `response-caps`, `reply-size`, `decode-budget` (implementation PR) |
| Anchor: all endpoints, ≥ 3 heads, upper median, hash plurality, single-source fallback, throwing on a split | [The anchor](#the-anchor) | `quorum-agree`, `quorum-slow-endpoint-head`, `anchor-hash-split`, `anchor-finalized` |
| Quarantine: 60 s doubling while an entry lasts, reset on success or expiry; gateway failures don't quarantine | [Pool and quarantine](#pool-and-quarantine), [Legs](#legs-waves-and-agreement) | `quarantine-*`, `ccip-slow-gateway-then-another-name`, `ccip-all-gateways-fail` |
| Second wave, K/M clamps, `direct`, provisional rules, WNS/GNS fallback, chain rules | [Legs](#legs-waves-and-agreement), [Agreement across waves](#agreement-across-waves), [Method order](#method-order), [Content, address and reverse](#content-address-and-reverse) | `direct-*`, `prefer-verified-holds-unverified`, `reverse-*`, `wns-*`, `gns-content`, `deviation-cross-wave-agreement-*`, `deviation-evm-fallback-*`, `deviation-evm-reverse-*` |
| Tezos quorum, discovery isolation and caches, expiry | [The Tezos machine](#the-tezos-machine) | `tezos-*` |
| Deadlines: per leg around gateways and callbacks; single source shares one; NameNFT without CCIP | [Legs](#legs-waves-and-agreement), [Single source](#single-source-and-direct), [CCIP-Read](#ccip-read) | `ccip-*`, `direct-*` |
| Security: sender check, callback binding, verified provenance, redacted diagnostics, verifier ownership | [CCIP-Read](#ccip-read), [Verified operations](#verified-operations), [Errors](#errors-agreement-and-text), [Transport errors](#transport-errors) | `ccip-*`, `myotis-ccip` |
| Generations on replies and I/O, retiring dedup entries, three attempts, per-event invalidation | [Generations](#generations), [Configuration](#configuration), [Sessions](#sessions) | `myotis-ready-mid-flight`, `lifecycle-flapping`, `settings-invalidation` |
| Sessions: dedup key, subscriber cancellation, late answers, terminal cancellation, timers without messages, prefetch | [Admission](#admission), [Sessions](#sessions), [Prefetch](#prefetch) | `dedup-concurrent` |
| The full deviation inventory | [Deviations](#deviations) | per deviation (implementation PR) |

## Implementation steps

These refine 0003's step 4:
1. **`fc-naming::session`:** the ENS and Tezos machines, the replay driver and the replay tests. No daemon yet.
   - **Shape:** the machine is `async` Rust driven by a small in-crate executor, with no runtime, threads or `unsafe`. The reference's `Promise.allSettled`, `race` and timeouts map one to one.
   - **Order:** timers fire in (time, creation) order with a poll after each, as JavaScript runs microtasks between callbacks.
   - **I/O:** a request is an effect the driver answers. Dropping one cancels it.
2. **`freedom-cored`:** the `naming.*` methods, the `shell.*` requests, admission, the naming thread and the budgets. Measure cached subresource fan-out under concurrent vault work (0003 decision 4) before committing to core-owned caches.
   - **Measured** (`cached_fanout_under_vault_work`, a release build on a 4-core dev server, 2026-10-12): a page's worth of cache hits, 50 sent at once and repeated 20 times, replies in 1.6 ms median and 3.0 ms p99. With 16 password checks' KDFs in flight (2.9 s of vault work, run one at a time) it is 3.3 ms median and 5.1 ms p99. The naming thread doesn't wait on vault work, so the core keeps the cache.
3. **freedom-browser:** main's executors, the verified operations around today's adapters, and the result mapping. The resolvers become drivers (0003 step 5).

## Open questions

1. **The overall deadline.** Is 120 s right? The worst case today, a reverse lookup with every method failing slowly, is several minutes. Typical lookups take under 1 s.
2. **Shortening versus refusing.** Should an oversized `resolvedData` shorten as above, or make the reply a `RESOLUTION_ERROR`? Shortening keeps today's interstitial.
3. **0003's open questions** (trust semantics, EIP-3668's 4xx rule) remain open. Nothing here depends on them.
4. ~~**Resolvers without `addr(bytes32,uint256)`.**~~ Decided 2026-12-06: on the chain's and the default read, the Universal Resolver's revert for a resolver without the multicoin profile is no record, and the lookup moves on to the Ethereum address ([Address on any EVM chain](#address-on-any-evm-chain)). Other reverts, conflicts and bad records still stop it.
