# 0005: Chain data in the core

**Status:** proposed. Builds on [0001](0001-freedom-cored.md) (process, framing, deadlines), [0002](0002-signing.md) (signing) and [0004](0004-naming-sessions.md) (sessions, `shell.*` requests, verified operations, endpoint references, budgets). It is roadmap item 3.4: freedom-browser's chain-data router moves into the core.

**The reference** is `src/main/networks/chain-data-router.js` at freedom-browser `fb540328`, with the Ant bridge's router options (`swarm/ant-chain-bridge.js`).
- **Five later rules** are ported without moving the pin:
  - from main `94b0af4e`: #752's Colibri ordering for transaction lookups and its verifier-fault backoff ([Colibri](#colibri)), and #749's fee headroom ([Fee quotes](#fee-quotes));
  - from freedom-browser #1048, at `a515f9a7` and then as it merged: Colibri serves no answer it can't prove (#1046), no call, which it runs on code it doesn't check, nor a read it doesn't tie to the requested block or transaction (#1060; [Colibri](#colibri));
  - from main `b0cd6012`: #1148's log scans for the bundled Ant node, without Blockscout's log index, which the pinned router asks ([Logs](#logs));
  - from main `e9c5c397`: #1650's result cap for those scans, and the truncation check that reads an answer too large as earlier logs ([Logs](#logs); [Main's #1650](#mains-1650)).

  Their vectors run the pinned router with those rules patched in, as the reference patches `tx-lookups`, `fee-headroom`, `colibri-unproven`, `colibri-bound` and `direct-scans` ([Replay](#replay)). #1650's has no patch yet: no scenario answers near its 4 MiB, and the core's tests hold it ([Main's #1650](#mains-1650)).
- **Ground truth** will be a replay harness, `vectors/chain-replay.json`, built like 0004's: it runs the pinned router through scripted worlds and records every exchange, verifier operation, timing, result and error. Its scenario IDs are cited below where a rule depends on them.
- **Conflicts:** where this document and a vector disagree, the vector wins and the document has a bug.

## Summary

A chain read, a fee quote or a broadcast becomes a **request** in `freedom-cored`, run by a sans-I/O machine in a new crate, `fc-chain`, on its own thread (the *chain thread*). It reuses 0004's session machinery:
- **main → core:** `chain.request`, `chain.fee_quote` and `chain.broadcast` replace the router's three entry points. `chain.fee_reference` is new: the evidence for main's fee check ([Plausibility](#plausibility-decided-92)).
- **core → main:** the request asks main for each I/O it needs:
  - `shell.rpc`: one JSON-RPC exchange with an endpoint, the same executor naming uses;
  - `shell.verified`: a whole Myotis or Colibri operation through today's adapters.
- **The core decides everything else:** the source order, deadlines, quorum agreement, the hand-off to Direct, log-range learning, the truncation check, fee quotes, broadcast outcomes and trust labels.

Main keeps:
- the wallet IPC surface, the `web3:` handler and the Ant bridge's localhost server, which become drivers;
- endpoint references, mapped to URLs as in 0004;
- HTTP through the Electron session's network stack;
- the verifiers' adapters, unchanged.

Unlike naming, chain data passes **node errors** through to dApps, and its answers **outgrow 0001's 1 MiB frame**. [Frames](#frames) and [Errors](#errors-and-text) settle both.

## Goals and non-goals

**Goals**
- **Parity** with the pinned router, observable through the replay vectors: the requests made, to which endpoint, in which order and at what time; cancellations; results with key order; errors with code, message and data.
- **Every deviation** is listed in [Deviations](#deviations) with its behavior and a boundary vector.
- **Bounded resources:** requests, answers, replies, retained state and time all have bounds, with a defined result when exhausted. Today none exist beyond the verifiers' slots.
- **The core is never given an endpoint URL** (0004's [Secrets](0004-naming-sessions.md#secrets)).
- **No double payments from the wallet's own sends:** the wallet never signs one intent at two nonces, so no broadcast reply, receipt or provider can make it pay twice ([Retrying an intent](#retrying-an-intent) sets the scope).

**Non-goals**
- **Pinning chain reads to a block**, and new trust semantics. Today's router reads at the caller's tag and calls m equal answers `verified`; the core keeps that for m of at least 2, and m distinct endpoints (deviations `singleton-quorum` and `endpoint-dedup`). Changing either further is roadmap 3.1's decision, not this design's.
- **Nonce management** stays in main. Main's wallet gains durable intent records and one rule: an intent keeps its nonce for good ([Retrying an intent](#retrying-an-intent)). The core keeps no nonce state.
- **Paths that bypass the router today:** provider-manager's Safe reads and `wallet:test-provider`. Absorbing them is a follow-up; `wallet:proxy-rpc` has no callers and should be deleted.
- **The verifiers' own networking** (roadmap 3.3), as in 0004.

**Mobile** is no longer one of them: an app that runs the core as a library sends and answers the messages this document gives main, and needs no machine of its own.

## The protocol

### Methods main calls

All accept caller kinds `chrome` and `shell`.

| Method | Params | Result | Replaces |
|---|---|---|---|
| `chain.configure` | a [snapshot](#configuration) for every configured chain | `{ generations }` | the router's registry reads |
| `chain.availability` | `{ chain_id, ready }` for each Myotis chain | `{}` | the router's live `myotis.isReady()` samples |
| `chain.request` | `{ chain_id, method, params, include_trust, origin?, background, profile, exclude_sources?, deadline_ms }` | `{ result, source, verified, trust? }` | `request()` |
| `chain.fee_quote` | `{ chain_id, deadline_ms }` | today's quote shape; Direct's adds `answered` (deviation `fee-combination`) | `getFeeQuote()` |
| `chain.fee_reference` | `{ chain_id, deadline_ms }` | `{ header, lowest_priority, quote, generation }` | nothing: new, the evidence for main's fee check ([A](#a-the-check-at-confirmation)) |
| `chain.broadcast` | `{ chain_id, raw, exclude_sources?, deadline_ms }` | `{ hash, source, outcome }` | `broadcastRawTransaction()` |

- **`params`** is the caller's JSON as main serializes it. The core parses it keeping JavaScript's property order, which [normalization](#normalization) depends on.
- **`origin`** is the router's routing context: the dApp's permission key or the `web3:` page's. It makes the read *interactive*. The core keeps it only in memory, for the [adaptive bypass](#adaptive-bypass), and never logs it.
- **`profile`** is `default` or `ant_scan`. Callers can't pass functions over the pipe, so the Ant bridge's options (`rankError`, `rangeCapOf`, the exclusions, the widened quorum and Direct budgets) become one named profile, ported with vectors ([Logs](#logs)).
- **`background`** is the Ant bridge's flag: never queue for Myotis.
- **`exclude_sources`** is the router's `excludeSources`: sources this read must not ask, each one the router knows (`myotis`, `colibri`, `quorum`, `direct`) and named at most once. Anything else makes the request invalid. Absent is none. It adds to the profile's own exclusions. An order it empties fails with the [no-source text](#methods-and-sources), which names the dropped sources in read order. Main's wallet uses it as the reference does (freedom-browser #749): payment history's sweep reads receipts without Colibri, and its dropped check re-reads a receipt from the one source that answered the nonce. **Negotiated:** `core.hello`'s capabilities gain `exclude_sources`, and main sends the field only to a core that offers it, since an older core refuses a request with a field it doesn't know. To an older core the read goes without it, in its profile's order, as main's reads did before.
  - **`chain.broadcast`'s** names broadcasters (`myotis`, `direct`) the bytes must not go through, by the same rules; with none left, the broadcast ends `not_sent`. It is for sending the same bytes again. Myotis answers with the hash once a single peer took them, and learns nothing of what became of them there, so a transaction that isn't mined goes out again past it, to nodes that say when they refuse one. A new addition, no deviation: without the field a broadcast is as before. **Negotiated** as `broadcast_exclude_sources`.
- **`deadline_ms`** is what is left of the caller's overall deadline when main sends the request, as naming's driver does; at most 120 s ([Deadlines](#deadlines)).
- **Cancellation** is 0001's `cancel`, which replaces the router's `AbortSignal` ([Cancellation](#cancellation)).
- **`isReadMethod`** stays in main: it is a constant table, mirrored with a vector.
- **`chain.html`** ([0006](0006-dweb-transports.md#chainhtml-43)), the `web3:` handler's `html()` read, is a request on this machine too: a read with its admission, generation, deadline, cancel and budget, whose document the core decodes and charges to the request.

### Requests the core makes

| Method | Params | Main does | Reply |
|---|---|---|---|
| `shell.rpc` | `{ endpoint, body, policy: "plain", max_bytes, generation, deadline_ms }` | one exchange through the session's stack | `{ status, body }`, `{ not_sent }` or a transport failure |
| `shell.verified` | a [verified operation](#verified-operations) | today's adapter, whole | the operation's outcome |

- **`shell.rpc`** is naming's executor, with two parameters added:
  - **`policy: "plain"`**: no 429 back-off and no repeated attempts, as today's router does; naming keeps ethers' loop.
  - **`max_bytes`**: the answer cap the core accepts, 18 MiB for chain data ([Transport](#transport)); naming stays at 720 KiB.
  - Redirects follow naming's rule: each hop is checked against the endpoint policy and the onion gate, and the method and body are kept (deviation `rpc-redirects`).
- **`not_sent`** is main's reply when it performed nothing: a stale generation, a cancel before the exchange started, or an endpoint refused before connecting. It proves that no byte of the request left main, which [broadcasts](#broadcast) rely on. Any other failure may have followed a send.
- **The body** is today's `JSON.stringify({ jsonrpc: '2.0', id, method, params })`, with `id` a per-request counter (deviation `rpc-id`).
- **Fixed-width numbers.** The core makes a request's frame before the request takes its slot at main ([Deadlines](#deadlines)). Its message `id` and its `deadline_ms` are then written into that frame as 20 characters each: spaces, then the digits (`"deadline_ms":                4850`). JSON allows whitespace before a value, so `JSON.parse` reads them as it reads any number.

### Frames

Chain-data answers routinely exceed 0001's 1 MiB frame: full-history `eth_getLogs` scans, blocks with their transactions, and `html()` documents of up to 8 MiB, which are 16 MiB as hex.

- **Only responses fragment.** Requests stay within one frame. A chain request over 1 MiB, such as an `eth_call` with more than about 500 KiB of call data, fails with `too_large` (deviation `request-size`). Request IDs so keep their write order, and a `cancel` always finds its request. Responses are matched to pending requests in whatever order they arrive.
- **Frame kinds:**
  - `0x12`, **begin**: a header `{ "id": <the request's ID>, "bytes": <the response's total size> }`;
  - `0x10`, a **fragment** of the response's bytes;
  - `0x11`, its **last** fragment;
  - `0x13`, **credit**, empty: the receiver returns the sender's right to begin another fragmented response.

  Kind `0x01` always carries one whole message. Kinds `0x02`–`0x0F` stay reserved for Phase 4's streams.
- **Bulk credit.** Each side holds one credit for the other direction, granted by the handshake.
  - A sender begins a fragmented response only while it holds the credit, and beginning spends it.
  - The receiver returns the credit with a `0x13` frame once the completed response has been handed to its consumer: the pending request's caller in main, the chain thread in the core.
  - A sender waiting for credit keeps sending whole messages, control messages first (0001's reserved capacity). The `0x13` frame is itself a control message.
- **Decoding:**
  - **A begin frame** must name a pending request (otherwise it is an unsolicited response) and a size within the message cap. The receiver reserves that many bytes outside its queued-frame credit. Fragments append; the last fragment completes the response, which must be exactly `bytes` long and is decoded as a `0x01` payload is.
  - **One response in reassembly per direction,** which the credit guarantees. Kind `0x01` frames between fragments are whole messages of their own, decoded at once. The reader never waits on a fragment, because room is already reserved for every byte the credit allows.
  - **Protocol errors** (0001: the receiver logs and closes): a begin while the sender holds no credit, an unknown ID, a size over the cap, an empty fragment, a fragment or last frame with no response in reassembly, and a length mismatch.
  - **EOF** in reassembly is EOF; the partial response is discarded.
  - **A `cancel`** for a request whose response has begun changes nothing: the response completes and the request ends with it, as 0001's races between cancels and responses already allow.
- **Sending:** a side fragments a response only when it exceeds 1 MiB, and only for a peer that offered fragments. Once begun, a response is written to its end; there is no abort.
- **The message cap** is 32 MiB of serialized message. The largest message is a `shell.rpc` reply carrying an 18 MiB answer as base64, about 24 MiB. A response over the cap is never begun: the sender replaces it with a `too_large` failure.
- **Consumers never block on the writer.** The chain thread takes every message as it arrives, whatever the writer's state.
  - When the chain thread's writer allowance is full, its replies wait in its own queue. They count in the chain memory total until written (0004's rule), and new requests are `busy` while that total is full.
  - So writer backpressure can't stop the core from reading, and credit always comes back.
- **The core's writer:** the chain thread has its own allowance of one message cap, apart from the vault loop's and naming's. A fragmented reply is charged at its whole size and released as its fragments are written.
- **Main's side** follows the same rules, and bounds what its executors hold with [its own pool](#mains-pool).
- **Negotiated** in the handshake. `core.hello`'s capabilities gain `fragments`, and main's hello params gain `frames: ["fragment"]`. A side sends fragments only to a peer that offered them. Main and the core ship together, so neither falls back.
- **Not streams.** Phase 4's streams (0001) remain separate: stream IDs, credit and protocol version 2. A fragmented response carries one whole message and is parsed only when complete.

### Main's pool

Main holds what its executors produce until it is written: bodies being read, verifier results, and serialized replies waiting for credit or for the writer. One **chain I/O pool** of 192 MiB bounds them:
- **Charges:** an exchange charges its body as it reads it, and its serialized reply from serialization until written; the body is released once serialized. A verifier operation charges its result the same way.
- **Exhausted:** an exchange ends with the transport failure `busy`. That is a source failure; for a broadcast it is an ambiguous attempt. A verifier reply becomes `{ failure: "busy" }`.
- **What is exempt** is defined by size, not by writer priority. 0001 counts every response as a control message for the writer's reserved capacity; that orders writing and exempts no storage.
  - **Charged:** every response of 64 KiB or more, fragmented or not, from serialization until it is written or dropped.
  - **Exempt:** replies under 64 KiB, which main's limit of 256 outstanding requests (0004) bounds at 16 MiB, and a closed set of control frames, each bounded on its own: `cancel` (one per outstanding request), the `0x13` credit (one per direction) and `core.shutdown`.
  - **A test** stalls the bulk credit until the pool is full, and still sees credit, cancels and small failure replies written.
- **Credit on discard:** a response that arrives for a cancelled or abandoned request is consumed and dropped, and its credit returns as for a delivered one.

### Verified operations

Myotis and Colibri keep running in main through today's adapters, one whole operation per request (0004's rule). The operations the router needs:

| Operation | Main runs | Reply |
|---|---|---|
| `{ myotis: "account", chain_id, address }` | `myotisManager.getAccount` | a [Myotis read outcome](#myotis-read-outcomes) |
| `{ myotis: "code", chain_id, address }` | `getCode` | likewise |
| `{ myotis: "storage", chain_id, address, slot }` | `getStorageAt` | likewise |
| `{ myotis: "call_tx", chain_id, tx }` | `ethCallTx` at `latest` | likewise |
| `{ myotis: "estimate_tx", chain_id, tx }` | `estimateGas` at `latest` | likewise |
| `{ myotis: "fee", chain_id }` | `feeEstimate` | likewise |
| `{ myotis: "broadcast", chain_id, raw }` | `sendRawTransaction` | `{ hash }`, `{ rejected: { reason } }`, `{ rejected: { reason, code: -32602 } }`, `{ uncertain }`, `{ not_sent }` or `{ failure: class }` |
| `{ colibri: "request", chain_id, method, params, deadline_ms }` | `requestViaColibri` | `{ result }`, `{ undefined_keys: ["result"] }`, `{ revert: { data } }`, `{ revert: { data }, capacity: true }` or `{ failure: class }`; a revert or a failure with `fault: true` beside it when it was a verifier fault |

Each operation's params also carry its chain's `generation` and **`serves`** (freedom-core #285): `[<ID>]`, the ID main gave the chain request that made it. The chain thread never sends an operation once its request has ended (its queued I/O retires, 57-M2), so that request is still pending at main when the operation arrives. Main reads it as 0004 says ([Verified operations](0004-naming-sessions.md#verified-operations)): to run a Colibri read in the private session of a private window's request, exactly. It needs no negotiation, since main's executors read only the members they know.

#### Myotis read outcomes

- **`{ payload, block_before, block_after }`:** the adapter's JSON with 0004's snake_case keys, and `optimistic_block_number` before and after. The core runs `assertMyotisAnswer`'s classification on it: revert, refusal, infeasible, capability refusal, unavailable.
- **`{ failure: class }`:** chain data's own closed set of classes, which carry no text. Naming's set (0004) is unchanged. The classes:
  - `not_running` and `not_ready`: `runningInstance`'s two errors;
  - `state_changed`: `verifiedRequest`'s `MYOTIS_UNAVAILABLE`;
  - `queue_full`, `queue_deadline` and `caller_deadline`: myotis-process's rejections of a read:
    - `Myotis request queue is full`;
    - `Myotis queue deadline exceeded`: still queued at the read's 10 s deadline;
    - `Myotis caller deadline exceeded`: dispatched, and still running at that deadline;
  - `too_large` and `busy` ([Main's pool](#mains-pool));
  - `error`: any other throw.

  The core rebuilds the adapter's own errors with their fixed texts, using the chain's display name from configuration: `not_running`, `not_ready`, `state_changed`, `queue_full`, `queue_deadline` and `caller_deadline`. So they can become the last error as today. The last four carry the code `MYOTIS_UNAVAILABLE`, as today (`boundary-myotis-state-changed-last-error`, `boundary-myotis-queue-full-last-error`, `boundary-myotis-queue-deadline-last-error`, `boundary-myotis-caller-deadline-last-error`). Any other throw keeps neither its text nor its code (deviation `adapter-error-text`). That includes the child's other `MYOTIS_UNAVAILABLE` rejections: `Myotis is unavailable`, `Myotis request exceeds size limit`, `Myotis native operation failed`, `Myotis stopped` and `Myotis child exited`.

#### The rest

- **Broadcast classes** are exactly myotis-process's:
  - `not_sent`: queued and expired, or the client wasn't running;
  - `uncertain`: dispatched, then a deadline, an exit or a stop.
- **A broadcast's `{ failure: class }`:** main may also answer a broadcast with a class of the chain set, so that a failure that sent nothing keeps today's text:
  - `not_running`, `not_ready`, `queue_full` and `queue_deadline` count as **not sent**, and the core rebuilds their texts and codes as for a read, so the last error is today's (`boundary-broadcast-myotis-not-running-last-error`: `Gnosis Myotis client is not running`; `boundary-broadcast-myotis-not-sent-then-direct` falls to Direct);
  - every other class is **ambiguous**: the client may have dispatched the transaction.
- **A broadcast's `{ rejected }`** is one of the adapter's two definite refusals. Neither sent anything, and either ends the attempt loop, as the router's `myotisRefusal` check does. The core rebuilds the adapter's error: the reason, then its code and marker.
  - **`{ rejected: { reason } }`:** the client judged the transaction unpayable or its nonce used, on verified state (Myotis ABI 36). Code `-32000`, `myotisRefusal: "rejected"`.
  - **`{ rejected: { reason, code: -32602 } }`:** bytes that are no transaction Myotis relays (ABI 44), never gossiped. Code `-32602`, `myotisRefusal: "invalid-params"` (`boundary-broadcast-myotis-invalid-params`).
  - **Typed and bounded:** `code` is present only when it is `-32602`; any other value, `-32000` included, is a malformed reply. Nothing else of the adapter's error crosses. The reason is the adapter's own bounded text (`boundedReason`: trimmed, whitespace runs collapsed, at most 300 UTF-16 units).
  - **Negotiated:** `core.hello`'s capabilities gain `myotis_refusal_codes`, and main sends `code` only to a core that offers it. To an older core it sends `{ rejected: { reason } }` for both refusals: the broadcast still ends `rejected` with nothing else asked, but with code `-32000` and `myotisRefusal: "rejected"`.
- **Colibri's outcomes:**
  - **`{ result }`:** the verified result, as JSON.
  - **`{ undefined_keys: ["result"] }`:** the adapter resolved `undefined`, which JSON can't carry, so main sends this instead of a result. It has exactly that one member, and the array is exactly `["result"]`. The read succeeds with an own `result` of `undefined`, `source: "colibri"` and `verified: true`, as the router returns it today. Its reply omits `result` and lists it in `undefined_keys` ([Replies](#replies); `boundary-colibri-undefined-result`).
  - **`{ revert: { data } }`:** the worker's error carried code 3 and hex `data`, a revert the prover verified. The core rebuilds it as `execution reverted`, with code 3 and that data.
  - **`{ revert: { data }, capacity: true }`:** such a revert whose error is also a [capacity failure](#adaptive-bypass), as `capacity` below says. `capacity` is present only when it is `true`.
    - **The router does both:** it rejects with the revert, and `recordAdaptiveFailure` blocks the app's Colibri route for the process's life.
    - **The core does both:** it rebuilds the revert as above and marks the error a capacity failure for the adaptive bypass. With only Colibri configured, two identical reads from one origin make one adapter call; the second is `temporarily bypassed for this app workload` (`boundary-colibri-revert-capacity`, which since main's #1046 asks a balance: Colibri serves no call, so a revert from it is a shape the core still handles, not one a call produces).
    - **The revert's text** is `execution reverted`, where the router rethrows the adapter's own error with its text (deviation `adapter-error-text`).
  - **`{ failure: class }`:** everything else, from the chain set above, plus Colibri's own `capacity`. Its text isn't forwarded whether or not it had a code (deviation `adapter-error-text`): main can't tell a node's error from the SDK's own.
  - **`capacity`** is the one bit of that text the [adaptive bypass](#adaptive-bypass) needs. Main sets it where the router's `isCapacityFailure(error)` holds for the adapter's error: its own `failureKind` is `capacity`, or the pattern `/out of gas|execution (?:gas|resource) limit|exceeds? (?:the )?(?:gas|execution) limit/i` matches `safeErrorMessage(error)`, the text after hex runs of 128 digits or more are elided, whitespace runs collapse to one space and the result is cut at 500 UTF-16 units (`fc_chain::safe_error_message`). The raw message is never matched: `out  of gas` is a capacity failure, and a phrase past the 500th unit is not. As today, it blocks the app's Colibri route for the core process's life (`router-colibri-capacity-demotion`, `boundary-adaptive-capacity-survives-success`, `boundary-adaptive-route-target-case`, `boundary-adaptive-capacity-whitespace`, `boundary-adaptive-capacity-past-500-units`, `boundary-adaptive-capacity-hex-elided`, `boundary-adaptive-capacity-failure-kind`).
  - **`fault: true`** is the one more bit the [verifier-fault backoff](#colibri) needs, beside a `failure` or a `revert` (with `capacity` too, when both hold). It is present only when it is `true`. Main sets it where main's `isColibriFault(error)` (`94b0af4e`) holds for the adapter's error:
    - the worker host didn't mark the error `colibriBystander`, which it does for a request that failed only because another one trapped or overran on its worker;
    - and the error's `name` is `RuntimeError`, or `/memory access out of bounds|(?:^|: )unreachable(?: executed)?$|retired after a trap|Colibri worker replaced/i` matches `String(error.message || '')`. Unlike `capacity`, the raw message is matched, not its `safeErrorMessage`.
    - **Negotiated:** `core.hello`'s capabilities gain `colibri_faults`, and main sends `fault` only to a core that offers it. An older core has no backoff, so it gets the reply without the bit.
- **Admission:** the router's slots stay as the core's admission rules, held until main's terminal reply. Myotis has 1 in flight and 16 waiting per chain, and background callers take only an idle slot. Colibri has 8 in flight, 2 per route. A request that ends while it waits for a Myotis slot, or after it was granted one but before its operation went out (a cancel, a configuration change, its deadline, its budget), leaves the queue or passes the slot on at once; only a dispatched operation holds it until main's reply.
- **Physical completion:** main replies only when the adapter's promise settles, never early. Main's per-verifier bound (0004: 8 operations) is shared by naming and chain data.
- **Reply size:** as 0004, main serializes each reply first; one over the message cap is `{ failure: "too_large" }`.

### Replies

- **A result** is `{ result, source, verified, trust? }`, keys in today's order.
  - **`result`** is embedded as **raw JSON**: the core writes the answer's validated `result` text into the reply as is, not as a JSON string. It is never escaped twice, and main's `JSON.parse` of the message yields the value, as today's `response.json()` did.
  - **`undefined`:** a body without `result`, or Colibri's `{ undefined_keys: ["result"] }`, answers `undefined`, which JSON can't carry. The reply then omits `result` and lists it in `undefined_keys` (0004's mechanism). Main restores an own `result` property, first in key order, whose value is `undefined`.
  - **`source`** stays on every result, so `chain-data-activity`'s watchdog records still work.
  - **Size:** the core measures the whole serialized reply. One over the message cap fails the request with `too_large`.
- **Every result and error** of `chain.request`, `chain.fee_quote` and `chain.fee_reference` carries `generation`: the chain's generation it was computed under ([Generations](#generations)).
- **Endpoint references** in `trust` (`agreed`, `dissented`, `queried`, `prover`) are substituted by main with the host, as 0004 does. One difference: the router's `endpointHost` gives `''` for a URL that doesn't parse, where naming keeps the input. Main follows the router here:
  - `''` is dropped from `agreed`, `dissented` and `queried`;
  - Colibri's `prover` keeps `''`;
  - the quorum's k still counts that URL (`boundary-unparseable-endpoint-host`, `boundary-colibri-trust`).
- **An error** is today's thrown error, rebuilt by main from a tagged payload ([Errors](#errors-and-text)).

### Generations

- **Each chain has a generation,** advanced by any `chain.configure` that changes that chain's snapshot. A request runs under the generation it started in, and its `shell.*` requests carry it.
- **A change ends the chain's running requests at once,** as 0004 ends a scope's sessions:
  - **Reads and fee quotes** end with `reconfigured`. Main's driver sends them again, once, under the new configuration and within the caller's remaining deadline. The caller sees no error unless the second attempt also ends `reconfigured`.
  - **Broadcasts** end as [Broadcast](#broadcast) says: `uncertain` if an attempt may have been sent, otherwise a definite `not_sent` failure. They are never re-sent automatically.
  - **Their I/O:** the core cancels the requests' outstanding `shell.rpc` requests and makes no new ones. Verifier operations keep their slots until main's terminal reply (parity), and their outcomes are dropped. No result built from the old configuration (an endpoint's answer, a prover's trust label) is published after the change.
- **Main** answers a `shell.*` request whose generation is no longer current with `not_sent` and performs nothing.
- **Replies already made aren't recalled:** a read can finish, and its reply be on its way, just before a change. Main's driver therefore fences replies as naming's does (freedom-browser #672):
  - it sends a chain request only while no chain control is in flight, checked with nothing between the check and the send;
  - it judges a reply only while none is in flight, re-checking after every wait, so the last check, the judgment and the result are one step;
  - a read's or fee quote's reply whose `generation` is older than the chain's current one was overtaken. Main sends it again, spending the same single resend as `reconfigured`, within the remaining deadline.
- **Broadcasts are neither fenced nor re-sent:** an outcome is a fact about the network, whatever configuration produced it.
- **`chain.availability`** doesn't end requests. It records the readiness the router samples. Myotis's own epoch check still turns a mid-operation change into `state_changed`.
- **Lifecycle:** none beyond that. The router has no Myotis epoch of its own and no restarts.

### Admission

- **A separate pool** from naming's: at most **64 running and 256 waiting** chain requests. A request over the limit is `busy` at once (deviation `admission`).
- **Memory:** a request is admitted only when what it brings fits: its own strings (method, params, origin, source lists, raw transaction) within its bound and, with everything already held, within the total. They stay charged while it waits and runs (deviation `memory-budgets`).
- **No deduplication:** every caller is its own request, as today.

### Deadlines

- **Per source**, as today:
  - `configured = max(500, quorum.timeout_ms || 5000)`;
  - an interactive read caps a source at 2 s when a later source exists (a transaction lookup's deferred Colibri isn't one for the sources before it: [Colibri](#colibri));
  - the quorum's budget is a *verification* budget: when Direct comes next, its members run on to `configured`;
  - Direct gives every endpoint `configured`, walking them one at a time ([Direct](#direct) on the reference's widening); a fee quote's Direct asks up to three at once ([B](#b-combining-directs-quotes));
  - the Ant profile widens the quorum budget to 30 s, and each of Direct's endpoints to the same; a scan's quorum rounds share two such budgets ([Logs](#logs)).
- **Overall:** 120 s per request, or the caller's `deadline_ms` if lower (deviation `overall-deadline`).
  - **Today** a request has no overall bound: an interactive read on chain 1 can take about 39 s, and more with user settings.
  - **Past the deadline,** a read or a fee quote ends with `deadline`, its I/O is cancelled, and nothing more is asked. A call that arrives with no time left (`deadline_ms` 0) replies `deadline` before any I/O, under its chain's current generation.
  - **A broadcast** ends as [Broadcast](#broadcast) says. Its attempts stop 10 s before the deadline, leaving room to [reconcile](#broadcast).
- **The latest start** of each request the core makes to main is the earliest of three times:
  - the end of its own exchange, for `shell.rpc` and Colibri;
  - its chain request's deadline;
  - for a request that sends a transaction (a Direct `eth_sendRawTransaction` or a Myotis `broadcast`), its broadcast's attempt cutoff. Reconciliation reads may still start after the cutoff, until the deadline.
- **The latest start is checked last,** as the final step before the request is handed to the writer.
  - **The check** runs under the gate the core's requests share, once the request's frame is made. Its clock reading is the one that also writes the request's `deadline_ms`.
  - **A request past it** never goes.
    - Past its exchange's end, when that comes before its chain request's deadline, it completes as not sent.
    - Past its chain request's deadline, that request ends with `deadline` (a broadcast, with its outcome) and its unsent I/O retires, freeing a verifier's slot. This holds when its exchange ends at that same instant too: the deadline goes first, so a read replies `deadline`, not a source's failure.
    - Past the cutoff, a transaction's attempt completes as not sent, even at its deadline, so a broadcast attempt that never went counts as not sent.
  - **Its `deadline_ms`** is what is left, at that reading, of the earlier of its exchange's end and its chain request's deadline.
  - **Not covered:** the time a request then spends in the writer's queue and in the pipe. For a broadcast attempt, the 10 s reserve covers that; any request's `deadline_ms` bounds what main does with it. A request is a whole frame, written in the order it comes, and never waits behind a fragmented reply or for main's credit ([Frames](#frames)).
- **Main's watchdog** is the deadline plus 15 s (0001).

### Cancellation

- **A `cancel`** ends the request at once, unless its response has already begun ([Frames](#frames)): a read or a fee quote replies `cancelled` (deviation `cancel-promptly`). Its pending `shell.rpc` requests are cancelled, quorum members included (deviation `abandoned-exchanges`: today's caller signal doesn't reach the quorum).
  - **Today** the router throws its `AbortError` only at its next check of the signal, so a read waiting on a verifier settles only when that operation does: `cancel-read-no-fallthrough` is aborted at 10 ms and throws at 20 ms, when Myotis's read settles. The core replies at 10 ms.
- **Verifier work** keeps its slot until main's terminal reply (parity: the router holds Myotis and Colibri slots until the operation physically settles). In `cancel-read-no-fallthrough` the Myotis slot is still held when the core replies. A terminal reply too large for its request's budget still frees the slot: its payload is dropped, and the request ends with `budget`. A terminal reply whose request has already ended is dropped as it arrives, and still frees the slot. A Colibri reply also still counts for its method's [fault record](#colibri).
- **A broadcast** that is cancelled ends as [Broadcast](#broadcast) says. Today it is an `AbortError`.

## Configuration

`chain.configure` replaces every chain's snapshot:

```jsonc
{ "chains": [ {
    "chain_id": 1,
    "display_name": "Ethereum",                                  // Myotis's error texts
    "read_order": ["myotis", "colibri", "quorum", "direct"],
    "broadcast_order": ["myotis", "direct"],
    "quorum": { "k": 3, "m": 2, "timeout_ms": 5000 },   // raw, as the registry merges it
    "rpc": [ { "endpoint": "e3", "user_configured": true, "provider": 0 }, … ],   // registry order, ≤ 64
    "prover": { "endpoint": "p1", "zk": true },                  // or null
    "myotis": true } ] }                                         // Myotis serves this chain
```

- **Main computes the inputs as today:** `access.readOrder`/`broadcastOrder` or the defaults, `getEndpoints(chainId, 'rpc')` in registry order, and the first prover.
- **The core applies today's defaults and clamps** (`boundary-quorum-clamps`):
  - a missing value, `0` or a non-number takes the default: k 3, m 2, timeout 5000 ms;
  - numeric strings count as their numbers;
  - then `k ≥ 1`, `1 ≤ m ≤ k`, `timeout ≥ 500 ms`.

  It also adds bounds (deviation `quorum-clamps`): `k ≤ 9`, `timeout ≤ 60 s`, and at most 64 endpoints, as 0004.
- **Orders are cleaned at configuration** (deviation `order-validation`): duplicates are dropped and unknown sources removed. Today a duplicate runs twice and an unknown name fails at run time.
- **A quorum counts providers** (freedom-browser #1094, #1097): main names the provider each endpoint reaches (`provider`, a number of main's choosing; absent, a provider of its own), as its `endpoint-identity.js` tells them apart: one host, any loopback address, or one keyed provider's hosts. The quorum takes each provider once, at its first endpoint in registry order, for its members, its rounds and the spans it is known to serve, so one provider listed twice (two paths, two keys, `localhost` and `127.0.0.1`) never agrees with itself. Every entry of a chain names its provider, or none does: a chain with some named and some not is `invalid_argument`, since one left out would count as a provider of its own. A repeated endpoint keeps its first entry's provider. A regrouping is a change: the chain's generation advances and its requests end. Direct, its fee quote and a broadcast keep every endpoint, so they fail over to a second endpoint at a provider whose first is down. The quorum's refusal keeps the reference's text (`RPC quorum needs m endpoints`); main's #1097 names the listed and distinct counts there, which the pinned router predates.
- **Endpoints are distinct** (deviation `endpoint-dedup`): an endpoint reference listed again is the same endpoint. It keeps its first place, and is user-configured if any of its entries is. The bound of 64 is on the entries main sends for a chain, checked at `chain.configure` before repeats are merged (a 65th entry is `invalid_argument`, even when it repeats an earlier one); so a chain has at most 64 distinct endpoints.
  - **Today** each entry is a quorum member of its own. One endpoint listed twice agrees with itself and reaches m = 2 alone, and its answer is labelled `verified` (`boundary-quorum-duplicate-endpoint`: endpoints a, a, b). Under [Evidence for labels](#evidence-for-labels), such an answer could settle an intent on one node's word.
  - **Main gives one reference per (chain, URL)**, so the core merges exact repeats. It can't see that two URLs reach one node: `https://x.example` and `https://x.example/`, or two API keys at one provider. Main therefore lists each host at most once in a chain's `rpc`, keeping the first in registry order, before it assigns references. A user source that repeats a builtin's URL, which `getEndpoints` keeps today, then adds nothing.
- **When main sends it:** at startup and from `network-ipc`'s `refreshDownstream`, where today only ENS and provider-manager caches are cleared. Controls queue ahead of later requests, as naming's do.

### Endpoints serve their chain (decided, #93)

**Status:** decided (the user, 2026-10-22):
- the check runs in main, before the snapshot;
- main re-checks every endpoint hourly;
- main refuses to save a user source whose endpoint answers another chain.

The options weighed are kept below.

- **Today** nothing asks an endpoint which chain it serves. A user-added RPC that serves another chain answers balances, nonces and receipts for that chain:
  - Direct returns them, labelled `unverified` or `user-configured`;
  - two such endpoints agree with each other, and a quorum of them is labelled `verified`;
  - a broadcast of a chain-bound transaction (EIP-155 legacy, or a typed one) is refused (`invalid chain id`). Every transaction the core signs is chain-bound. Raw bytes a caller passes to `chain.broadcast` need not be: an unprotected legacy transaction can be accepted by another chain's node, and the core doesn't decode a transaction's chain before sending it.
- **Why it matters for money:** [labels](#retrying-an-intent) read from a quorum. Two endpoints of another chain agree on that chain's finalized block, the sender's nonce there and the block that used it. Where the user has used the same account on that chain, the label can read *taken* for an intent still pending on the right chain. That settles the intent and frees its record, and a new send then takes a new nonce while the old bytes can still be mined. Once an endpoint counts once in a quorum and a quorum with m = 1 isn't verified (#90, #91), one misconfigured endpoint can't do this; two can.
- **The rule:** an endpoint takes part in reads, fee quotes and broadcasts for chain C only once `eth_chainId` from it has answered C, within the freshness of the place that checks (below). An answer that differs leaves it out; a failed check leaves it unchecked, and out, until a retry succeeds.
- **Where the check runs:**

| | Main, before the snapshot | The core, before an endpoint's first exchange |
|---|---|---|
| How | Main asks `eth_chainId` of each (chain, URL) through its executor; the snapshot lists only endpoints that answered C. Editing a source shows the user a mismatch at once. | The machine asks `eth_chainId` before an endpoint's first exchange in a generation. A mismatch is that endpoint's failure, with its own text. |
| Freshness | A result holds for one (chain, URL) for the core process's life: a reconfiguration that keeps the URL doesn't repeat it. Adding or editing a source checks it again. A failed check is retried with backoff (30 s, doubling to 10 min). | A result holds for one configuration generation. |
| Cost | Results are coalesced: the first snapshot waits a bounded time (say 3 s) for the startup checks, and later results join in at most one `chain.configure` a minute. Each snapshot that changes a chain advances its generation, which ends the chain's running requests; main sends a read or a fee quote again once. | One round trip more on each endpoint's first use per generation, inside its source's budget. |
| Parity and tests | None of the machine changes; the replay is untouched. | Every replay scenario's first exchanges change: the driver must answer the checks itself, and memory, cancel and broadcast rules need a case for the check (a broadcast attempt whose check failed was never sent). |
| Trust | Main is trusted for configuration already (it names the endpoints). | The core decides, as it decides the rest. |

- **The decision: main, before the snapshot.** The check guards against a misconfigured endpoint, not a malicious one: a lying endpoint answers `eth_chainId` correctly and lies about the rest, which only the quorum and the verifiers bound. A configuration-time check covers the misconfiguration, keeps the machine and its replayed scenarios as they are, and tells the user at the moment they can fix the source.
- **An hourly re-check:** main asks every (chain, URL) again once an hour.
  - A result that hasn't changed does nothing.
  - A changed one joins the coalesced reconfiguration above, at most one `chain.configure` a minute.
  - This narrows the window in which a URL repointed later in the process's life (such as a load balancer) goes unnoticed to about an hour.
- **A user source that answers another chain isn't saved.**
  - When the user adds or edits a source, main checks it before saving. A mismatch refuses the save, with a message that the endpoint serves another chain.
  - A check that merely fails (the endpoint is down, or times out) doesn't refuse it: the source is saved, and stays out until a retry succeeds.
  - A builtin endpoint that answers another chain is left out, as any endpoint is.

## The router machine

The rules below restate the reference so a reviewer can check them against the code. The vectors are what the implementation is tested against.

### Methods and sources

- **Read methods** are the router's `READ_METHODS` plus the single-node methods. Anything else is refused before any I/O, with today's text: `Unsupported read method: <m>`.
- **Capabilities:**

| Source | Doesn't serve | Notes |
|---|---|---|
| myotis | the single-node methods; anything but its seven operations, refused after taking a slot (parity) | `latest` or no tag only |
| colibri | single-node methods, `eth_getLogs`, `eth_gasPrice`, `eth_feeHistory`, `eth_call`, `eth_estimateGas` | any success is `verified`; account reads at `latest` only (appended when left out), blocks at `latest`, a number or a hash; no other tag and no non-string block ([Colibri](#colibri)) |
| quorum | single-node methods | |
| direct | — | |

- **Order:** the read order, minus the request's exclusions and the sources that don't serve the method. An empty order fails with today's `No chain source left …` text, naming the exclusions. With nothing excluded, that text ends in `null`, as today.

### Normalization

`eth_call` and `eth_estimateGas` call objects are normalized as today (`normalizeParams`). The core reproduces JavaScript's `BigInt(string | number)` byte for byte, quirks included, with vectors for each:
- whitespace around a decimal is allowed;
- `0b` and `0o` prefixes parse;
- a negative value gives `0x-1`;
- `0X10` is accepted;
- zero-padded hex is canonicalized;
- an unparseable value is left for the node to refuse.

The `input` alias, field positions and the appended `data` key follow JavaScript's property order.

### Answers

The router keeps parsed values; the core keeps **text**.
- **Decoding:** an answer's body is decoded as UTF-8 with replacement, its BOM stripped, and validated as JSON, as `response.json()` does.
- **Depth:** the core's parser refuses nesting deeper than 512 levels, where V8 has no fixed limit. A deeper answer is a source failure (deviation `json-depth`).
- **Its `result`** is the last `result` member's text, since `JSON.parse` keeps the last of duplicate keys. A body without `result` answers `undefined`, as today. A JSON `null` body fails as today's `TypeError` does, with a fixed message.
- **Agreement** is equality of the router's `stableValue` string, which the core reproduces and compares by its **SHA-256 digest**:
  - arrays in order;
  - an object's own keys sorted by UTF-16 code units (`Object.keys(…).sort()`), the last of duplicate keys kept, `__proto__` an ordinary key;
  - strings, numbers and `null` as `JSON.stringify` writes the parsed value: numbers as doubles in JavaScript's shortest form (`1e2` → `100`, `-0` → `0`), lone surrogates escaped;
  - `undefined` (a missing `result`) as a tag that no JSON text produces.

  **The method:** the core indexes the answer's spans within the request's budget, then hashes in canonical order. It is not a single pass. Independent equivalence vectors pin it: pairs that must agree and pairs that must not.
- **What it gives out** is the text as its source wrote it, or the first member's for a quorum. If an object in it has a key twice, it is what `JSON.stringify` writes of the parsed value instead, so each key is there once, with its last value: the one that members agreed on, and that a proven receipt's hash was checked for. A host whose parser keeps the first of duplicate keys, as Swift's does, would otherwise take for `verified` what nobody vouches for. JavaScript reads the same from both texts, except that in such a one `1e400` becomes `null` and `-0` becomes `0`.
- **What it retains,** for a quorum ([Quorum](#quorum)):
  - the text of each group's first-arrived answer, while that group can still reach m;
  - the text of the lowest-index member that answered, for Direct;
  - between a log scan's rounds ([Logs](#logs)), one text of each group, which a later round may still agree with.

  Each text is retained once, even when it serves both purposes.

### Quorum

- **Members:** the first k endpoints in registry order. Fewer than m endpoints is today's `RPC quorum needs <m> endpoints`. All members start at once.
- **Agreement:** the first group to reach m wins. Every other member is cancelled, and the group's first-arrived answer is returned with today's trust.
- **A contract that reverts has answered** (deviation `revert-agreement`; it closes open question 1). For `eth_call` and `eth_estimateGas`, m members that report the same contract error agree on it as on a result. The read fails with that error at once, the other members are cancelled, and no later source is asked, as after a revert that Myotis proves.
  - **A contract error** is known by what isn't free text, in an answer that calls itself JSON-RPC 2.0:
    - **code 3,** Ethereum's own for a revert (Geth, Reth, Erigon and the hosted providers send it), with whole bytes of hex after `0x`, or without data;
    - **−32000** (Besu) **and −32015** (OpenEthereum, Nethermind), with ABI-encoded revert data: a selector and whole words, also after `Reverted `. Nodes use these codes for other errors too, so nothing less will do.

    This is stricter than naming's rule ([0004](0004-naming-sessions.md#classification)), which takes any revert data, −32015 alone, and some messages. There a revert only decides one leg. Here two of them stop the read, so a rate limit or a gas cap that two nodes share must not pass for one. *The price:* an older node's revert without data, and one that isn't ABI-encoded, stay member failures, and the next source is asked as before.
  - **The same** means the same code and the same bytes. A node that sends no data doesn't agree with one that sends some, or that sends `0x`.
  - **The text** is passed on where the members that agree gave the same one. Otherwise it is `execution reverted`, as the core's own: one endpoint could put anything there, beside data that several confirm.
  - **From independent providers:** the members are, one endpoint for each ([Configuration](#configuration)). With m = 1 one endpoint's word would settle the read, so there a revert stays a failure (as `singleton-quorum`).
  - **While a revert can still reach m,** the round waits for the members it needs, also where Direct doesn't come next. Past the verification timer it can't: the members that go on then only answer for Direct. One that can no longer reach m isn't kept.
  - **Every other error is a member failure,** as before, however many report it: no connection, a rate limit, a missing block, too little gas or money. So is a contract error that too few report. Direct doesn't repeat it: as before, it asks the endpoints the quorum didn't.
- **Why no member ran a call isn't lost** (deviation `member-errors`), for `eth_call` and `eth_estimateGas`. Where the round ends without a result, one member's JSON-RPC error becomes the read's last real error ([Results](#results-and-trust)), with its code: of those seen by then, that of the highest place in the registry. A later source's error replaces it, as Direct's last one does its earlier ones.
  - **Why:** once the quorum has asked every endpoint, Direct has none left, and the read failed with `All chain sources failed …` whatever they said. "Insufficient funds" from all three Gnosis endpoints read like a broken connection.
  - **It is a diagnosis, not evidence:** one endpoint's word, which may be about itself (a rate limit).
  - **Not what the contract did,** which needs m providers: no error with data or with code 3, and none whose message has the word "revert". Ant reads that word too.
  - **Not one without an integer code,** which says nothing, **or of more than 2 KiB** (its message in UTF-16 and its code's JSON), which would take the room of answers still to come. It is left out whole, not cut.
  - **No other read:** its errors are about the endpoint. A caller that waits for a receipt would take one endpoint's `-32601` for the end of the wait.
- **Impossibility, the verification timer and the hand-off to Direct** follow the router exactly:
  - it waits for a still-running member when Direct comes next and nothing has answered;
  - **its `directFallback`** is the lowest-index member that answered, not the first to arrive (`chain-data-router.js:1286`). Its agreeing and dissenting hosts are judged against that member's answer.
  - `directUnansweredUrls` is the members that never answered;
  - **the failure kind** comes only from the members' own errors (`capacity`, `timeout`). A round that ends on its own budget has no kind (`boundary-adaptive-quorum-deadline-not-a-timeout`).
- **A vector** pins the difference. k = m = 3: endpoint 1 answers `{"b":1,"a":2}` first, endpoint 0 answers `{"a":2,"b":1}` later, endpoint 2 fails. Direct returns endpoint 0's text, with key order `a, b`.

### Direct

- **Reuse:** with a quorum's `directFallback` waiting, Direct returns its text without a new request, with `user-configured` or `unverified` trust.
- **Otherwise** it walks the endpoints the quorum didn't ask, one at a time, each at `configured`. Every error falls through to the next. The last error is thrown.
- **Widening:** the reference also takes a `directTimeoutMs` router option that widens each endpoint's budget, and with it retries the members the quorum cut off, after the endpoints it never asked (`cancel-direct-timeout-widened-never-narrowed`; `cancel-range-limit-not-kept-without-rank`: `d`, then `a` again for 60 s). The `ant_scan` profile widens it to 30 s; the `default` one keeps "each at `configured`". `chain.request` doesn't expose the option: a request names only its profile.
- **Gnosis without API keys** has no endpoint left after a failed quorum (N = k = 3). Today's `All RPC endpoints failed` stays (parity), behind the members' reason for not running a call ([Quorum](#quorum)). Whether it should ask them again is an [open question](#open-questions).

### Myotis

- **Its seven operations,** at `latest` only, with today's gates:
  - verdicts are required for state reads;
  - no state overrides or blob fields on calls;
  - estimates must be safe integers.
- **Outcomes:**

| Outcome | Error | Final? |
|---|---|---|
| a revert | `code 3` with its data | yes |
| an invalid-params refusal | `-32602` | yes |
| infeasible | geth's `-32000` | yes |
| a capability refusal | — | no: the next source |
| unavailable, or no verdict | — | no |
| `not_running`, `not_ready`, `state_changed` (the adapter's own errors) | their fixed texts | no; it can become the last error, as today |
| an unexpected payload, or `failure: "error"` | a plain error with a fixed text | no; it becomes the last error |

- **Trust:** the block is recorded when the values before and after are strictly equal as JavaScript compares them (`===`), whatever their type. So `"5"`/`"5"` and `false`/`false` count, and so do 2^53+1 and 2^53. The vectors pin it.

### Colibri

- **One operation per request:** `requestViaColibri` with the source's budget. Main keeps its client cache and its one rebuild-and-retry.
- **Any error falls through,** a verified revert included. A `revert` survives as the last error, with its data, if later sources fail as unavailable; a `failure` survives as a fixed text.
- **Trust:** the prover's host, and `ZK sync-committee proof` or `Sync-committee proof`.
- **Unproven answers** (freedom-browser #1046, fixed on main by #1048). Colibri 3.0.3 doesn't prove every answer it gives. For a request it classes as unproofable (`src/chains/eth/verifier/eth_verify.c`), it sends the call to one of its `eth_rpc` servers and returns that server's `result` as a success, even under `Strategy.VerifiedOnly` (`rpc_handle_unproofable`, `src/api/colibri_common.c`). Those servers are the package's default public RPC hosts, which the user never configured. Such an answer, labelled `verified`, would be one public RPC's word. So Colibri serves neither kind:
  - **`eth_gasPrice` and `eth_feeHistory`,** which it never proves (`not_verifieable_yet_methods`): they are among the methods it doesn't serve ([Methods and sources](#methods-and-sources), `source_serves_method`). A read of either leaves Colibri out, and a fee quote's Colibri step fails at once with `Colibri does not support eth_gasPrice`.
  - **`eth_maxPriorityFeePerGas`,** which it answers with a hard-coded 1 gwei (`verify_block.c`'s `eth_set_block_data`), attached to a proven header but not derived from it: not served either.
  - **A read at a `pending` or `earliest` block** (`eth_has_unproofable_block_tag`: a pending block has no beacon block, and the earliest predates the beacon chain). Before Colibri is asked, its step fails as unavailable with `Colibri cannot prove <method> at block "<tag>"`, as Myotis refuses tags other than `latest` (`colibri_request_params`). The next source answers, labelled as itself.
  - **`eth_call` and `eth_estimateGas`,** which it runs on code it doesn't check. In privacy mode (`privacy_mode: 'basic'`, which main always sets) Colibri runs both locally (`METHOD_LOCAL` in `eth_verify.c`), on contract code it fetches from an `eth_rpc` server and never compares with the proven code hash (`call_ctx.c`'s `call_account_get_code`, `eth_account.c`). A call that reads no storage and no block context fetches no proof at all, and its result is accepted (`verify_call.c`'s `verify_call_result_and_finish`). So both are among the methods it doesn't serve, as the two fee methods are, at any block or none, and the next source answers.
- **Unbound answers** (freedom-browser #1060, fixed on main by #1048 too). For some reads Colibri 3.0.3 proves the answer from an authenticated block without checking that it is the block the request asked for. A prover that lies, which is what Colibri's proofs exist to catch, could answer from another block, and the answer would be labelled `verified`. So Colibri is asked only what it ties to the requested block (`colibri_request_params`), and the rest fails as unavailable before it is asked:
  - **An account read** (`eth_getBalance`, `eth_getCode`, `eth_getTransactionCount`, `eth_getStorageAt`) **at `latest` only.** Its proof must then be at most a minute old: Colibri's freshness gate (`eth_check_latest_freshness`, with main's `max_latest_age_seconds` of 60), which the account verifier applies to its last param, only when that is the string `latest`. Nothing ties any other block to the proof:
    - **a number or a hash:** the account verifier (`verify_account_proof.c`) compares no requested block with the proven header;
    - **`safe`, `finalized` and `justified`:** only `latest` is gated (`eth_verify.h`), and no verifier compares these;
    - **no block parameter:** every source reads it as `latest`, but Colibri wouldn't gate it. Its account verifier would read the last argument, the address or the storage slot, as the block. So Colibri is asked with `"latest"` appended (`colibri_latest_appended`: `JSON.stringify([...params, 'latest'])`), and the other sources get the params as sent.

    The refusals: another string fails with `Colibri cannot prove <method> at block "<block>"`; params too short for `latest` to be appended in its place, and params after the block (upstream would read the last one as the block), with `… with params of length <n>`; params that aren't an array with `… with params that aren't an array`.
  - **`eth_getBlockByNumber`** at `latest`, a block number, a 32-byte hash, or with no block (`null` params included, which Colibri reads as `[]`): `verify_block.c` compares a number or a hash with the proven block (`c4_eth_matches_blocknumber`), and holds `latest`, given or left out, to the freshness gate. A number is `0x` and at most 16 hex digits without a leading zero: Colibri's validator refuses a leading zero, and it compares the number as 64 bits (`json_as_uint64`). A hash is `0x` and 64 hex digits. Every other string fails as `pending` and `earliest` do. `c4_eth_matches_blocknumber` compares only a string that starts with `0x`, and matches any other its validator lets through with any proven block: `safe`, `finalized`, and strings such as `0X10` or `1x10`, which `json_validate.c`'s `check_hex` passes. `justified`, a tag Colibri names but doesn't gate (`eth_verify.h`), fails too. So do other params that aren't an array, which Colibri reads as `[params]`.
  - **`eth_blockNumber`** with no params (`null` included), as every source answers the head. Colibri holds its proven header to the freshness gate only with no params, or at `latest`, and matches any other first param with any proven block (`verify_block.c`), so a lying prover's old number would pass. Params fail with `Colibri cannot prove eth_blockNumber with params`.
  - **`eth_getBlockByHash`** at a 32-byte hash (`0x` and 64 hex digits) only: the one string `c4_eth_matches_blocknumber` compares as a hash. It reads any other string as a tag or a number, and no params as `latest`. Those fail with `… at block "<block>"` and `… without a block hash`.
  - **A block that isn't a string,** for any of these methods: an EIP-1898 object (`{ "blockHash", "requireCanonical" }` or `{ "blockNumber" }`), `null`, a number, a boolean or an array. Colibri 3.0.3 binds no such block: no verifier compares one. Its step fails with `Colibri cannot prove <method> at a block that isn't a string`.

  The block parameter is where upstream's `eth_block_tag_index` reads it:
    - `params[1]` for `eth_getBalance`, `eth_getCode` and `eth_getTransactionCount`;
    - `params[2]` for `eth_getStorageAt`;
    - `params[0]` for `eth_getBlockByNumber`, and `eth_getBlockByHash`'s hash.

    A string is compared exactly, as upstream compares it. A tag elsewhere doesn't count (`colibri-unproven-off-position`). Upstream's other tagged methods aren't read methods, and `eth_getLogs` isn't Colibri's at all. The other read methods Colibri serves take no block parameter: `eth_blockNumber` reads the latest header, held to the freshness gate, and the two transaction lookups name a transaction.
- **The labels** follow the source that answered: Colibri answers only what it proves for the requested block, and a fee quote is never Colibri's. `feeQuote` no longer counts Colibri as verified ([Fee quotes](#fee-quotes)).

  Scenarios of both: `colibri-unproven-*` and `colibri-bound-*` ([Main's #1046](#mains-1046)).
- **Transaction lookups** (freedom-browser #752; main's `TX_LOOKUP_METHODS` and `txLookupNeedsProof`). Colibri 3.0.2 proves that a transaction is in a block. It can't prove that one is absent or pending: asked for a hash its prover hasn't seen, its verifier spins for seconds and traps (#750). For `eth_getTransactionReceipt` and `eth_getTransactionByHash`:
  - **Colibri goes last.** When the read reaches Colibri and a source still follows it in the order, Colibri moves to the end, once. The sources before it keep their place: where Myotis leads, it is still asked first (`boundary-tx-lookup-myotis-keeps-its-place`). Colibri is asked where it stands when nothing follows it: a Colibri-only order (`tx-lookup-colibri-only-order`), or one whose later sources the request or the method removed. A Colibri route the [adaptive bypass](#adaptive-bypass) has open is bypassed where it stands, as for any read, and isn't moved (`boundary-tx-lookup-bypassed-colibri-not-deferred`).
  - **Final without proof.** Some answers from a source after Colibri are final, labelled as that source's answer, because nothing could prove them. Colibri isn't asked (`tx-lookup-unproven-*`, `boundary-tx-lookup-undefined-final`):
    - a receipt of `null`, or `undefined` (a body without `result`);
    - a transaction of `null` or `undefined`;
    - a transaction without both a `blockNumber` and a `blockHash` other than `null`: a pending one.
  - **Mined:** any other answer is held. That means a receipt that isn't `null` or `undefined`, whatever its shape, or a transaction whose `blockNumber` and `blockHash` aren't `null` or missing. The test is JavaScript's `!= null` on the parsed result: the last of duplicate members counts, and a result that isn't an object has neither member.
    - **What follows:** the held answer counts as its source's success for the adaptive bypass. The read then goes straight to Colibri, and the sources in between aren't asked.
    - **If Colibri answers** with the requested transaction, mined, its proof replaces the held answer: `source: "colibri"`, `verified: true`, Colibri's trust (`tx-lookup-mined-*-proven`). An answer that is another transaction's, or names none, is a failure (`colibri-bound-other-transaction`), and one that is `null` or pending proves nothing, so the held answer is returned (`colibri-bound-absence-keeps-mined`).
    - **If Colibri fails,** or is bypassed or backed off, the held answer is returned as it was, with its source, label and trust. No other source is asked again (`tx-lookup-proof-fails-keeps-answer`, `tx-lookup-backed-off-serves-answer`, `boundary-tx-lookup-myotis-keeps-its-place`).
  - **Nothing held.** If every source after Colibri failed, Colibri is the last source left, and its answer is the read's (`tx-lookup-later-sources-failed`). A `null` or pending one is `verified: false`, without its trust, there and in a Colibri-only order (`colibri-bound-*-absence`): nothing proves an absence.
  - **Budgets** ([Deadlines](#deadlines)):
    - **Before Colibri:** a deferred Colibri is no fallback for the sources before it. A source counts as having a later source only when something other than the deferred Colibri follows it. So a page's lookup on `[colibri, quorum]` gives the quorum its configured budget, not 2 s (`tx-lookup-quorum-terminal-full-budget`).
    - **Colibri itself:** asked to prove a held answer, it has that answer as its fallback, so a page's read caps it at 2 s. Asked with nothing held, it gets `configured`, even for a page (`tx-lookup-later-sources-failed`).
    - **The quorum's hand-off to Direct** follows the moved order: it applies when Direct comes right after the quorum.
  - **Errors:**
    - **The aggregate** lists Colibri's failure last, and only the request's own exclusions read as excluded (`tx-lookup-all-sources-fail`, `tx-lookup-caller-exclusions-named`).
    - **The last error:** a deferred Colibri keeps the precedence it had when it was asked first. Its error becomes the last error only if no later source left one (`boundary-tx-lookup-deferred-colibri-error-precedence`; `tx-lookup-later-sources-failed`'s second read throws Direct's).
  - **Trust.** Before #752, Colibri answered first, and a null it couldn't prove fell to the RPC sources after its trap. Now a null or pending answer is the word of the first later source to answer:
    - from the quorum, m-of-k agreement;
    - from Direct, one endpoint's word, labelled `verified: false`. A lagging Direct endpoint can call a mined transaction unknown until it catches up, where Colibri used to prove the receipt.

    A caller polling for a receipt gets it on a later poll. One that must not act on an unverified absence reads `verified`.
- **Verifier faults** (#752; main's `colibriFaults`): a backoff per chain and method, whoever asked, interactive or not. The adaptive bypass's routes are separate.
  - **A fault** is a terminal reply main marks `fault` ([The rest](#the-rest)): the verifier trapped, or its worker was replaced under the request.
    - **What isn't one:** a bystander, a request that failed only because another one trapped or overran on its worker (`colibri-fault-bystander-not-counted`). Nor is any other failure, such as a transport error or the prover's own (`colibri-fault-only-faults-count`). The marks main sets are pinned too (`boundary-colibri-fault-classes`).
  - **The record** holds the times of faults within the last 60 s, a strike count and a cooldown's end.
    - **A fault outside a cooldown** drops the times 60 s old or older and adds its own. At 2 times, a cooldown starts, and the strike count rises and the times clear.
    - **The cooldowns** are 60 s, then 5 min, then 15 min for the third strike and every one after (`colibri-fault-backoff-escalates`, `boundary-colibri-fault-cooldown-caps`).
    - **A fault during a cooldown** adds nothing (`boundary-colibri-fault-during-cooldown-ignored`).
    - **An answer** (a result, or `undefined_keys`) deletes the record, strikes included. One that arrives during a cooldown, from a request asked before it began, ends the cooldown too (`boundary-colibri-fault-answer-ends-cooldown`).
  - **When it counts:** each Colibri reply counts when it arrives, even one whose request has already ended. So a fault that lands after its caller's deadline moved it on still counts (`colibri-fault-late-still-counts`).
  - **Backed off:**
    - **The effect:** while a cooldown runs, Colibri isn't asked for that method on that chain. Other methods and other chains are unaffected (`colibri-fault-backoff-escalates`).
    - **The text:** the read fails at Colibri as unavailable, with `Colibri backed off for <method> after repeated verifier faults`. It is never the last error.
    - **The order of checks:** this one comes after `Colibri does not support <method>` and before the prover and admission checks, so it takes no slot.
    - **The end:** the cooldown is over once the clock reaches its end.
  - **Lifetime:** the core process's, as the adaptive table's; a configuration change keeps it. It holds at most 1,024 records and evicts the oldest (deviation `memory-budgets`; the reference's is unbounded). Its times are on the monotonic clock (deviation `monotonic-time`).
  - **Logging:** when a cooldown starts, the core logs it at `warn` with the chain, the method and the cooldown, as main does, and never an origin.
  - **`too_large`:** a result over main's message cap ([The rest](#the-rest), Reply size) is neither an answer nor a fault: main can't send the result, and the core can't tell it from an oversized revert. The reference has no such cap, so its record is cleared there.

### Adaptive bypass

For myotis, colibri and quorum, and only on interactive reads:
- the route key is `[source, chain, origin, method, target]`. A target that lists more than one address is kept as `sha256:` and the SHA-256 of the reference's joined text, in hex: the same routes share a key, and a key is bounded in bytes however long the list (deviation `memory-budgets`; the origin is at most 2,048 UTF-16 units, so 1,024 routes hold at most about 7 MiB);
- **a failure of kind `timeout`** opens the route for 15, 30 and then 60 s (`router-colibri-cooldown-escalation`). A quorum has that kind only when its members time out themselves, which they do when Direct comes next and they run on (`router-quorum-carries-past-deadline`). A quorum cut at its own 2 s budget opens nothing, and is asked again on the next read (`boundary-adaptive-quorum-deadline-not-a-timeout`);
- **a capacity failure** blocks it for the core process's life: an error for which `isCapacityFailure` holds (its `failureKind`, or the pattern on its `safeErrorMessage`), a quorum whose members' capacity failures reach m, or Colibri's `capacity` class ([The rest](#the-rest));
- **a success** clears it, unless the route is blocked;
- **at most 1024 routes,** evicting the oldest.

The origin is browsing data: it stays in core memory, is never logged and dies with the process.

### Logs

`eth_getLogs` follows the router's three mechanisms, with every regex and constant ported with vectors.
- **The truncation check** (#496): a suspect answer is checked once, with the same filter ending just before its oldest log, asked of the same source.
  - **Logs found** give today's `-32005` error (`TruncatedLogsError`). It ends the request at once: no later source is tried, and later errors can't replace it.
  - **An empty probe, or a failed one,** accepts the original answer.
  - **A probe answer too large to read is logs** (main's #1650). Probe answers are read to the bounds' 18 MiB, as before #1650, and one over 4 MiB is a list like any other. One past 18 MiB is too many earlier logs to read, which is still earlier logs (before #1650, a failed check, which accepted the answer). From Direct, the checked endpoint's answer past the cap fails the request as logs found. Through the quorum it is a vote, as an answer is, so it takes m members: one endpoint sending a large body can't overrule an answer the quorum agreed on. The check asks only whether the blocks before hold logs, so its quorum groups by that, for every read, not only the Ant profile's, as main's #1650 does (only an Ant scan has a cap below the bounds', so only its members answer over one). An answer past the cap and any non-empty log list are one vote, whatever logs each lists: two members with different lists agree, as do members sending the same logs, one past the cap and one read. Only an empty list says there are none. A scan's later rounds count the same way.
  - **No learning:** a quorum's probe runs with `learn: false`, so its failures don't cool or cap endpoints.
  - **Vectors** cover a failed probe, the unlearned quorum probe, and a truncation while Direct is still available.
- **Range learning,** in the Ant profile only:
  - per endpoint: caps, slow spans and cooldowns, with their 30 min and 30 s lifetimes, and the widest span it has answered (its *served span*), which a smaller cap lowers. The quorum's and Direct's requests teach it alike;
  - **an endpoint's own cap ends nothing:** another endpoint may serve the span, so its refusal ranks as a hint. `query exceeds max block range <n>`, which ends the request, is the router's: it names the widest span a source can still serve;
  - **state** is kept for configured endpoints plus the 64 most recently retired (deviation `state-retention`). Today it is never pruned.
- **A scan's quorum** (main's #1148), in the Ant profile only: rounds over the endpoints whose caps cover its span.
  - **Each round** asks the first k of them that no earlier round got an answer from, a result or an error. Earlier results stay votes, so an endpoint asked later can agree with one asked before, whose text is then the result. A round runs only while such agreement is possible.
  - **Two quorum budgets** cover the rounds together, 60 s: a later round runs on what is left, and not at all with less than `configured` left.
  - **Direct next** doesn't cut its members at `configured`: Direct reuses a lone answer rather than asking again.
- **A span no quorum is known to serve,** when its quorum fails, goes on to Direct if Direct comes next. Fewer than m endpoints have then a served span as wide. It is a wallet's first scan, or a catch-up after long offline: one keyless Gnosis endpoint serves the full history and the others stop at 10,000 blocks or fewer, so no two can agree on it.
  - **Direct** reuses a member's answer, or asks the endpoints whose caps cover the span. Its answer is one endpoint's word: `verified: false`. A log that endpoint leaves out is one Ant can't notice; one it adds, Ant catches, since it re-reads every batch and chequebook it finds.
  - **When no endpoint answers,** the request ends with the range refusal at the widest span one serves.
- **Any other span stays the quorum's,** whatever its members do: two that disagree have both served it, and one endpoint's word settles nothing the quorum could have verified. It ends with the range refusal at the widest span a quorum serves, or with the quorum's failure and `direct: not asked, a quorum verifies this log span`. So does every span when the read order has no Direct after the quorum.
- **A scan's result cap** (main's #1650), for the Ant profile's `eth_getLogs` only: 4 MiB per answer, below the bounds' 18 MiB. Ant v0.5.81's scan for the batches another address paid for asks for every `BatchCreated` log since the contract was deployed, about 44 MB in Dec 2026. Any other read keeps today's `too_large`, a source failure. The rule is main's, with two checks of the core's (deviation `oversized-quorum`):
  - **Bookkeeping as main's.** A 2xx answer over 4 MiB, read or not, is the endpoint's `OversizedResponseError`, as main's router makes it, for every decision:
    - served spans (it serves none), votes and disagreement (it is no vote);
    - the round's end and the members it cuts;
    - Direct's eligibility and its reuse of another member's answer;
    - cooldowns and caps (none: it ranks as the request's, `-32005` `response size exceeds 4194304 bytes; narrow the block range`, which names the result's size);
    - the kept error and its rank.

    The core reads such a body to 18 MiB only for what its logs say (below). Ant gets main's refusal, built at the outcome, and halves its window on it; at one block, which can't be narrowed, it gets `-32005` `log answer over 4194304 bytes for a single block` instead, which matches none of Ant's needles.
  - **The invariant.** For each request, whatever the core serves is exactly what main's router serves for that request, or a refusal. The two checks only turn main's served answer into a refusal; they never serve something main wouldn't. A refusal makes Ant narrow, or stop the pass and retry later.
  - **Check 1, the `[]` bar.** In a request that saw an answer over 4 MiB saying the range holds logs, an answer with no logs that the core would serve, a quorum's, Direct's or a reuse, is refused, and the request ends with its kept error. What says the range holds logs: an answer over the cap that is a list of logs, or a body past the bounds' cap over more than one block. One block can't hold 18 MiB of logs (a Gnosis block's gas holds about 2 MB of log data), and a junk body says nothing.
  - **Check 2, known matches,** on every answer the core would serve, a quorum's included.
    - **What is kept:** the blocks of the logs an answer over 4 MiB held, and how many logs each, per filter (`address` and `topics`). Also the other answers read in a round whose answer the checks would refuse, and a refused answer's own logs.
    - **The check:** an answer for a range they fall in must hold at least as many logs as a live answer saw at each of them. One that doesn't is refused as `MissingLogsError`: code `-32603`, `log answer leaves out logs an earlier answer held for these blocks; try again later`. It clears nothing. It compares counts, not `(block, logIndex)` identities, since providers may disagree on `logIndex`. Each answer's matches are kept apart, so the highest count wins, whichever came first.
    - **A verified quorum answer that passes** holds every known match in its range, which confirms them: it clears them.
    - **What Ant does with it.** The text matches none of Ant's needles, and it ranks as an endpoint failure, so integration's bridge passes it on as it is (`ant-chain-bridge.js` `antErrorReply`), and Ant doesn't halve. Ant v0.5.81 returns any other RPC error from its scan (`crates/ant-chain/src/discover.rs`, `scan_logs_with`). It keeps the scan's progress, and retries a failed rediscovery after 15 s, doubling to at most 5 minutes, from there (`rediscovery_retry_delay`; "A failed scan returns the error; the progress it made is saved, so the next call resumes from there").
    - **How long they hold.** It depends on finality, judged when the core checks:
      - **Final blocks** are those at least 64 below Ant's head, the highest numeric `toBlock` of the Ant scans the core has served on the chain, the current one's included; Gnosis finalises within about 64 blocks. A match at a final block has no time expiry. It is held until a passing verified answer covers that block and holds its count.
      - **Blocks near the head** keep the 5-minute expiry after their answer. A reorg can remove a true log there, and a loss there isn't for good: Ant v0.5.81 rereads the 1,024 blocks below its head on every pass (`RESCAN_TAIL`, `discover.rs`), so a block within 64 of its head is reread.
      - A match recorded near the head is held once the head has moved 64 past it. The head only grows, so a block once final stays final.
      - A fresh answer that holds the same logs protects them again. Every check and every verified read releases what has expired.
    - **The head.** Ant is the only caller of this profile, and it bounds its own head with `plausible_head`; a high one only holds matches longer. Tags such as `latest` don't count, and a low head falls back to the 5-minute expiry.
    - **Safety over liveness:** a lost batch is for good, since Ant saves its progress past it; a stall fails closed. A configured endpoint that keeps returning answers over the cap with logs every other endpoint lacks stalls that range for as long as it does, and a false match at a final block stalls it until cored restarts, unless an answer holding it passes: a known limit.
    - **Bounds, machine-wide:** at most 857,926 blocks, the most logs one answer under the bounds' 18 MiB can hold (18,874,368 bytes at 22 bytes for the smallest log the core reads, `{"blockNumber":"0x0"}` and a comma), so one maximal answer fits whole; at most 1,024 answers. Past either, protection goes last: expired matches near the head first, then live answers none of whose blocks is final, oldest first, then the oldest held answer, a named limit. Never coarsened.
    - **Memory:** each block an 8-byte number and a 4-byte count, in lists sized exactly, 10,295,112 bytes at most. The entries' deque has a fixed capacity of 1,024 entries of 96 bytes, the filter kept as a 32-byte SHA-256 of the address and topics: 98,304 bytes. So at most 10,393,416 bytes, 9.91 MiB, besides the allocator's own bookkeeping for at most 2,049 allocations, and one 8-byte head for each configured chain.
  - **Across requests.** After a core refusal, Ant's narrowing and retries can lead to requests main never makes; there too the core serves only what main's router would serve for them, or refuses.
    - **After the `[]` bar,** main's sequence served a `[]` for the wider range and kept none of its logs, so nothing the core serves for a narrower range loses a log main kept.
    - **After a known-matches refusal,** main kept the refused answer's logs. The core keeps them as known matches. At final blocks they hold until an answer that holds them passes, however long Ant retries (the tenth review). Near the head they expire after 5 minutes, and Ant rereads its 1,024-block tail, so a loss there is reread.
    - **Evidence is in memory,** a named limit: a restart of cored drops it, and across that boundary main may have kept a log the core refused before. Persisting it would close this; it isn't built.
  - **A body that isn't a JSON-RPC answer,** under 4 MiB, is the endpoint's failure, as before.

  Known limits: a stale `[]` both references serve after a body past the bounds' cap, whose blocks the core can't read, where the `[]` bar doesn't apply; the stall above, and a false match at a final block, until cored restarts; evidence lost at a restart; and the oldest held answer given up past the bounds.
- **The Ant profile's error ranking and range-cap parsing** (`rankLogScanError`, `logScanRangeCap`) are the core's. They read errors as received, before any reply is built. The bridge keeps its localhost server, its reply rewriting and its receipt grace.

### Results and trust

- **Results:** `{ result, source, verified, trust? }`, where `verified` is true for myotis and colibri, and for a quorum on a chain whose m is more than 1. `trust` comes only on request.
- **A quorum with m = 1** (deviation `singleton-quorum`) is one endpoint's answer, whatever the configuration says. Its reply is not `verified`, and its trust's `level` is Direct's for the endpoint that answered: `user-configured` or `unverified`. Its `method` stays `quorum`, and its `quorum` member still reads `{ k, m: 1, achieved: true }`. A fee quote from such a quorum is not `verified` either. Today all of them are labelled `verified` (`boundary-quorum-singleton-not-verified`), and `onchain-app-protocol.js` and the `web3:` gate read that flag alone.
- **Final failure**, in today's order:
  - a truncation, at once ([Logs](#logs));
  - the Ant profile's best-ranked error;
  - otherwise the last real error (not an unavailable source; for a call that a quorum's members didn't run, [their reason](#quorum));
  - otherwise `All chain sources failed for <m> (<src>: <msg>; …)`, with today's `safeErrorMessage` shortening (hex runs over 128 digits, whitespace, 500 characters).

## Broadcast

The router's broadcast is the riskiest behavior it has:
- **Direct re-sends the same bytes** to every endpoint on any error, and reports the *last* error.
- **A lost reply looks like a failure.** Say an endpoint accepts the transaction but answers too slowly, and the next one answers `already known` or `nonce too low`. That is reported as a failure. The wallet then says "Transaction failed" while the transaction propagates, and a retry re-signs the intent with a newer nonce: the payment goes twice.

Two facts make this fixable:
- **Re-sending the same signed bytes** is always safe, because they can be mined only once.
- **At most one transaction per nonce** can be mined. Signing an intent again at the *same* nonce therefore can't pay twice either; only a *new* nonce can.

So the design has two parts:
- **The core** classifies each broadcast as honestly as the network allows (deviation `broadcast-outcome`).
- **Main's wallet** never moves an intent to a new nonce because of an outcome ([Retrying an intent](#retrying-an-intent)).

Safety rests on the second part. No outcome authorizes a new nonce, however it was reached, so a classification can be wrong without a payment going twice. The core keeps today's order and re-sending.

### Attempts

Every attempt (a Direct endpoint's `eth_sendRawTransaction`, Myotis's `broadcast`) gets one class:

| Class | When |
|---|---|
| **accepted** | a success whose result is the transaction's hash; Myotis `{ hash }` likewise |
| **refused** | a node error matching a [refusal predicate](#refusals), or Myotis `{ rejected }` |
| **not sent** | main's `not_sent`; Myotis `{ not_sent }`, or its `{ failure }` with `not_running`, `not_ready`, `queue_full` or `queue_deadline`; an attempt the core never sent to main |
| **ambiguous** | everything else: other node errors (`already known` and unrecognized ones), a success with a different, missing or malformed hash, a non-2xx status, a transport failure, a timeout, a cancel or a deadline after the request reached main, Myotis `{ uncertain }` or any other `{ failure }` class |

- **The hash** is computed by the core: keccak-256 of the signed bytes. Hashes compare as 32-byte values, any hex case.
- **An attempt is possibly sent** from the moment the core sends its request to main until main's reply proves otherwise (`not_sent`).

### Refusals

A node's error proves only that *these* bytes weren't admitted by *that* node *now*.
- **Earlier sends can fake a refusal.** Bytes may have been sent before: by an earlier broadcast, or by another wallet holding the same key. A state-dependent refusal (`insufficient funds`, `nonce too low`) can then be caused by that very success. The core can't know every earlier send, so `rejected` means "every node this broadcast reached refused it", not "the transaction is nowhere". The wallet's rule makes that enough.
- **The predicates** are exact. A refusal is a JSON-RPC error whose code is `-32000` (or the client's documented code for it) and whose message starts with one of a fixed list of txpool rejections:
  - insufficient funds;
  - nonce too low;
  - replacement transaction underpriced, and transaction underpriced;
  - intrinsic gas too low, and exceeds block gas limit;
  - max fee per gas less than block base fee, and max priority fee per gas higher than max fee per gas;
  - invalid sender, and invalid chain id;
  - oversized data, and transaction type not supported.

  The vectors (`broadcast_refusals` in `vectors/chain.json`) are the list:
  - **Wordings:** each client's (geth, Nethermind, Erigon, reth, Besu and the large providers), with its source cited.
  - **Codes:** the codes each client documents for each wording.
  - **Matching:** case-sensitive, on `String(error.message)`.

  `already known` is never a refusal, in any client's wording, because it says the bytes exist. Anything unmatched is ambiguous, geth's minimum-tip refusal (`transaction gas price below minimum`) among them. Under the wallet's rule a classification decides only what is shown ([Retrying an intent](#retrying-an-intent)).
- **Myotis `rejected`** counts as a refusal; its reasons include a used nonce, and bytes Myotis doesn't relay ([The rest](#the-rest)).
- **Order doesn't matter.** A refusal after an attempt that may have been sent (an ambiguous one) stops the attempt loop, as Myotis's final verdict does today, but it can't erase that attempt: the outcome table looks at every attempt (`boundary-broadcast-refusal-after-ambiguous`).
- **A refusal with nothing possibly sent** doesn't stop the loop: re-sending continues as today, since another node may admit the bytes (`boundary-broadcast-resends-until-accepted`: `nonce too low` from a, `insufficient funds` from b, accepted by c).

### Outcome

| Outcome | When | Reply |
|---|---|---|
| **sent** | some attempt was accepted, or reconciliation found the transaction | `{ hash, source, outcome: "sent" }`; `source` is `"reconcile"` after a lookup |
| **rejected** | no attempt accepted or ambiguous, and at least one refused | the last refusal, as today's error, tagged `outcome: "rejected"` |
| **not sent** | every attempt not sent, or none made | a failure tagged `outcome: "not_sent"`, with today's text, or `deadline` / `cancelled` / `reconfigured` |
| **uncertain** | otherwise | `{ hash, source, outcome: "uncertain" }` |

- **Every terminal path** goes through this table: the overall deadline, a `cancel`, a configuration change, a budget exhaustion and core shutdown. An outstanding attempt counts as ambiguous once it is possibly sent, so the outcome is then `uncertain`, never `deadline` or `cancelled`.
- **Only `rejected` and `not sent` are failures.** Neither moves the intent to a new nonce; nothing does ([Retrying an intent](#retrying-an-intent)).
- **Reconciliation:** before reporting `uncertain`, the core asks once whether the network knows the hash, within the reconciliation room ([Deadlines](#deadlines)).
  - **The lookup** is `eth_getTransactionByHash(hash)`, run as a non-interactive read through the read order. It is a transaction lookup, so where Colibri is in the order, the sources after it answer first, and a pending match is final without a proof ([Colibri](#colibri)).
  - **A match** is a result object whose `hash` equals the transaction's. A match makes the outcome `sent`.
  - **Anything else** leaves the outcome `uncertain`: `null`, an error, a mismatched or malformed object, or no time left. A lookup never produces `rejected`.
- **Myotis:** `rejected` and `uncertain` end the attempt loop, as today, and `not_sent` falls to the next broadcaster. What the loop ended with is then classified like any other attempt.

### Retrying an intent

Main's wallet chooses nonces for the sends it controls (0002). The guarantee covers what the wallet does on its own and what it offers as a retry. A payment the user starts afresh is a new intent, and theirs to decide.

- **Scope.** The rule covers drivers that choose the nonce and see every attempt's bytes: keys the core signs with, and Ledger devices (main picks the nonce, and the device signs it).
  - **Phone wallets** (the remote signer) sign and broadcast themselves, so main has neither the nonce nor the bytes. Their path stays as today, except that a lost response is shown as unknown, never as failed, and is never retried automatically.
  - **The Ant bridge** returns outcomes to the Ant node, which chooses its own nonces. The bridge keeps its replies: `rejected` as today's error, and `uncertain` as its reconcile reply.
- **One nonce per intent, for good.** An intent signed at nonce N stays at N for its whole life. The wallet never signs an existing intent at another nonce, on its own or as an offered retry.
  - After `rejected`, `not sent` or `uncertain`, it may broadcast the same bytes again, or sign the intent again at N: a replacement, with a higher fee if the network asks.
  - At most one transaction with nonce N can be mined, so nothing the wallet does can pay one intent twice, whatever an outcome, a receipt or a provider said.
- **Labels, not permissions.** The wallet shows each intent's state, read at the chain's **finalized** block F (both Ethereum and Gnosis expose one). A label authorizes no retry. Settling an intent on a label does end its record, though: its bytes are forgotten and its key freed, so a later send of the same operation is a new intent at a new nonce. A label must therefore be true of the one finalized chain ([Evidence for labels](#evidence-for-labels)):
  - **Paid:** one of the intent's own transactions is included in a block of the finalized chain, with status 1.
  - **Failed:** one is included there with status 0. It consumed N and executed nothing.
  - **Taken:** another transaction of the sender, in a block of the finalized chain, has nonce N. It may be a payment of this very intent signed elsewhere, so the payment may or may not have happened.
  - **Held:** anything else. A chain without a finalized block keeps its intents held, as does evidence deeper than the bound in rule 2. A held intent whose label can't be read for a day is shown as *Couldn't confirm* ([State history](#state-history)).
- **Failed and taken go back to the user.** The wallet explains what it knows and offers no retry. A new payment is the user's own act from the send screen: a new intent, with its own nonce and its own confirmation.
- <a id="evidence-for-labels"></a>**Evidence for labels.** Every read comes from a verified source: Myotis, Colibri, or a quorum of at least two agreeing endpoints. A quorum with m = 1 counts as Direct. Without such a source, an intent stays held.
  - **The core's labels carry this rule** (deviations `singleton-quorum` and `endpoint-dedup`): a quorum's reply is `verified`, with trust `level: "verified"`, only when m > 1, and its agreeing members are distinct endpoint references. A wallet that checks `level`, `achieved` and `m ≥ 2` therefore never counts one node's answer twice, nor a singleton quorum. Two references can still be one node behind two URLs; main's [configuration](#configuration) lists each host once for that reason.
  - **One finalized view.** Each read is agreed on its own, so two reads can be agreed by different endpoints, each with an honest node's own view: one lagging, one following an unfinalized fork. Mixing them can settle an intent on a fork's receipt (paid while the finalized nonce shows N unused), or read a lagging node's missing receipt as taken. A label therefore rests only on answers that don't depend on a node's view, tied to one finalized block F by its hash. Agreed by any pair that includes one honest node, such an answer is correct. These five rules are the contract:
    1. **The nonce at F.** Read the sender's nonce as `eth_getTransactionCount(sender, { blockHash: F.hash })` (EIP-1898). Every terminal label needs it past N. A node or chain that refuses the block-hash parameter leaves the intent held.
    2. **Inclusion on the finalized chain.** A receipt counts only if its block hash lies on the finalized chain. A walk of headers from F's hash along `parentHash`, down to the receipt's height, establishes that.
       - Headers may be fetched by number, in parallel, each checked against its child's `parentHash`. A header that differs is fetched again by that hash.
       - Verified headers never change, so a client keeps them per chain, shares them among the chain's intents, and extends them each time F moves.
       - The walk is bounded (8192 headers in freedom-browser). Evidence deeper than that leaves the intent held, recorded as unverifiable.
       - **What is retained is bounded too:** per chain, only the window from F down to F − 8192, and only each header's number, hash and `parentHash`. Headers below the window are evicted when F moves, and a chain with no held intents releases its headers.
       - **Re-anchoring:** a new F more than the window above the retained top doesn't link to it, so the segment restarts at the new F. An F older than the retained window, which a lagging agreeing pair can return, leaves the pass's intents held. So does an F whose hash differs from the verified header at its height. Evidence that would need headers outside the window stays held.
    3. **Taken needs positive evidence.** Locate the block that consumed N within those verified headers, by a binary search on the sender's nonce at each block's hash. Read that block with its transactions.
       - If the sender's nonce-N transaction there is none of the intent's hashes, the label is taken.
       - If it is one of them, the label is paid or failed from its receipt, under rule 2.

       The absence of receipts alone never yields taken.
    4. **Well-formed evidence.** Only an explicit `null` receipt means absence. Receipts and blocks must be well formed, with 32-byte hashes, and a block's number must be the height that was asked for. An undefined or malformed answer leaves the intent held.
    5. **Settlement against what was read.** A settlement is conditional on the intent's hashes (or revision) that the label was read for. That condition is checked in line with the record's other writes. If a replacement was committed meanwhile, even one still being written, nothing is settled, and the intent is read again.
  - **What a provider can do.** A dishonest provider, or a pair of them agreeing, can delay a label: withholding evidence keeps an intent held. Forging one takes every member of an agreeing pair lying.
  - <a id="state-history"></a>**State history** (decided, #94). Rule 1 and rule 3's search read the sender's nonce at a block's hash, which a node can answer only while it serves that block's state.
    - **Status:** decided (the user, 2026-10-22):
      - the search starts from a bracket, and uses Colibri's proven reads where Colibri covers them;
      - no block scan, and no state-serving or archive endpoint required beyond Colibri;
      - evidence out of reach leaves the intent held, shown as *Couldn't confirm* with its hashes and a block-explorer link;
      - the 8192-block bound stays;
      - the user may close an intent by hand only when the verified nonce at a finalized block is past N, under the locking of automatic settlement, with a durable retirement record and text that says closing proves nothing about the payment.

      The options weighed are kept below, as the decision's rationale.
    - **What nodes serve:** a node answers state queries for a window W of recent blocks. W depends on the client and its configuration: geth keeps the state of the last 128 blocks by default, and some clients and configurations keep a longer queryable history or all of it. Myotis reads only at `latest`, so these reads come from Colibri, where it proves them, or from a quorum, both of whose agreeing members must serve them.
    - **Rule 1** fits a default window, with little room: F is about two epochs (64 to 96 blocks) behind the head on Ethereum, more while finality is delayed.
    - **Rule 3's search** reads the nonce at blocks as deep as the one that used N. The state is a need of that search, not of the evidence: the evidence is the sender's nonce-N transaction in a block of the verified chain. When the probed blocks fall outside every source's reach, the search fails and the intent stays held. That fails safe, but *taken* may then never be reached on public endpoints, and the intent's record, bytes and floor stay.
    - **The search,** as decided:
      1. **From the bracket.** The bracket is the last finalized block at which the sender's nonce was still below N: a verified read there, by its hash, gave a transaction count of at most N. It is kept (number and hash) with the intent's record.
         - **When it is taken:** on the tracker's first pass after the record is committed, and again on each pass while N is still unused at F, so it moves up.
         - **The search** for the block that used N runs above the bracket, up to F, over rule 2's verified headers.
         - **Its reach:** the deepest probe lies below the head by F's lag plus the blocks between the bracket and F, and must stay within W. At the tracker's 10-minute interval a bracket is about 50 blocks on Ethereum and 120 on Gnosis, which with F's lag already reaches past a 128-block window. So while it holds a broadcast intent with no terminal label, the tracker runs at its fast interval.
         - **It fails** when observations stop for long enough: the browser closed, a pass missed or failed, the system suspended, finality delayed.
      2. **Colibri, where it proves the reads.** The search's reads go through `chain.request` with trust, as every label's reads do, and the read order asks Colibri before the quorum. Where Colibri proves a read (the sender's nonce at a block hash, or a block with its transactions), its answer is evidence from as deep as its prover reaches, beyond the endpoints' W. At 3.0.3 that is the block alone: Colibri doesn't tie a nonce read to the requested block, so the router doesn't ask it ([Colibri](#colibri), Unbound answers). Where it doesn't, the read falls to the quorum, within W. Which reads Colibri proves, and how deep, is [open question 2](#open-questions).
      3. **No block scan.** The search reads one block with its transactions per intent: the one its probes located (rule 3). It never reads a range of blocks to look for the transaction.
      4. **No new endpoint requirement.** Nothing beyond Colibri has to serve historical state: no archive endpoint, and no endpoint chosen for its window. The quorum's endpoints answer what their window allows.
      5. **Couldn't confirm.** An intent whose evidence is out of reach stays held: its record, bytes and nonce floor stay, and later passes keep searching, so a source that reaches the evidence still settles it.
         - **When it is shown:** after a day of passes that couldn't read a label (a constant to tune): the verified nonce at F couldn't be read, or it is past N and the block that used N couldn't be found or verified within reach and rule 2's bound.
         - **What it shows:** the intent's nonce, its hashes, and a block-explorer link for each.
         - **Not an unmined intent:** one whose verified nonce at F is N or below isn't *Couldn't confirm*. It is offered sending again, or a replacement, as before.
      6. **The bound stays.** Evidence deeper than 8192 blocks below F stays out of reach (rule 2), whatever the source: neither Colibri nor an archive node changes that.
    - **The bracket is verified** like any header: both blocks are finalized, so the earlier one is an ancestor of F, which rule 2's walk checks. A bracket that doesn't verify is dropped, and the search falls back to the window. It is not secret.
    - **Closing by hand** (decided: offered). The wallet offers it on an intent shown as *Couldn't confirm*, only under the condition designed for it, which keeps the evidence rules that make forgetting safe:
      - **The condition:** the account's verified nonce at a finalized block F is past N (rule 1: from a verified source, by F's hash). N is then used on the finalized chain, so none of the intent's signed versions can be mined. Otherwise the offer isn't shown.
      - **The locking:** the same as automatic settlement's, rule 5's fencing: under the account's reservation lock, and conditional on the revision the user saw. A replacement committed meanwhile, even one still being written, closes nothing, and the intent is read again.
      - **The retirement record:** closing writes a durable retirement record (atomically, with fsync) that keeps the intent's hashes and says it was closed by hand, so a recovery can't revive it. The bytes are forgotten, as at any settlement.
      - **The text** says plainly that closing proves nothing about whether the payment was made: one of the intent's own transactions, or a copy signed elsewhere, may have paid. For example: "We couldn't confirm whether this payment went through. It can no longer be sent. Check the explorer to see what happened."
    - **Options weighed.** They combine, and the decision takes bracketing first, Colibri, and staying held:
      - **State-serving members** (adopted for Colibri only): Colibri, where it proves these reads, or agreeing endpoints whose W reaches the probed blocks. Few reads, but most public endpoints don't qualify, and the user or the registry would have to pick ones that do. The decision requires no state-serving or archive endpoint beyond Colibri.
      - **Bracketing** (adopted, first): it costs nothing more, and works while an observation is recent enough (above).
      - **Block scan** (rejected): read the verified blocks between the bracket, or F − 8192, and F with their transactions, and look for the sender's nonce-N transaction. Nodes serve block bodies without historical state, and each block would be checked against the verified header chain (rule 2). But it costs up to 8192 blocks with transactions per scan, from every agreeing member, which on Ethereum is gigabytes for the whole window. One scan would serve every held intent of the chain, bounded per pass, resumable and cancellable. The user rejected downloading gigabytes.
      - **Stay held** (adopted, as *Couldn't confirm*): the record, its bytes and the nonce floor stay, and the wallet says it couldn't confirm.
    - **Tests,** required of the implementing PR (freedom-browser, step 5), against a scripted chain and a fake clock:
      - **Bracketing:**
        - the first pass after the record is committed takes the bracket (number and hash) where the verified count at F is at most N, and later passes move it up while N is unused;
        - once N is used, the search runs above the bracket and labels the intent paid, failed or taken from probes within W;
        - a bracket that doesn't verify (its hash isn't the verified header's at its height, or it isn't an ancestor of F) is dropped, and the search falls back to the window;
        - probes beyond W (the endpoints' missing-state errors) leave the intent held;
        - the tracker runs at its fast interval while a broadcast intent has no terminal label, and returns to its normal one after.
      - **Colibri:**
        - with a prover, and Colibri proving the reads, the search reaches a block beyond the endpoints' W and labels the intent;
        - with no prover, Colibri out of the read order, Colibri failing, or a read Colibri doesn't prove, the read falls to the quorum, within W;
        - a Direct answer, or a quorum with m = 1, never counts as evidence.
      - **No block scan:** the search requests at most one block with its transactions per intent, the one its probes located.
      - **The bound:** evidence at F − 8192 settles the intent; at F − 8193 it stays held.
      - **Couldn't confirm:**
        - with the verified nonce at F past N and the block that used N out of reach, the intent shows *Couldn't confirm*, with its nonce, its hashes and an explorer link for each, after a day of failed passes, and not before;
        - likewise when the verified nonce at F can't be read for a day; then closing by hand isn't offered;
        - an intent whose verified nonce at F is N or below is never *Couldn't confirm*, and is offered sending again and a replacement;
        - its record, bytes and floor stay, and a later pass that reaches the evidence labels and settles it.
      - **Closing by hand:**
        - offered only when the verified nonce at F is past N: not when it is N or below, not when it came from Direct or a quorum with m = 1, and not when it couldn't be read;
        - it takes the account's reservation lock, and a replacement committed meanwhile, one still being written included, closes nothing;
        - its retirement record is durable: with a crash at each step and a restart, the intent is either still held or retired with its hashes, never revived;
        - its confirmation shows the text that closing proves nothing about the payment, pinned in the test.
- **Records.** Each intent has a durable record in main, separate from the display history, which can be cleared: `{ intent_id, chain_id, sender, nonce, hashes }`. Every hash in it was signed at that one nonce: main decodes each signed transaction before committing it and refuses one whose nonce, chain, sender or hash differs.
  - **What else it holds:** each hash's signed bytes, and the intent's unsigned fields and origin. Then "send again" needs neither the vault nor a device after a restart, and a replacement at N reuses the confirmed content. They are written with the record (mode 0600), never logged, and deleted when the intent settles.
  - **Committed first:** the record, with each new hash, is committed (written atomically, with fsync) before those bytes are handed to a broadcaster.
  - **Kept** until the intent is paid, failed or taken at finality, or closed by hand ([State history](#state-history)), and never removed by clearing the history.
  - **Handoffs are recorded too.** Before main hands an intent's bytes to a broadcaster, it commits a handoff line naming that broadcast, and later its outcome. A handoff with no recorded outcome (a lost reply, a crash, the core dying) stays possibly sent for good: no later result can clear it.
  - **Void, the one exception:** the user may void an intent only when all of these hold.
    - **Every handoff closed `not_sent`:** every handoff of every one of its hashes has a recorded outcome of `not_sent` (main's `not_sent`, Myotis's `{ not_sent }`, or an attempt the core never sent).
    - **All in this process:** all of those handoffs and outcomes happened in this run of main. An intent recovered at startup is never eligible, because a crash or a restored older copy of the records can hide a handoff. A recovered intent is sent again instead.
    - **The highest nonce:** no other held intent of the account has a higher nonce. Freeing N below a held N+1 would strand N+1, which can't be mined until N is used.
  - **What voiding does:** frees N and forgets the bytes. Nothing was sent, so no copy can be mined, and a later intent at N can't pay twice.
  - **What keeps the record:** any other outcome, `rejected` included, since a refusal proves only that the nodes it reached refused it ([Refusals](#refusals)).
  - **Fencing:** voiding takes the account's reservation lock and is final. A send-again or replacement of that intent takes the same lock, and refuses a voided intent. So a retry already under way can't revive it, and a void can't race a retry.
  - **Identity:** `intent_id` is created when the user confirms a send, and retries carry it.
  - **After a restore,** a profile without records has nothing to retry. A request that arrives again (the same dApp call) is a new intent, for the user to confirm.
- **Reservations.** Nonces are reserved per `(chain_id, sender)` under one lock in main, from reading the `pending` count to committing the record. That includes a pending device approval, so two callers can't take the same nonce.
  - **The first free nonce:** a new intent takes the `pending` count, as today, but at least one above every nonce a held intent of that account has.
  - **The floor's cost:** a held intent that never reached the network (a crash before its broadcast, or a refusal) leaves a gap. Later sends wait behind it until it is sent again, replaced or taken, or, within the narrow conditions above, voided. Main therefore shows held intents, offers "send again" for each, and warns on a new send that would sit behind one.
  - **Send again and replacements** take the account's lock too, but never read `pending`: they keep the intent's N.
  - **Release:** a reservation whose signature never happened (the user rejected it on the device) is released, since no bytes exist.

### Main's record

The core can die mid-broadcast: an exit, the watchdog, a protocol error. Main therefore keeps its own record of every `chain.broadcast` in flight: the hash, and whether any attempt is possibly sent.
- **Marking:** main's executors mark the record when they start an exchange whose body is an `eth_sendRawTransaction` of that raw transaction, or a Myotis `broadcast` of it.
- **No reply from the core:** main reports `uncertain` if the record is marked, and `not sent` otherwise. Main never reports `rejected` on its own. Under the wallet's rule, neither can lead to a second payment.
- **The wallet** treats `uncertain` as sent-but-unconfirmed. It records the hash and tracks the receipt as for any send, and offers only what the rule allows. Its text and UI are a [follow-up](#open-questions).

## Fee quotes

`chain.fee_quote` follows `getFeeQuote` with main's #749 fee headroom ([Main's #749](#mains-749), the reference patch `fee-headroom`), except in Direct's step, which B changes (deviation `fee-combination`, [B](#b-combining-directs-quotes)). It walks the read order with no capabilities, exclusions, bypass or Myotis slots.
- **Myotis** answers both components in one operation.
- **Direct** asks an endpoint for both, and for its block when its hint is unusable (below). Today it walks them one at a time, and the first quote that answers wins; with B, it asks up to three at once and combines their quotes.
- **Other sources** make two requests, and a third for their block when the hint is unusable.
- **A source's quote** (`feeQuote`), from its gas price G and its priority hint P:
  - **A usable hint** (0 ≤ P ≤ G) prices it: EIP-1559, with base = G − P and P as its tip.
  - **An unusable one** (missing, negative, or above G) never makes the quote legacy on its own. The source's own latest block prices it, `eth_getBlockByNumber` with `["latest", false]`:
    - **Whose block:** Direct's from the same endpoint, Colibri's and the quorum's from that source, each one more request after the hint's. Myotis serves no blocks, so its block is a read through the router's read path ([Myotis's block](#myotiss-block)).
    - **A block with a base fee:** EIP-1559 at that base fee, with the source's own tip suggestion max(G − base, 0).
    - **A block without one** (`baseFeePerGas` missing or null, a chain without EIP-1559): legacy.
    - **A block read that fails** (the read's error, a result that isn't an object, a base fee `BigInt` can't read, or a negative one): no quote from that source. It leaves a legacy quote, headroom included, as the walk's last resort (below).
  - **A priority fee `BigInt` can't parse** (such as `-0x1`) fails that source's quote, and Direct moves on to its next endpoint (`boundary-fee-direct-priority-unparseable`).
  - **The headroom,** on every quote:
    - **The tip floor:** `MIN_PRIORITY_FEE_WEI`, 0.05 gwei (50,000,000 wei). An EIP-1559 quote's tip is max(its tip, the floor): a tip of a few thousand wei gives a builder no reason to include the transaction.
    - **EIP-1559:** `baseFee` is the base, `maxPriorityFeePerGas` the floored tip, `maxFeePerGas` 2·base + tip (the 2× base-fee cap: just under six blocks of maximum base-fee growth, 1.125⁶ ≈ 2.03), and `effectiveGasPrice` base + tip.
    - **Legacy:** `gasPrice` and `effectiveGasPrice` are ⌊G·125/100⌋ + the floor. A legacy transaction pays its whole gas price, so its margin is smaller. The 25% is main's chosen margin: slightly less than two blocks of maximum base-fee growth (1.125² = 1.265625), or a market move on a chain without a base fee.
    - **Why:** a quote signed at the raw gas price puts the fee cap on the base fee, and the transaction is dropped as soon as the base fee rises (#749).
  - **Decimal strings,** `verified` for myotis and quorum, not colibri (main's #1046: Colibri doesn't serve `eth_gasPrice`); a quorum's only when its m is more than 1 (deviation `singleton-quorum`). A Myotis quote priced from a block also names that block's source, `baseFeeSource` (its last key), and is `verified` only if that read was.
- **The last resort** (main's `legacyFallback`): the first source in the walk whose block read failed leaves its legacy quote. Any later source's quote wins over it. With none, the walk replies with it, before any error. A block failure's own text is therefore never in a reply.
- **Widths** (deviation `bigint-width`): a block's base fee is read as `BigInt` reads it, and one wider than 4096 bits as a decimal fails the block read. The headroom's fields can print two bits wider than an accepted value.

Vectors pin the boundaries: a usable hint, the floor, a block with and without a base fee, a failed one, and the last resort. Whether a derived base fee and a "verified" Myotis fee are right is a product question, not a parity one.

### Myotis's block

A Myotis estimate whose hint is unusable is priced from a block that Myotis can't serve. The block is `request(chainId, 'eth_getBlockByNumber', ['latest', false])`, as the router makes it: a read with the read path's order, capabilities and fallthrough. Myotis's own adapter refuses the method, as it does any read its addon doesn't serve, and the read goes on to the next source. It runs within the fee quote's request, with its deadline and budget.
- **Its source and trust:** the read's result names the source that served it. The quote's `baseFeeSource` is that source, and its `verified` is Myotis's `verified` and the read's.
- **Why it is safe to mix:** the quote's tip comes from Myotis, and its fee cap from 2·base. That covers the base fee doubling, so a block a little behind or ahead of Myotis's head still prices a transaction that can be included.
- **Never A's header:** a base fee read this way is a quote's, and is never taken for [A](#a-the-check-at-confirmation)'s verified header.

### Plausibility (decided, #92)

**Status:** decided (the user, 2026-10-22):
- **A,** the cap at confirmation, with a threshold relative to the current network fee, not a fixed amount or the value sent;
- **B,** widened from two endpoints to several, keeping the tightest constraints.

C isn't adopted as a cap on quotes, and D isn't adopted.

**Tightened in #109's review** (2026-10-22):
- where a verified header shows the chain takes EIP-1559, mixed quotes combine as EIP-1559;
- a reference that is one endpoint's quote never permits auto-approval.

**Amended for main's #749** (the user, 2026-10-23): the core's quotes carry main's headroom ([Fee quotes](#fee-quotes)). B combines each endpoint's quote with its headroom, and A's R carries the tip floor from main's pin bump to those quotes ([B](#b-combining-directs-quotes), [A](#a-the-check-at-confirmation)).

The options weighed are kept below. [B](#b-combining-directs-quotes) and [A](#a-the-check-at-confirmation) specify what was adopted.

- **Today** the only checks are a gas price above 0, a priority fee at most the gas price, and the 4096-bit width. Nodes rarely agree exactly on `eth_gasPrice`, so the quorum usually misses and Direct quotes, from one endpoint (`router-fee-quote-direct-same-endpoint`).
- **What one endpoint can do:** answer both values with 1e18 wei. The quote becomes EIP-1559 with base fee 0 and a priority fee of 1e18 wei per gas, about 21,000 ETH for a plain transfer, all of it a tip. A node refuses a transaction the sender can't cover, so the real risk is a smaller inflation: ten or fifty times the going rate, which the user pays in full and may not notice.
- **What the wallet shows:** the send screen and a dApp's transaction show an estimated fee, the gas limit times the quote's effective gas price. Nothing says the quote came from one endpoint, or that it is far above the chain's recent fees.
- **Provenance isn't plausibility.** A quote's `verified` names its source (Myotis or a quorum; never Colibri, which doesn't quote since main's #1046), not a check of its value. An honest source can be far off during a spike, and fees can reach a transaction without any quote: a dApp supplies them, or a replacement raises them.
- **Options:**

| Option | Bounds it | Cost |
|---|---|---|
| **A. A cap in the send path (main):** before every signature of a transaction, the confirmation shows the most it can cost (gas limit × max fee per gas, or × gas price) and asks again above a threshold | every transaction the wallet signs, whatever its fees' source: a quote (verified or not), fees a dApp supplied, a replacement. A send above the threshold is never auto-approved | a threshold per chain (absolute, or relative to the value sent): product |
| **B. Two endpoints, the tighter constraints (core):** Direct asks a second endpoint where one exists, and combines the two quotes' constraints (below) | if one of the two is honest and answers, and both quotes are of one type, the transaction never pays more per gas than the honest quote's would at the same base fee, and a dishonest one can only underquote, which delays the payment (it can be replaced at the same nonce). With mixed types only the gas price is bounded, unless a verified header shows EIP-1559 ([B](#b-combining-directs-quotes)) | a second exchange per quote; a deviation from `requestDirectFeeQuote`'s single endpoint; a new replay scenario and a changed one |
| **C. A reference (core):** cap the priority fee by `eth_feeHistory` percentiles and the max fee by the latest block's `baseFeePerGas` | only with a verified, independent reference (below); otherwise a consistency check | several reads per quote; `latest` reads that disagree across nodes; a deviation |
| **D. A configured ceiling (main → core):** the snapshot carries a per-chain maximum fee per gas, and a quote above it fails | quotes only: not fees a caller supplies, nor the gas limit | a number per chain, which a custom chain has no good default for |

- **C's reference.** It bounds a quote only if it is verified and independent of the quote: read from Myotis, from Colibri where it proves those reads, or from a quorum of at least two distinct endpoints, and never from Direct, which may be the quoting endpoint itself. Quorums on `latest` often miss, and a chain without EIP-1559 has no base fee: then C either fails the quote or leaves it to A. Read from the quoting endpoint, C is only a consistency check, which catches a broken node, not a dishonest one.
- **The decision: A owns the problem, and B hardens the core's quotes.** A is the last step before a signature, and covers every transaction, not just quotes. Neither proves a fee honest: B narrows what endpoints can do to a Direct quote, and A's ratio is a confirmation heuristic.

#### B: combining Direct's quotes

Deviation `fee-combination`. A fee quote's Direct step (today's `requestDirectFeeQuote`) asks several endpoints and combines their quotes. Myotis and the quorum quote as [Fee quotes](#fee-quotes) says, headroom included. Colibri doesn't quote: it doesn't serve `eth_gasPrice` (main's #1046).

**Amended for main's #749** (the user, 2026-10-23): each endpoint's quote carries main's headroom before it is combined, its own block prices an unusable hint, an endpoint whose block read fails counts as failed, and the mixed rule without a verified header takes the lowest raw gas price, then the headroom once.
- **Collection:**
  - **Endpoints:** the chain's `rpc` endpoints in registry order, the quorum's included, as today's Direct quote.
  - **Three at once:** it starts the first three. Each asks `eth_gasPrice`, then, once that has answered, `eth_maxPriorityFeePerGas`, and, when that hint is unusable, its own latest block (`eth_getBlockByNumber` with `["latest", false]`). Each exchange has its own `configured`. Each endpoint's quote is a source's quote ([Fee quotes](#fee-quotes)), headroom included:
    - a failed, missing, negative or too-high priority hint prices the quote from the endpoint's block: EIP-1559 where the block has a base fee, legacy where it has none;
    - a failed gas price, a non-positive one or an unparseable priority hint fails that endpoint;
    - so does a failed block read, which leaves the endpoint's legacy quote as a last resort (No quote, below).
    - **Answered:** an endpoint has answered once its quote is complete, its block read included. The cutoff counts from the first such answer.
    - **Memory:** the gas price is read as it arrives, and only its value, or the codec's error, is kept while the hint is asked for. Likewise, of a block, only its base fee is kept. Three raw answers, each up to the answer cap, are never kept across those exchanges, so large valid answers can't take the request over its budget and discard a quote that answered. An unreadable gas price still fails its endpoint once the hint's exchange has ended, with the same requests and error as today's codec.
  - **Replacement:** until a quote has answered, an endpoint that fails is replaced by the next one not yet asked, so every endpoint can still be reached, as today's walk does. A failed block read is a failure: main's walk moves on from it too. Once one has answered, no endpoint starts. A tick's answers count before its failures: a failure in the tick a quote answered isn't replaced. An error, and a last resort, are kept only while no quote has answered.
  - **Cutoff:** collection ends when no started endpoint is still running, or 1 s after the first quote answered, whichever is first. Outstanding exchanges are then cancelled, and an endpoint still waiting for any of its answers, its block's included, hasn't answered. The cutoff goes first in its tick: an answer in that tick is left out, as for a deadline.
  - **A header, for mixed quotes:** where the chain has a prover and its read order includes `colibri`, the collection also starts the verified header read that [A](#a-the-check-at-confirmation)'s evidence uses.
    - **When it is used:** only if the answers are mixed. The combination then waits for it, within Colibri's budget.
    - **Otherwise** nothing waits for it, and its outcome is dropped when it arrives (verifier operations hold their slot until main's reply).
    - **Its age doesn't matter here:** a base fee in a verified header shows the chain takes EIP-1559 transactions.
  - **No quote:** with every endpoint failed, Direct fails with the last error to arrive (in one tick, the higher registry index's). With no endpoint it is today's `No RPC endpoint configured`, and no header is read.
    - **A last resort:** when some of those endpoints failed only at their block read, Direct's failure carries a legacy quote: ⌊G*·125/100⌋ + the floor, G* being the lowest of their gas prices, with `answered` the number of those endpoints. That number can be more than three, since failures were replaced. The walk keeps it as it keeps any source's last resort ([Fee quotes](#fee-quotes)): an earlier source's is kept first, and any later source's quote wins over it.
  - **Deadline, cancel and reconfiguration** work as for any fee quote ([Deadlines](#deadlines), [Cancellation](#cancellation), [Generations](#generations)): the request ends, and every outstanding exchange is cancelled.
- **Combination.** Each answered quote is read as two constraints, a max fee per gas M and a priority fee P, as the endpoint's own quote signs them, headroom included. An EIP-1559 quote gives its `maxFeePerGas` (2·base + tip) and its floored tip; a legacy quote's signed gas price G' (⌊G·125/100⌋ + the floor) gives M = P = G'. Under EIP-1559 a transaction pays min(M, base fee + P) per gas.
  - **The headroom first, then the minima:** the floor, the 2·base and the 125% are all monotone, so the lowest of the endpoints' signed values is what the headroom of their lowest would be, and each constraint keeps its bound. M ≥ P still holds after the minima, since each endpoint's M is at least its P, which is at least the floor.
  - **Not the raw minima:** a quote derives M = 2·base + tip, so the lower gas price with the lower tip can raise M. G = 100, P = 10 gwei gives M = 190 gwei; a second answer of G = 100, P = 9 gwei makes the minima of G and P give M = 191 gwei.
  - **All EIP-1559:** EIP-1559, with the lowest M and the lowest P (which is never above that M).
  - **All legacy:** legacy, at the lowest signed gas price, which is the headroom of the lowest raw one.
  - **Mixed** (an endpoint's block had no base fee), **where EIP-1559 is verified,** that is, the header read has a base fee: EIP-1559, under the all-EIP-1559 rule, a legacy quote counting as M = P = G'. So the lowest M and the lowest P.
  - **Mixed, otherwise** (no prover, Colibri out of the read order, a failed or malformed header, or one without a base fee): legacy, at the lowest raw gas price G* of all the quotes (each endpoint's `eth_gasPrice`, an EIP-1559 quote's included), with the headroom applied once: ⌊G*·125/100⌋ + the floor.
    - **Not the lowest `effectiveGasPrice`:** a legacy quote's already carries the headroom, and an EIP-1559 quote's (base + tip) doesn't. The lowest would be headroom-free, and a legacy transaction signed at it has its fee cap on the base fee, which is #749's failure.
    - **Why legacy:** a block without a base fee from one endpoint, against blocks with one from the others, doesn't show which the chain is.
  - **One answer:** that quote, unchanged: the endpoint's own, as main's #749 quote would be.
  - **Mixed is now rare:** a missing hint prices from the endpoint's own block, so it gives EIP-1559 wherever that block has a base fee. Answers are mixed only when an endpoint answers a block without one; one whose block read fails has failed (above).
- **What it guarantees,** when an honest endpoint answers before the cutoff:
  - **All EIP-1559, all legacy, or mixed where EIP-1559 is verified:** at every base fee, the transaction pays per gas at most what the honest quote's own transaction would, headroom included, and can cost at most what that one could. Inflating the fee takes every answering endpoint. A dishonest or broken one can only underquote, which delays the payment; it can be replaced at the same nonce.
    - **A block's base fee** is the endpoint's own word, unverified. It prices only that endpoint's quote, so it can't raise the lowest M above an honest endpoint's.
  - **The boundary case** (in gwei): an honest EIP-1559 quote G = 100, P = 1 (base 99, M = 199) and another endpoint's legacy G = 1000 (signed 1250.05), its block without a base fee. Where EIP-1559 is verified, they combine to EIP-1559 with M = 199 and P = 1. If the base fee falls to 1 before inclusion, the transaction pays 2 per gas, as the honest one would.
  - **Mixed, otherwise:** the raw gas price it takes is at most an honest endpoint's, and the headroom is applied to it once. That bounds the gas price, not the cost. A legacy transaction pays its whole gas price at any base fee, where an honest EIP-1559 one pays less as the base fee falls, so the result can cost more than the honest quote's transaction could: an honest G = 100, P = 90 gwei (M = 110) can combine to legacy at 125.05.
    - **Forcing legacy** takes an endpoint that answers a block without a base fee, not just one that withholds its hint: a missing hint prices from the endpoint's own block. Where Colibri's header shows a base fee, mixed answers combine as EIP-1559 anyway.
    - **In the boundary case** without a verified header, the quotes combine to legacy at G* = 100, signed 125.05, which pays 125.05 per gas at a base fee of 1.
    - A doesn't flag this: at confirmation the gas price is the network's current one, with the headroom a legacy quote always signs.
  - **One answer:** no bound. The quote is that endpoint's, as today, and A judges it.
- **The reply** keeps today's shape and key order, with one key added after `verified`: **`answered`**, the number of endpoints whose quotes were combined (1 to 3; a last resort's can be more). `answered: 1` is the single-source marker. `source` stays `direct`, and `verified` stays `false` however many agree. Other sources' quotes keep today's shape exactly, without `answered`.
  - **Legacy:** `gasPrice` and `effectiveGasPrice` are the combined, signed gas price.
  - **EIP-1559:** `maxFeePerGas` is M and `maxPriorityFeePerGas` is P, exactly, since they are what is signed. `baseFee` is ⌊(M − P)/2⌋ and `effectiveGasPrice` is `baseFee` + P, that is ⌊(M + P)/2⌋: estimates for display, never above any answering endpoint's `effectiveGasPrice`, which is (Mᵢ + Pᵢ)/2.
  - **The relation `maxFeePerGas = 2·baseFee + maxPriorityFeePerGas`** can't survive independent minima. Gas prices of 1,000,000,000 wei with hints of 60,000,001 and 60,000,000 give M = 1,939,999,999 and M = 1,940,000,000. They combine to M = 1,939,999,999 and P = 60,000,000, where (M − P)/2 would end in .5 wei. The quote reads `baseFee` 939,999,999 and `effectiveGasPrice` 999,999,999, so 2·`baseFee` + P is M or one less. With one answer, M − P is twice its base, and every field is main's.
- **Tests,** required of the implementing PR ([Replay](#replay) lists the scenarios it changes):
  - **The combination:** codec vectors, `fee_combinations` in `vectors/chain.json`. Each endpoint's quote comes from the patched reference ([Main's #749](#mains-749)); the reference has no combination, so the combined values come from this text. They include the headroom on every input, block-priced quotes, and the mixed trap without a verified header: an EIP-1559 quote whose `effectiveGasPrice` is below a legacy quote's signed gas price, combining at the headroom of the lowest raw gas price.
  - **The collection:** machine tests, named `boundary-fee-combine-*`:
    - three successes;
    - independent M and P minima, M − P odd included (hints of 60,000,001 and 60,000,000 wei at one gas price), and the raw-minima trap (100/10 with 100/9 gwei gives M = 190 gwei, not 191);
    - the headroom: a tip under the floor on one endpoint, and a gas price under the floor;
    - a hint priced from the endpoint's block: with a base fee, without one (mixed), and a block read that fails (the endpoint replaced, and its quote left out);
    - every answering endpoint failing at its block: the last resort, its `answered`, and a later source's quote winning over it;
    - all legacy;
    - mixed with a verified header (the boundary case pays 2), and mixed without one (it pays 100): no prover, Colibri out of the read order, a failed or malformed header, a header without a base fee;
    - mixed, with the header arriving after the collection ends; and a header read whose outcome is dropped when the answers aren't mixed;
    - partial failures: one fails and two combine; a failure replaced before any answer, and not in the tick a quote answered; an unparseable priority hint on one endpoint; an unreadable gas price failing its endpoint after the hint;
    - memory: gas prices and hints near the answer cap on several endpoints at once, within the request's budget;
    - all failing, with the last error;
    - singletons: one endpoint configured, and one of three answering;
    - the cutoff: a third answer after it is cancelled and left out, an endpoint whose priority exchange, or block read, is outstanding at it is left out, an answer in its tick, and the block read's own `configured`;
    - races: the deadline, a `cancel` and a configuration change while exchanges are outstanding.

#### A: the check at confirmation

A runs in main, at the confirmation before every transaction signature: a send the user starts, a dApp's, a replacement, a Ledger signature. Broadcasting the same signed bytes again signs nothing, so A doesn't run for it.
- **What it shows:** the most the transaction can cost, its gas limit × max fee per gas (× gas price, if legacy).
- **The threshold is relative to the current network fee.** A fixed amount per chain can't follow congestion pricing, and a ratio to the value sent means nothing for the many transactions that send no native value.
- **The check:** the confirmation asks again when the transaction's max fee per gas (its gas price, if legacy) is above about 3·R, R being the reference below. It names the ratio ("20× today's network fee"), and such a send is never auto-approved. The multiple is tuned against measured fee spikes before release.
- **Whatever set the fee:** a quote from any source, a dApp's fields or a replacement. The transaction is judged against the same R, which never comes from the transaction itself.
- **The evidence** comes from **`chain.fee_reference`** `{ chain_id, deadline_ms }`, a new core request. It doesn't depend on how the transaction got its fees, or whether any quote was made.
  - **Its rules:** a fee quote's, for admission, deadline, cancel, generation, reply fencing and budget.
  - **Its two parts** run at once.
  - **Only Colibri supplies the verified base fee today.** A Myotis head operation is a follow-up, and needs Myotis support (below).
  - **A verified header:** where the chain has a prover and its read order includes `colibri`, Colibri's `request` operation for `eth_getBlockByNumber` with `["latest", false]`, a method Colibri proves (its light client polls it for the head).
    - **The header** is the result's `number`, `timestamp` and `baseFeePerGas`, which must be quantities. A failed, malformed or `undefined` answer gives no header. A header without `baseFeePerGas` (a chain without EIP-1559) has no base fee.
    - **Myotis** has no operation that returns a header ([Verified operations](#verified-operations)). Its `fee` estimate is a gas price and a priority fee. The base fee a quote derives from them (gas price − priority), Myotis's or any source's, is never taken for a header's.
    - **A later Myotis source:** an operation returning Myotis's verified head (number, timestamp, base fee) would make Myotis a second source of headers. It needs Myotis support, and is a follow-up.
  - **B's quotes:** B's collection, run for the reference itself, where the chain's read order includes `quorum` or `direct`, the sources that reach those endpoints. It runs even when an earlier source (Myotis, Colibri, the quorum) quoted the transaction, and it never asks those sources. Its mixed rule uses this request's own header read.
  - **The reply:** `{ header, lowest_priority, quote, generation }`, numbers as decimal strings:
    - `header`: `{ source: "colibri", number, timestamp, base_fee }`, with `base_fee` null on a chain without one; or null;
    - `lowest_priority`: the lowest priority fee among B's EIP-1559 quotes, block-priced ones included: their floored tips, so never below the floor. Null when none is EIP-1559;
    - `quote`: B's combined quote, with `answered`. When every answering endpoint failed at its block read, Direct's last resort, with its `answered`. Null when no endpoint answered.
  - **Failures:** a part that fails is null. The request fails only as a fee quote can (`deadline`, `cancelled`, `busy`, `budget`, or `reconfigured` after main's one resend), and main then has no reference.
- **The reference R,** per gas, computed by main from the reply:
  1. **Verified:** the header has a base fee B and is fresh, its `timestamp` within 60 s of main's clock either way. R = 2·B + `lowest_priority`, or, when that is null (all of B's quotes legacy on an EIP-1559 chain, or none answered), 2·B + `MIN_PRIORITY_FEE_WEI`: what any type-2 quote signs at that base fee. Until main's pin bump to floored quotes, it is 2·B there (The headroom and R, below).
  2. **Combined quote:** otherwise, the combined-quote fallback, when B's combined quote is at most 60 s old. R is its `maxFeePerGas`, or its `gasPrice` if legacy. It applies with no prover, Colibri out of the read order or failing, a malformed or stale header, or a chain without EIP-1559. B's quote carries the headroom, so a Direct quote compared with it has a ratio of about 1, and on a legacy chain R is the ⌊G*·125/100⌋ + floor the transaction signs.
     - **The quote's age** counts from the moment main sent the `chain.fee_reference` that returned it, not from the reply's arrival. The quote was made after that moment, so its true age is never more.
     - **Everything after counts:** the time the request spent waiting for its header, the transport, and any time main holds the reply.
     - **A slow header part** can therefore deliver a quote that is already too old. If B finishes at 0.1 s and the header fails at 60 s, the quote is past 60 s by the time the reply is used, and this branch doesn't apply.
  3. **None:** otherwise, or when R is 0.
  - **No reference:** the confirmation shows the most the transaction can cost, says it couldn't be compared, and the send isn't auto-approved.
  - **One endpoint's reference:** when R is a combined quote with `answered: 1`, it is that endpoint's word, and a Direct quote from it has a ratio of 1 against it. The confirmation still compares and shows the ratio, and a send above the threshold is still asked again. But no send judged against it is auto-approved: A can't judge it reliably. On a chain with one RPC endpoint and no verified header, no send is auto-approved.
  - **A spike before signing:** the check uses evidence at most 60 s old at the moment of approval, by the user or automatically. A header's age comes from its `timestamp`, a quote's from its request's start. Older evidence is gathered again before the signature, and the user is asked again if the new R puts the send above the threshold.
    - **Reused evidence**, for a later approval or for another transaction's confirmation, keeps those ages.
    - **Evidence gathered again** has a new request start.
    - **A rising base fee** raises R with it.
    - **During a spike** 2·B is headroom, not a forecast. A transaction quoted after the evidence was gathered can be asked about though it would pay little. The multiple and the 60 s are tuned together.
    - **Headroom against the threshold:** R's 2·B is the same 2× base-fee cap a quote signs, so neither flags the other. The 3× multiple has only to absorb the tip spread and the 60 s of drift.
  - **A wrong clock** makes every header stale; R then falls back to the combined quote.
- **The headroom and R** (amended for main's #749, the user, 2026-10-23):
  - **Why R carries the floor:** every quote signs a tip of at least the floor. On a chain with a base fee of 0.001 gwei and a market tip of 0.001 gwei, a quote signs M ≥ 2·0.001 + 0.05 = 0.052 gwei. Against R = 0.003 gwei (an unfloored tip) that is about 17×, and against R = 0.002 gwei (2·B alone) about 26×: every quoted send would be asked again.
  - **The rule:** `lowest_priority` is the lowest floored tip ([`chain.fee_reference`](#a-the-check-at-confirmation), above), and R = 2·B + `MIN_PRIORITY_FEE_WEI` when it is null. Both use the one constant the quotes use, 0.05 gwei.
  - **When it lands:** with the core release whose quotes carry the floor, at main's pin bump to it, not before. While quotes carry no floor, a floored R loosens A on low-base-fee chains: in the example, a quote 17× today's fee would pass. Once they carry it, any fee up to 3·(2·B + floor) passes there, a dApp's included; that cost comes with the floor itself.
  - **The header stays independent:** a Myotis quote priced from a block the read path read ([Myotis's block](#myotiss-block)) is never taken for A's header. The verified branch still needs Colibri's.
- **What A detects:**
  - **Verified:** a max fee above about 3·R, whoever set it: an inflated base-fee part, a dApp's fee, a replacement's.
    - **Its priority part** comes from B's quotes. A tip that every answering endpoint inflates moves R with it, and isn't detected ([Open questions](#open-questions) 10).
    - **An endpoint that underquotes** can lower R. That costs a question, never a payment.
  - **Combined quote:** R comes from the same endpoints, combined the same way, as a Direct quote. A quote they all inflate has a ratio near 1, so this fallback can't detect inflation of that quote.
    - **What it still detects:** fees set elsewhere far above the endpoints' quotes, a dApp's, a replacement's or another source's.
    - **With one answering endpoint,** R is that endpoint's word, so nothing judged against it is auto-approved (above).
  - **Mixed types without a verified header:** B's legacy excess is below the honest gas price, so it stays within the threshold whichever R applies. Where a header is verified, B combines mixed quotes as EIP-1559, and there is no such excess.
  - **Not a proof:** the ratio is a confirmation heuristic, not proof that a fee is honest.
- **Tests,** required of the implementing PRs:
  - **The core's machine tests for `chain.fee_reference`:**
    - header and quotes;
    - an earlier source's success: a read order that starts with Myotis still gets Colibri's header and B's quotes, with no Myotis `fee`;
    - no prover; Colibri out of the read order; no `quorum` or `direct` in it;
    - Colibri failing or malformed; a header without `baseFeePerGas`;
    - the headroom: `lowest_priority` floored, a block-priced EIP-1559 quote's tip included, and Direct's last resort as the reference's quote;
    - the deadline, a `cancel` and a configuration change.
  - **Main's tests for A** (freedom-browser, step 5):
    - fees from a Myotis, quorum and Direct quote, a dApp's EIP-1559 and legacy fields, and a replacement, each judged against the same R (there is no Colibri quote since main's #1046);
    - the threshold, at and just above 3·R;
    - all-legacy quotes on an EIP-1559 chain (R = 2·B, and 2·B + the floor from the pin bump that brings floored quotes), and a legacy chain (the combined quote);
    - from that pin bump, a low-base-fee chain: floored quotes judged against an R that carries the floor, and not flagged;
    - a quote's derived `baseFee` never used as the header's: a Myotis quote with Colibri down takes the combined quote, or no reference;
    - unavailable and stale header evidence (61 s old, 61 s ahead), with and without B's quote;
    - no reference: the most shown, "couldn't compare", never auto-approved; R of 0 likewise;
    - one endpoint's reference (`answered: 1`): the ratio shown, a send above the threshold asked again, and a send below it still not auto-approved;
    - a base-fee spike before signing: evidence 61 s old gathered again, and the user asked again only when the send is newly above;
    - the quote's age from its request's start:
      - fast quotes with a header that fails, or comes back stale, at 60 s, and an approval 61 s after the request started: no combined-quote reference, though the reply is 1 s old;
      - the same with evidence reused for a later approval and for another transaction;
    - the mixed-type boundary case without a verified header, shown not flagged.

## Errors and text

Naming's rule is that server text never reaches a reply (0004 *Secrets*). Chain data can't follow it: a node's `{ code, message, data }`, such as revert data or `nonce too low`, is what dApps and the wallet act on. So errors carry their origin.
- **The wire form:** a `chain.*` request fails with 0001's fixed error code `chain_error`, whose `data` is tagged:

| `data.kind` | Carries | Comes from |
|---|---|---|
| `node` | `code`, `message`, and `data` if the node's error had it | a JSON-RPC error object the core itself parsed out of an answer body (`shell.rpc`) |
| `core` | `message`, and `code` and `data` where today's error has them | the core's own errors, with today's texts: aggregates, truncation (`-32005`), Myotis's and Colibri's reverts and refusals, Myotis's unavailable texts, `Unsupported read method`, parse failures |

  Broadcast failures add `outcome`. 0001's own codes stay for what they mean: `deadline`, `cancelled`, `busy`, `budget`, `too_large`, plus `reconfigured`.
- **Main rebuilds** the error as today's router throws it: an `Error` with that message, with `code` and `data` set only if present, and with the router's extra fields (`directFallback` stays internal to the core).
- **Node errors pass through** unchanged. The core may return one to the caller of the request it came from, and never logs, caches or places it in another request's reply. Their size is bounded by the answer cap, and the reply by the message cap. There is no separate cap, so revert data is never cut.
- **Provenance is structural.** `node` errors come only from bodies the core parsed itself. Verifiers never supply text: the core classifies Myotis's payloads, and Colibri answers with a result, a revert's data or a failure class. Text that main, an SDK or the network stack produced never passes through; it gets the core's fixed text (deviation `adapter-error-text`).
- **Classification** runs on errors as received, before any reply is built: Myotis's verdicts, the Ant profile's ranking, the truncation check and the broadcast classes.
- **The core's own texts** reproduce today's. JSON parse failures get a fixed message (deviation `json-parse-text`), where V8's `SyntaxError` embeds a fragment of the body.
- **Logging:** the core logs request outcomes by chain, method and source only, never origins, addresses or messages.

## Transport

`shell.rpc` goes through the session's stack: deviation `transport`, as naming. Today the router uses Node's undici `fetch`, which ignores proxy and Tor settings and resolves `.onion` names through the system resolver.
- **Redirects** follow naming's rule (deviation `rpc-redirects`). Today undici follows up to 20 redirects unchecked, and turns a POST into a GET on 301 and 302.
- **429** is a failure, as today (`policy: "plain"`).
- **Answers** are capped at 18 MiB (deviation `response-caps`; today there is no cap). The largest answer the reference must accept is an `html()` document at its 8 MiB limit:
  - ABI-encoded and hex, it is 16,777,346 characters;
  - its minimal JSON-RPC answer is 16,777,382 bytes;
  - the cap leaves about 2 MiB for envelopes and whitespace.

  A boundary vector pins it. Larger `eth_getLogs` scans fail with `too_large` from that source; providers' own limits usually apply first. Main enforces the cap; an answer delivered over it anyway is the same `too_large` failure. The Ant profile's scans read to the same 18 MiB, and an answer over 4 MiB is the endpoint's coded refusal, as main's, which Ant narrows on ([Logs](#logs), main's #1650).
- **Status:** a non-2xx answer is `HTTP <status>`, its body unread, as today.

## Bounds

| Budget | Bound | Exhausted |
|---|---|---|
| running / waiting chain requests | 64 / 256 | `busy` |
| one request | 120 s, or the caller's `deadline_ms` | `deadline` (broadcasts: [Outcome](#outcome)) |
| one answer | 18 MiB; an Ant scan's, 4 MiB (main's #1650) | `too_large`: a source failure; an Ant scan's answer over 4 MiB, read or not, the endpoint's `-32005` `response size exceeds …`, ranked as the request's |
| one message | 32 MiB, serialized | the request fails with `too_large`; a received one is a protocol error |
| fragmented responses in flight | one per direction (bulk credit); its bytes reserved at begin, outside the reader's 16 MiB | the sender waits for credit, sending whole messages meanwhile |
| one request message | one frame (1 MiB) | `too_large` |
| the chain writer | one message cap of unwritten bytes | replies wait in the chain thread's queue, counted in the total |
| main's chain I/O pool | 192 MiB: bodies being read, verifier results, replies until written; replies under 64 KiB exempt | the exchange fails `busy` |
| quorum k / endpoints | 9 / 64 | clamped at configuration |
| JSON depth | 512 | a source failure |
| memory, per request | 96 MiB: its call's strings, received messages once handed over, answer texts and their indexes, retained texts and errors, the copies it makes, its requests until the driver takes them, replies | the request ends with `budget` (broadcasts: [Outcome](#outcome)) |
| memory, all chain requests | 256 MiB, with unwritten replies counted until written (0004's rule) | new requests `busy`, running ones `budget` |
| adaptive routes | 1024 | the oldest evicted |
| retired endpoint state | 64 | the oldest dropped |

**Memory is reserved before it is allocated.** Each allocation a request makes is charged first, at an upper bound, and settled to what it holds once made: a request body; a replacement-decoded text's growth over its body (whose charge goes with the body); every index, sized by a counting pass before it is built; a writer's scratch; normalized params, their index and copies (a standing reservation held for the request's life); a node error's or a verifier error's copies, held while any copy lives; a decoded answer for as long as its text lives, through a broadcast's classification and the copies of its error; the fee codec's indexes, conversions (`ToPrimitive` text, `BigInt` limbs), messages and quote, a conversion that throws (an object with its own `toString`) being known before any of its text is built; a node error's message, built in a buffer of exactly its length; joined and agreed results; the reply's copy of a result. Some work needs no reservation, because it allocates nothing: a purported transaction hash is read in place into 32 bytes and refused at the first unit that can't belong (its 65th digit included), and a raw transaction is hashed as its hex is read. A reservation the budget refuses stops the request before the allocation, and it ends with `budget`; a broadcast ends through the [outcome table](#outcome), so an attempt that was outstanding stays possibly sent. A request over its budget is never polled again. A reply waiting for the driver counts in the total at what it holds, an error's UTF-16 message included; the message cap is checked on its serialized size, measured without writing it. Once the driver takes a request or a reply, its bytes leave the request's charge and count in the driver's backlog, which main reports, until written.

**At the cap**, an 8 MiB document through a quorum of three peaks at about 78 MiB in its request:
- one base64 message in hand: 24 MiB;
- its decoded answer and index: about 22 MiB;
- two retained texts: 32 MiB.

## Deviations

| ID | Today | The core | Effect |
|---|---|---|---|
| `transport` | Node's undici, outside the session | the session's stack | `.onion` RPCs work under Tor; a missing route fails closed |
| `rpc-redirects` | ≤ 20 hops unchecked, POST→GET on 301/302 | each hop checked, method and body kept | a refused hop is a source failure |
| `rpc-id` | `id: Date.now()` | a per-request counter | none for nodes; vectors normalize ids |
| `response-caps` | none | 18 MiB per answer | `too_large`, a source failure. An Ant scan's 4 MiB is main's #1650, with the core's checks: deviation `oversized-quorum` |
| `oversized-quorum` | main since #1650 (freedom-browser #1653): an answer over 4 MiB is the endpoint's `OversizedResponseError`, so beside one, main serves another member's stale `[]` or an answer that leaves out the logs the answer over the cap held, and Ant reads the range as holding no more | the same bookkeeping as main's, and two checks that only refuse what main would serve: in a request that saw an answer over the cap saying the range holds logs, an answer with none is refused (the `[]` bar); and an answer that holds fewer logs at a block than a recent answer over the cap, or a refused answer, held is refused as missing logs, a quorum's included, clearing nothing. A verified answer that holds them clears them. Matches at final blocks, 64 below Ant's head, hold until a passing answer covers them; near the head, 5 minutes; exactly, within 9.91 MiB | `-32005` `response size exceeds 4194304 bytes; narrow the block range`, or at one block `log answer over 4194304 bytes for a single block`; known matches left out, `-32603` `log answer leaves out logs an earlier answer held for these blocks; try again later` |
| `request-size` | unbounded | one frame (1 MiB) per chain request | `too_large` |
| `json-depth` | V8's parser, no fixed depth | 512 levels, in answers and Myotis payloads | a source failure |
| `bigint-width` | `BigInt` of any decimal width, in time quadratic in its length | decimal input, gas prices, a block's base fee and Myotis numbers (balances, nonces, fees, estimates) wider than 4096 bits are refused: such a call-object quantity is left as sent, such a gas price fails its source, such a base fee fails the block read, and such a Myotis number is a plain error; fees computed from an accepted value can print two bits wider (the headroom's 2·base + tip and 125% + floor) | no minutes-long conversions on the chain thread; hex, octal and binary stay exact |
| `overall-deadline` | none | 120 s | `deadline` |
| `admission` | unbounded | 64 running, 256 waiting | `busy` |
| `quorum-clamps` | `k ≥ 1`, `timeout ≥ 500`, unbounded above | also `k ≤ 9`, `timeout ≤ 60 s`, ≤ 64 endpoints | clamped |
| `order-validation` | duplicates run twice; unknown names fail late | dropped at configuration | |
| `endpoint-dedup` | an endpoint listed twice is two quorum members, so it can agree with itself | each endpoint reference once, in its first place; user-configured if any entry is | one endpoint never reaches a quorum alone |
| `singleton-quorum` | a quorum with m = 1 is labelled `verified`, reads and fee quotes alike | `verified: false`, and the trust level Direct gives that endpoint | one endpoint's answer is never verified evidence |
| `revert-agreement` | a revert is a member failure: after three equal ones the read fails without the revert's data, or Direct returns another endpoint's answer, unverified | m equal contract errors, by code and data, are the quorum's answer ([Quorum](#quorum)) | a dApp and the wallet get the revert and its data, and no single endpoint can answer over the providers that agree on it |
| `member-errors` | why a failed quorum's members didn't run a call is lost: with no endpoint left for Direct, the read fails with the aggregate | one member's JSON-RPC error, if it can't be taken for a revert, is the read's, unless a later source has its own ([Quorum](#quorum)) | "insufficient funds" and a node's other reasons reach the wallet and the dApp, with their code |
| `config-change` | the registry re-read mid-request; a change applies piecemeal | a change ends the chain's requests; main sends reads and fee quotes again once | callers see the new configuration whole |
| `abandoned-exchanges` | the caller's signal doesn't reach the quorum | a cancel cancels members | |
| `cancel-promptly` | the `AbortError` is thrown at the router's next check, so a read waiting on a verifier settles when that operation does | `cancelled` at once; the verifier's slot is held until main's reply | `cancel-read-no-fallthrough` replies at 10 ms, not 20 |
| `state-retention` | log-range state never pruned | configured + 64 retired | |
| `json-parse-text` | V8's message with a body fragment | a fixed message | |
| `adapter-error-text` | adapter and transport diagnostics' own text and code, Colibri's errors included | the core's fixed text; only errors parsed from node bodies pass through, and the adapter's own known errors keep their texts and codes; Colibri's capacity limit survives as a class, or beside a verified revert| another diagnostic loses its text and its code; a Colibri revert's message reads differently |
| `myotis-readiness` | `isReady()` sampled live | the last `chain.availability` | |
| `memory-budgets` | unbounded | per request and in total | `budget`, `busy` |
| `broadcast-outcome` | the last error wins; lost replies look like failures | attempt classes, exact refusals, `sent` / `uncertain` / `rejected` / `not_sent`, reconciliation, main's record | a lost reply is `uncertain`, not a failure |
| `nonce-retry` | a retry re-signs at the `pending` count, possibly a new nonce; history is written after broadcast and can be cleared | durable intent records committed before broadcast; an intent keeps its nonce for good, with retries only as the same bytes or a replacement at that nonce; labels (paid, failed, taken, held) read from verified evidence tied to one finalized block by hash, which authorize no retry; *taken* searched from a verified bracket and Colibri's proven reads, never by a block scan; an intent whose label is out of reach shown as *Couldn't confirm*, and closed by hand only when the verified nonce at F is past N; reservations under a per-account lock | the wallet never pays one intent twice; failed and taken intents go back to the user, who may start a new payment; an intent closed by hand is retired durably, its payment unconfirmed |
| `monotonic-time` | cooldowns on `Date.now()` | the monotonic clock | |
| `fee-combination` | a fee quote's Direct step walks the endpoints one at a time, each priced from its own block when its hint is unusable, and the first quote that answers wins; an endpoint whose block read failed leaves a legacy last resort | up to three endpoints at once, a failure (a failed block read included) replaced until one answers, a 1 s cutoff after the first complete answer; their quotes, headroom included, combined by normalized constraints, mixed ones as EIP-1559 where a Colibri header read alongside shows a base fee, and otherwise as legacy at the lowest raw gas price with the headroom once; with only block-failed answers, their lowest legacy quote as the last resort; the reply marked with `answered` ([B](#b-combining-directs-quotes)) | different requests, starts and cancels, and a Colibri operation where the chain has a prover and `colibri` in its read order; with one type of quote, or mixed ones where EIP-1559 is verified, the transaction pays no more than an honest answering endpoint's would; a combined quote's `baseFee` and `effectiveGasPrice` are rounded estimates |

## Replay

The harness drives the pinned `chain-data-router.js`, with the Ant bridge's options, through scripted worlds:
- **World inputs:**
  - a registry snapshot per chain;
  - Myotis readiness and status sequences, and its outcomes per operation, its thrown errors included (each recorded with its class);
  - Colibri outcomes, with and without codes;
  - `fetch` exchanges with their delays, statuses and throws;
  - fake timers;
  - callers' concurrency, origins, profiles and cancels.
- **Recorded:**
  - every exchange, with the URL, the body with its `id` normalized, its start, and its end or cancel;
  - every verifier operation;
  - each result or error with its key order, code, message and data, `undefined` included;
  - the state tables after each step.
- **No randomness** to seed.
- **The existing suites** (`chain-data-router.test.js` and the Ant log-scan suites) define the first scenarios.
- **Named boundary cases:**
  - the `html()` limit;
  - Direct's lower-index member that answered later;
  - quorum on answers without `result`;
  - truncation probes that fail or come back empty;
  - a refusal after an ambiguous attempt;
  - a repeat broadcast of mined bytes refused with `nonce too low` (freedom-browser's tests cover the wallet's rule: external same-payment replacements, lagging and inconsistent receipts, a reorg before finality, status-0 receipts, a singleton quorum, a crash between dispatch and record, concurrent reservations, and that no path signs an existing intent at a second nonce);
  - a read's reply overtaken by a configuration change after it was made;
  - a truncation with Direct still available;
  - nesting at 512 and 513 levels (`boundary-json-depth-512`, and `boundary-json-depth-513` for deviation `json-depth`);
  - canonical-equivalence pairs through the quorum: duplicate keys, number spellings, `__proto__`, lone surrogates (`boundary-agreement-*`);
  - `isCapacityFailure` on Colibri's errors: collapsed whitespace, a phrase past 500 units, elided hex and an error's own `failureKind` (`boundary-adaptive-capacity-*`).
- **The harness** (`vectors/generator/chain-replay.js`) has 345 scenarios, each with a stable ID and a `from` field citing its source test or this document: 243 from the pinned router, 35 for main's #1148 ([Main's #1148](#mains-1148)), 25 for main's #752 ([Main's #752](#mains-752)), 12 for main's #749 ([Main's #749](#mains-749)) and 30 for #1046 and #1060 ([Main's #1046](#mains-1046)).
  - **Values as text:** every value the reference produced or was given is recorded as JSON text, and `undefined` as a field of its own. No value can pass for an encoding, and every value `JSON.parse` makes survives: lone surrogates, any depth, `-0` and infinities.
  - **Large texts:** a text over 64 KiB is stored in its field's repeat form, a repeat unit plus a SHA-256, which keeps the 8 MiB `html()` answers small.
  - **Settle times:** ported scenarios carry the settle times their tests assert, and generation fails if a fixture drifts from them.
- **The machine replays all 345** (`crates/fc-chain/tests/replay.rs`). A driver plays main from the records: it starts each call when the reference did, and answers each request with the answer its record got, at the time it got it, delivering answers due in one tick in the reference's microtask order (a failed fetch or a non-2xx status settles before a body is read; equal delays settle in registration order). It compares exactly:
  - **every request the core owns** (`shell.rpc`'s endpoint and body with its `id` normalized, a verifier operation and its params) with its start, matched to a record of the same call, and **in the reference's order**: no request answers a ledger entry earlier than one already matched. No allowance for unordered concurrency is needed; the order holds across every call of every step. Main's own I/O (Myotis status samples) feeds the replies main sends instead;
  - **every cancel:** an exchange the reference aborted at T is cancelled at T, and no other is cancelled, except in one permitted race, which is counted: a quorum member cancelled when a sibling launched in the same tick answered the same call in the tick both settled (95; the reference's abort came after the member's answer). One more is cancelled earlier than the reference did, by a deviation: two members agree on a revert while the third still runs (`boundary-quorum-reverts-one-answer`). Main never delivers an answer to an exchange the machine cancelled first: it aborted it;
  - **every result and error,** with its settle time: key order, constructor, `name`, message, own properties, `-0` and UTF-16 strings;
  - **the state tables** after each step. Route keys whose target lists several addresses are compared with that list digested ([Adaptive bypass](#adaptive-bypass)). A patched scenario's tables add `colibri_faults`: `["<chain> <method>", { faults, strikes, coolUntil }]` per record, in the reference's insertion order.
  - **24 scenarios show a deviation's difference,** each listed in the test with the whole reply, the requests and the state it must show instead, and every field the deviation doesn't change still compared: `broadcast-outcome` (13: today's error, or a success with another hash, becomes `uncertain`, reporting keccak256 of the raw bytes, with each reconciliation lookup made listed with its endpoint and its whole body or params, the hash included), `config-change` (`boundary-registry-change-mid-request`: the three members asked again at 1,000 listed whole, and the one exchange the change moves, Direct's, given its new start), `order-validation` (`boundary-order-duplicates-and-unknown`), `endpoint-dedup` (`boundary-quorum-duplicate-endpoint`: a asked once, its second exchange never made, and the quorum's miss handed to Direct), `singleton-quorum` (`boundary-quorum-singleton-not-verified`: the same requests, two reads and a fee quote labelled as Direct would), `json-depth` (`boundary-json-depth-513`), `revert-agreement` (three: `cancel-quorum-reverts-aggregate` fails with the revert instead of the aggregate, `boundary-quorum-reverts-direct-untried` doesn't ask Direct's endpoint, and `boundary-quorum-reverts-one-answer` is the revert two members report, not the third's later result), `cancel-promptly` (`cancel-read-no-fallthrough`) and `adapter-error-text` (`boundary-colibri-revert-capacity`: the revert reads `execution reverted`, its route blocked as today; `tx-lookup-all-sources-fail`: Colibri's own error reads `Colibri request failed`, as main's has since #681).
  - **`fee-combination`** ([B](#b-combining-directs-quotes)) changes eleven more: three of the pinned router's (below); `boundary-fee-quorum-priority-disagrees`, which main's #749 makes reach Direct with three endpoints; five of #749's twelve new scenarios ([Main's #749](#mains-749)); and `boundary-fee-myotis-non-positive-gas-price` and `colibri-unproven-fee-quote-direct`, which #1046 makes reach Direct ([Main's #1046](#mains-1046)).
    - **What each lists:** its whole requests, with their starts and cancels, and its whole reply.
    - **What is compared:** each reply's values and key order, `answered` last.
    - **The inputs stay:** the endpoints' scripted answers are unchanged.

    The three of the pinned router's, as they read before #749's patch (their patched replies are in [Main's #749](#mains-749)):
    - **`router-fee-quote-direct-same-endpoint`:**
      - both endpoints asked at 0;
      - the inputs: primary answers G = 3773, P = 1 (M = 7545), and secondary answers `0x1` to both (G = 1, P = 1, M = 1);
      - B's reply: `{"type":"eip1559","baseFee":"0","maxPriorityFeePerGas":"1","maxFeePerGas":"1","effectiveGasPrice":"1","source":"direct","verified":false,"answered":2}`;
      - today's is primary's alone: `baseFee` 3772, `maxFeePerGas` 7545, `effectiveGasPrice` 3773.
    - **`boundary-fee-direct-priority-unparseable`:** b asked at once with a, not after it. a fails, and b's legacy quote stands: `{"type":"legacy","gasPrice":"16","effectiveGasPrice":"16","source":"direct","verified":false,"answered":1}`.
    - **`boundary-fee-direct-gas-price-fails-first`:** b asked at once with a. a fails, and b's legacy quote stands: `{"type":"legacy","gasPrice":"1000000000","effectiveGasPrice":"1000000000","source":"direct","verified":false,"answered":1}`.

    Before #749's patch, the pinned router's other fee-quote scenarios don't reach Direct with more than one endpoint. None of the three has `colibri` in its read order, so B's header read adds nothing to them. With the patch, the three's replies change and `boundary-fee-quorum-priority-disagrees` joins them ([Main's #749](#mains-749)).
  - **None is skipped.**
- **Not replayed:** the machine's own tests cover the second, third, fifth and sixth (`crates/fc-chain/tests/machine.rs` and its unit tests); the first and fourth are main's (step 5):
  - a read's reply overtaken by a configuration change after it was made: that is main's reply fencing ([Generations](#generations)), and the reference has no seam for it;
  - the adaptive table's 1,024-route eviction;
  - a Myotis slot granted in the same turn as its waiter's deadline;
  - B's collection beyond the three scenarios above (`boundary-fee-combine-*`, [B](#b-combining-directs-quotes));
  - `chain.fee_reference`, which the reference doesn't have ([A](#a-the-check-at-confirmation)).
- **Deviation vectors** patch the reference in memory where a deviation has no natural trigger, as 0004's do. Broadcast's classes, outcomes and main's record are deviations, specified by their own vectors.

#### Main's #752

The pin stays at `fb540328`. Moving it to main's `94b0af4e` would also bring #749's fee quotes and #681's Colibri texts, which change other scenarios. So #752's rule is a **reference patch** instead: `tx-lookups` in the generator's `PATCHES`.
- **What it is:** main's router code for the rule, applied in memory to the pinned router. Each edit's text must occur exactly once. Two parts of main's code aren't the rule and stay out:
  - #681's replacement of Colibri's error text for callers, which the core's fixed texts already cover (deviation `adapter-error-text`);
  - the backoff's log line, which the harness's logger drops.
- **What a patched scenario records:** its patches (`patches: ["tx-lookups"]`), and the unpatched reference's results (`unpatched`). Generation fails unless the patch changes the scenario's results, its state tables or its I/O.
- **Unpatched ones:** three of the 25 come out the same without the patch, so they are recorded without it: `tx-lookup-colibri-only-order` (which `colibri-bound` later changes, [Main's #1046](#mains-1046)), `tx-lookup-excluded-source-left-out` and `colibri-fault-bystander-not-counted`.
- **The pinned router's records don't change.** With the patch applied to every one of them, each record is byte for byte the same: none of their reads is a transaction lookup with Colibri in its order, and none of their Colibri errors is a fault.
- **Two listed deviations change.** The core's broadcast reconciliation is a transaction lookup the reference never makes, so its rule changes the difference two `broadcast-outcome` scenarios list (`crates/fc-chain/tests/replay.rs`), not their records. In `router-myotis-broadcast-in-band-failure` and `router-myotis-broadcast-uncertain`, the read order is `[myotis, colibri, direct]`. The lookup now goes to Direct, `rpc https://rpc.example at 0` with `eth_getTransactionByHash`, instead of to Colibri. The driver's `null` is final there, and the outcome stays `uncertain`.
- **Main's side in the replay:** the driver sets `fault` from each recorded Colibri error by main's rule ([The rest](#the-rest)).

The 25, by the test each ports from `chain-data-router.test.js` at `94b0af4e` (its line), or this document:

| Scenario | From | Shows |
|---|---|---|
| `tx-lookup-unproven-receipt-null`, `tx-lookup-unproven-tx-null`, `tx-lookup-unproven-tx-pending` | 1785 | Direct's null, or pending, transaction is final; Colibri isn't asked |
| `tx-lookup-mined-receipt-proven`, `tx-lookup-mined-tx-proven` | 1797 | a mined answer goes on to Colibri, whose proof and trust replace it |
| `tx-lookup-proof-fails-keeps-answer` | 1807 | a trap returns Direct's held answer; Direct isn't asked again |
| `tx-lookup-later-sources-failed` | 1816 | with Direct failed, Colibri answers last with `configured` for a page; then a trap leaves Direct's error |
| `tx-lookup-all-sources-fail` | 1836 | the aggregate lists Myotis, the quorum, Direct, then Colibri, with nothing excluded; then Colibri's own error, in the core's fixed text (deviation `adapter-error-text`) |
| `tx-lookup-caller-exclusions-named` | 1862 | only the request's exclusion reads as excluded |
| `tx-lookup-backed-off-serves-answer` | 1877 | two traps back Colibri off; the third lookup returns Direct's answer with no Colibri operation |
| `tx-lookup-colibri-only-order` | 1890 | nothing follows Colibri: it is asked in place. Recorded with `colibri-bound` too: its `null` is unverified |
| `tx-lookup-quorum-terminal-full-budget` | 1903 | a page's lookup on `[colibri, quorum]`: the quorum keeps 5 s and answers at 3 s |
| `tx-lookup-excluded-source-left-out` (unpatched) | 1924 | Direct excluded: the quorum, short of endpoints, fails before any exchange, and Colibri, asked last, answers |
| `colibri-fault-backoff-escalates` | 1938 | 60 s, then 5 min, to the millisecond; `eth_getBalance` and chain 100 unaffected |
| `colibri-fault-only-faults-count` | 1971 | transport errors aren't faults; an answer clears; faults 60 s apart never meet |
| `colibri-fault-bystander-not-counted` (unpatched) | 1995 | three bystanders, one of them a retired runtime's refusal: no backoff |
| `colibri-fault-late-still-counts` | 2019 | two faults land 1 ms after their page's budget and still start the backoff |
| `boundary-colibri-fault-cooldown-caps` | this document | the third and fourth cooldowns are both 15 min |
| `boundary-colibri-fault-during-cooldown-ignored` | this document | of three concurrent faults, the one inside the cooldown adds nothing |
| `boundary-colibri-fault-answer-ends-cooldown` | this document | a page's read answered after its budget, by then inside the cooldown, deletes the record; the next read asks Colibri |
| `boundary-colibri-fault-classes` | this document | `RuntimeError` by name, `: unreachable` at the end, `unreachable executed`, a retired runtime and an upper-case trap are faults; `host unreachable: retry` and `unreachable code` aren't |
| `boundary-tx-lookup-undefined-final` | this document | a body without `result` is final |
| `boundary-tx-lookup-myotis-keeps-its-place` | this document | Myotis first, then the quorum's held answer, which a failed proof returns with its trust |
| `boundary-tx-lookup-bypassed-colibri-not-deferred` | this document | a proof's timeout opens the page's Colibri route; the next lookup bypasses it in place and returns Direct's answer at once |
| `boundary-tx-lookup-deferred-colibri-error-precedence` | this document | Direct's node error, not Colibri's revert, is the last error |

#### Main's #749

Main's #749 (`3d9e7b33`, merged in #751) prices fee quotes with headroom ([Fee quotes](#fee-quotes)). The core follows it. The pin stays at `fb540328`, and #749's router rule is a **reference patch**, `fee-headroom` in the generator's `PATCHES`, as #752's `tx-lookups` is ([Main's #752](#mains-752)).
- **Why not a pin move:** moving the pin to main's `94b0af4e` would also bring #681's Colibri texts and #752's rule, which change other scenarios; #752 is already a patch. A patch keeps each change to the reference on its own, with the scenarios it changes named.
- **What it is:** main's router code for the rule at `94b0af4e`, applied in memory to the pinned router. Each edit's text must occur exactly once, and it must compose with `tx-lookups`: the two touch different functions.
  - **In:** `MIN_PRIORITY_FEE_WEI`, `LEGACY_GAS_PRICE_HEADROOM_PERCENT`, `blockBaseFee`, `eip1559Quote`, `legacyQuote`, `feeQuote` with its block, `requestDirectFeeQuote`'s block read and last resort, and `getFeeQuote`'s Myotis block, block reads and `legacyFallback`.
  - **Out:** the `log.verbose` lines, which the harness's logger drops, and #749's changes outside the router (payment history's `dropped`, the recorder's nonce, `resolveFeeParams`), which are main's.
- **What a patched scenario records:** `patches: ["fee-headroom"]` and the unpatched reference's results (`unpatched`), as `tx-lookups` does. Generation fails unless the patch changes the scenario's results, its state tables or its I/O.
- **The pinned router's records:** the fee-quote scenarios among them change, and are recorded patched. Two come out the same and stay unpatched: `boundary-fee-all-sources-unavailable` (no source reaches a quote) and `boundary-unsupported-requests` (an unsupported chain). The rest are unchanged byte for byte: none of them makes a fee quote.
- **The changed ones,** by what the patch does to them:
  - **The floor and the 2·base cap** on a usable hint: `router-fee-quote-myotis`, `boundary-fee-myotis-priority-equals-gas-price`, `boundary-fee-myotis-priority-zero`, `boundary-fee-myotis-non-positive-gas-price` (Colibri's quote with this patch alone; with `colibri-unproven` after it, as recorded, Direct's: [Main's #1046](#mains-1046)), and `boundary-quorum-singleton-not-verified`'s fee quote (deviation `singleton-quorum` still listed). For example, `router-fee-quote-myotis`'s 100/2 becomes `baseFee` 98, `maxPriorityFeePerGas` 50,000,000, `maxFeePerGas` 50,000,196 and `effectiveGasPrice` 50,000,098.
  - **An unusable hint priced from a block, or its last resort:** `router-fee-quote-inconsistent`, `boundary-fee-myotis-priority-over-gas-price`, `boundary-fee-myotis-priority-negative` and `boundary-fee-myotis-no-priority` (Myotis's block through the read path); `boundary-fee-quorum-priority-disagrees` (the quorum's block); and B's two Direct boundaries (below).
- **B's list changes with it** (`fee-combination`, compared as above):
  - **`router-fee-quote-direct-same-endpoint`:** both quotes floored. Primary's is M = 50,007,544, P = 50,000,000; secondary's M = P = 50,000,000. B's reply: `{"type":"eip1559","baseFee":"0","maxPriorityFeePerGas":"50000000","maxFeePerGas":"50000000","effectiveGasPrice":"50000000","source":"direct","verified":false,"answered":2}`. The patched reference's is primary's alone: `baseFee` 3772, `maxFeePerGas` 50,007,544, `effectiveGasPrice` 50,003,772.
  - **`boundary-fee-direct-priority-unparseable`:** a fails as before. b's hint (17, above 16) is unusable, and b's block is the string `0x11`, which isn't one: b fails at its block read. Direct's last resort: `{"type":"legacy","gasPrice":"50000020","effectiveGasPrice":"50000020","source":"direct","verified":false,"answered":1}`. b is asked at once with a, its block read after its hint.
  - **`boundary-fee-direct-gas-price-fails-first`:** a fails as before. b's hint fails, and so does its block read, so Direct's last resort is ⌊1,000,000,000·125/100⌋ + the floor: `{"type":"legacy","gasPrice":"1300000000","effectiveGasPrice":"1300000000","source":"direct","verified":false,"answered":1}`.
  - **`boundary-fee-quorum-priority-disagrees`,** a fourth: the quorum's block disagrees, so the quorum leaves its last resort. The walk now reaches Direct with three endpoints, whose hints 1, 2 and 3 are usable. The patched reference quotes the first endpoint alone: M = 2,049,999,998. B combines all three: `{"type":"eip1559","baseFee":"999999997","maxPriorityFeePerGas":"50000000","maxFeePerGas":"2049999994","effectiveGasPrice":"1049999997","source":"direct","verified":false,"answered":3}`.
- **New scenarios** port #749's tests in `chain-data-router.test.js` at `94b0af4e`. Ten are patched. Two come out the same without the patch, so they are recorded unpatched, as three of #752's are: `fee-headroom-myotis-complete` (its tip is above the floor) and `fee-headroom-direct-same-endpoint` (its hint is the floor itself).

| Scenario | From | Shows |
|---|---|---|
| `fee-headroom-myotis-complete` (unpatched) | 517 | one Myotis operation, a usable hint, no block |
| `fee-headroom-dust-tip` | 538 | a tip of 3,901 wei floored at 0.05 gwei |
| `fee-headroom-colibri-inconsistent` | 558 | with this patch alone: Colibri's 1 gwei hint over its gas price, priced from Colibri's own verified block, the floor as its tip. Recorded with `colibri-unproven` too: no quote, Colibri being the only source ([Main's #1046](#mains-1046)) |
| `fee-headroom-no-hint-method` | 588 | with this patch alone: a source without `eth_maxPriorityFeePerGas` (Colibri), G − base as the tip. Recorded with `colibri-unproven` too: no quote |
| `fee-headroom-myotis-read-path` | 611 | Myotis without a hint, its block read through the read path from Colibri: `baseFeeSource` `colibri`, verified |
| `fee-headroom-myotis-unverified-block` | 635 | the same read from Direct: `baseFeeSource` `direct`, not verified |
| `fee-headroom-direct-same-endpoint` (unpatched) | 652 | Direct's components from one endpoint (`fee-combination`: both endpoints asked) |
| `fee-headroom-direct-block` | 674 | Direct without a hint, priced from that endpoint's block (`fee-combination`) |
| `fee-headroom-legacy-chain` | 697 | a block without a base fee: legacy at 125% + the floor (`fee-combination`: `answered: 1`) |
| `fee-headroom-later-type-2-wins` | 715 | with this patch alone: Colibri's block fails, and Direct's type-2 quote wins over Colibri's last resort. Recorded with `colibri-unproven` too: Colibri is never asked, and Direct's quote is the same (`fee-combination`: `answered: 1`, and B's header read, which fails as Colibri's block did) |
| `fee-headroom-last-resort` | 736 | with this patch alone: no source can read a block, and Colibri's last resort is the quote, verified. Recorded with `colibri-unproven` too: no quote |
| `fee-headroom-direct-last-resort` | 753 | a Direct endpoint's last resort kept when a later endpoint fails outright (`fee-combination`: both asked, `answered: 1`) |

  Those marked `fee-combination` are compared under B, as its other changed scenarios are, and listed in the test with B's requests and reply. A Colibri quote above is #749's outcome on its own: since main's #1046 Colibri doesn't quote, and the vectors record those scenarios with `colibri-unproven` after `fee-headroom` ([Main's #1046](#mains-1046)).
- **The codec vectors** in `vectors/chain.json` are regenerated with the patch:
  - **`fee_quotes`:** `feeQuote` with its block: each case with an unusable hint gains the block it is given (a base fee, none, or a failure), and each case the patch changes records it.
  - **`fee_combinations`:** each endpoint's quote from the patched `feeQuote`; the combined values from [B](#b-combining-directs-quotes)'s text, as before.
  - **The failure texts:** `getFeeQuote`'s aggregate keeps its text; a world where a block read failed now ends with its last resort instead.

#### Main's #1046

freedom-browser #1048 (head `a515f9a7`, fixes #1046 and #1060) stops main's router from labelling Colibri's unproven answers verified (#1046), the calls it runs on code it doesn't check among them, and those it proves without tying them to the requested block (#1060; [Colibri](#colibri), Unproven answers and Unbound answers). The core follows it, and its rule is a **reference patch**, `colibri-unproven` in the generator's `PATCHES`, as #752's and #749's are. What #1048 took between that head and its merge is a second patch, `colibri-bound` ([below](#what-1048-took-later)).
- **What it is:** #1048's router lines, applied in memory to the pinned router:
  - Colibri's `unsupported` gains `eth_gasPrice`, `eth_feeHistory`, `eth_call` and `eth_estimateGas`;
  - `requestColibri`, after its method check, asks `colibriRequestParams` what Colibri may be asked, through its tables of block parameters and of the account reads Colibri ties to `latest` only, and its patterns for a block number and a 32-byte hash. It refuses the rest, and asks Colibri with the params it returns: an account read without its block gets `latest` appended;
  - `feeQuote` no longer counts `colibri` as verified.

  Three edits touch functions `tx-lookups` and `fee-headroom` also edit, so a scenario names `colibri-unproven` after them, and its edits are written to apply after theirs. Each edit's text must still occur exactly once.
- **When it moves:** moving the pin past #1048's merge (`9eccfda1`) ends both patches.
- **What a patched scenario records:** `patches` ending in `colibri-unproven`, and the unpatched reference's results, as the other two patches do. Generation fails unless the patches change the scenario. Where a scenario names other patches too, it also fails unless `colibri-unproven` changes the scenario on its own.
- **The records it changes:** of the 343 before it, sixteen, all recorded patched. A discovery run of the other 327 with the patch found 31 more, each driving Colibri's own handling with a call; they now drive it with an account read, below. The rest are unchanged byte for byte:
  - **Two reads at `pending`** (#1046):
    - `router-pending-nonce-to-colibri` now reads its nonce from Direct, `0x6`, `verified: false`;
    - `router-tagged-estimate-to-colibri` reads its estimate from Direct, `0x5209`, `verified: false`.
  - **Three reads at a block Colibri doesn't tie to its proof** (#1060):
    - `router-myotis-tagged-state-reads`: code at `finalized` and storage at `0x10` from Direct, `0x`, `verified: false`;
    - `router-historical-balance-to-colibri`: a balance at `0x1234` from Direct, `0x2`, `verified: false`;
    - `router-historical-call-to-colibri`: a call at `0x10d4f00` from Direct, `0xhistoric`, `verified: false`.
  - **Five calls Myotis passes on** (#1046): `router-state-overrides-to-colibri`, `router-myotis-unavailable-shapes`, `router-myotis-capability-refusals`, `router-myotis-blob-transaction` and `router-myotis-gas-refused` now get Direct's answer, `verified: false`, and Colibri is never asked.

    These ten worlds gain the RPC answers they now need, as #1048's tests script them.
  - **Fee quotes** (#1046):
    - `boundary-fee-myotis-non-positive-gas-price` reaches Direct, whose world now answers as Colibri did (`fee-combination`: `answered: 1`, and B's header read, which fails);
    - `boundary-fee-all-sources-unavailable`'s aggregate reads `colibri: Colibri does not support eth_gasPrice`;
    - `fee-headroom-colibri-inconsistent`, `fee-headroom-no-hint-method` and `fee-headroom-last-resort` have only Colibri, so they fail with `All chain sources failed for fee quote (colibri: Colibri does not support eth_gasPrice)`;
    - `fee-headroom-later-type-2-wins` gets the same quote from Direct, with Colibri's three requests gone (`fee-combination`'s requests change with them).
- **Colibri's own handling, with an account read.** 31 scenarios drove Colibri with a call: its deadline, the interactive bypass, an excluded source, the timeout cooldowns, capacity demotion, the per-route and global limits, a quorum before it, Colibri as the last source, its error ranking and texts, the order validation, its trust, and #752's verifier faults. With the patch, a call never reaches Colibri, so they would no longer show it. Each now asks an account read at `latest` instead, as #1048's versions of the ported tests do: `eth_getBalance`, or `eth_getCode` for the faults, whose texts name the method. The router handles a Colibri answer or error the same whatever the method, so the patch changes none of them, and they stay unpatched.
  - **The ported ones** cite #1048's tests at `a515f9a7`: the six `router-colibri-*`, `router-excluded-source` and `router-quorum-no-extension-before-colibri`, and the four `colibri-fault-*` (with `tx-lookups`, as before).
  - **The design's own:** `boundary-quorum-reverts-colibri-revert-survives`, `boundary-colibri-revert-capacity`, `boundary-adaptive-quorum-deadline-not-a-timeout`, `boundary-adaptive-capacity-*` (five), `boundary-adaptive-route-target-case` (the route's target is the account read's address, trimmed and lower case, as a call's `to` is), `boundary-origin-not-interactive`, `boundary-colibri-global-limit`, `boundary-colibri-errors-fall-through`, `boundary-colibri-revert-last-error`, `boundary-order-duplicates-and-unknown` (its `order-validation` text names `eth_getBalance`), `boundary-colibri-trust` and the four `boundary-colibri-fault-*`.
- **New scenarios** port #1048's tests in `chain-data-router.test.js` at `a515f9a7`. All 19 are patched.

| Scenario | From | Shows |
|---|---|---|
| `colibri-unproven-balance`, `-code`, `-nonce`, `-storage`, `-block` | 2588 | each method at a number (lower and upper case, and of 16 digits), a hash, `latest`, `safe`, `finalized`, `justified`, `pending`, `earliest`, the strings Colibri's matcher doesn't compare (`0X` or `1x` before a number, `0X` before a hash, a leading zero, 17 digits) and both EIP-1898 objects, then without its block parameter. An account read is Colibri's at `latest` (asked as sent) and without its block (asked at an appended `latest`, as at 2662), `verified: true`, and Direct's otherwise (as at 2602), `verified: false`. A block is Colibri's at a number of up to 16 digits, a hash, `latest` and without one |
| `colibri-unproven-call`, `-estimate` | 2809 | each call method at every one of those blocks, at `null`, a number, a boolean and an array, without a block, at `latest` with state overrides, with no params and with params that aren't an array: Direct answers, `verified: false`, and Colibri is never asked |
| `colibri-unproven-quorum-labels` | 2616 | the read order `[myotis, colibri, quorum, direct]`: the quorum answers a pending nonce, an earliest storage read, a call and an estimate at the two objects, a balance at a number, code at a hash, a call at `safe`, a block at `finalized`, a balance and a block at `justified`, and a block at `0X10d4f00`, `verified: true` |
| `colibri-unproven-call-quorum` | 2825 | the read order `[colibri, quorum, direct]`: the quorum answers a call and an estimate at `latest`, without a block, with state overrides and at `justified`, `verified: true` |
| `colibri-unproven-colibri-only` | 2629 | a Colibri-only order: refused tags (`justified` included), numbers, hashes, objects and `1x10d4f00` fail with Colibri's refusal; calls at any block (as at 2838), `eth_gasPrice` and `eth_feeHistory` (as at 2850) with `No chain source left …` |
| `colibri-unproven-non-strings` | 2645 | `null`, a number, a boolean and an array at the block parameter: Direct answers, `verified: false` |
| `colibri-unproven-missing-block-fallback` | 2680 | the four account reads without their block, Colibri failing: Colibri asked at an appended `latest`, Direct with the params as sent |
| `colibri-unproven-param-shapes` | 2726 | a Colibri-only order: params too short for `latest` to be appended, account reads with params after the block, and params that aren't an array (eth_getBlockByNumber's `'safe'` included) fail with Colibri's refusal; eth_getBlockByNumber's `null` params are Colibri's (as at 2700) |
| `colibri-unproven-block-hash` | 2754 | a Colibri-only order: `eth_getBlockByHash` at a 32-byte hash, lower or upper case, is Colibri's; at a 31-byte hash, a number, `latest`, `safe`, `finalized`, `justified`, a hash after `0X`, an object or no params, refused |
| `colibri-unproven-off-position` | 2787 | a tag outside the block parameter, and methods without one: still Colibri's, an account read without its block at an appended `latest`. Recorded with `colibri-bound` too: `eth_blockNumber` at a tag is refused, and the receipt of no such transaction fails |
| `colibri-unproven-fee-methods` | 2850 | `eth_gasPrice` and `eth_feeHistory` from Direct |
| `colibri-unproven-fee-quote-quorum` | 2869 | a fee quote from the quorum, `verified: true` (with `fee-headroom`) |
| `colibri-unproven-fee-quote-direct` | 2891 | a fee quote from Direct, `verified: false` (with `fee-headroom`; `fee-combination`: `answered: 1`, and B's header read, which fails) |
| `colibri-unproven-trust` | 2924 | a call's trust, at `pending` or `latest`, is Direct's; code at `latest` carries Colibri's proof |

- **The codec vectors** in `vectors/chain.json`:
  - **`methods.source_capabilities`** come from the patched router. Colibri's entry names both patches, and keeps the pinned list as `unpatched`.
  - **`fee_quotes`:** the four Colibri cases are no longer `verified`, and name both `fee-headroom` and `colibri-unproven`.
  - **What stays pinned:** the source orders and the failure texts. Their cases ask for none of the methods Colibri no longer serves: `all-tried`, which has every source fail, asks a balance at `latest`, since a call would now leave Colibri out. The core builds the texts from the messages recorded with them.

##### What #1048 took later

Three commits of #1048 after `a515f9a7` (`a21724f1`, `ce3b5ae8` and `41d41275`) bind more of Colibri's answers (#1060). They are the patch `colibri-bound`, main's lines applied after `tx-lookups` and `colibri-unproven`, whose edits it builds on, so a scenario names all three.
- **A transaction lookup's answer must be the requested transaction's.** In privacy mode Colibri 3.0.3's receipt lookup (`verify_pap_tx.c`) takes the block and index from the prover's `tx_cache`, which nothing authenticates, and proves the receipt at that index without comparing its transaction's hash with the one asked for. A lying prover could hand back another transaction's proven receipt, and a reverted send would read as confirmed. So an answer whose `transactionHash` (a receipt's) or `hash` isn't the requested one, or isn't there, fails with `Colibri's proven <method> answer is not for the requested transaction`, and the mined answer in hand stands.
- **An absence proves nothing.** Colibri answers a hash its prover holds as pending with success and no data. So its `null` or pending answer never replaces a mined answer it was asked to prove; and with none in hand (a Colibri-only order, or every later source failed) it is served `verified: false`, without its trust. It is an answer, not a failure: neither is recorded for the page's route.
- **The tip and tagged block numbers** ([Colibri](#colibri)): `eth_maxPriorityFeePerGas` isn't served, and `eth_blockNumber` only with no params.
- **The records it changes:** two of the 362 before it, `tx-lookup-colibri-only-order` and `colibri-unproven-off-position`, now recorded with it. A run of all 362 with and without it found no other.
- **New scenarios** port the three commits' tests:

| Scenario | Shows |
|---|---|
| `colibri-bound-other-transaction` | Direct's mined answer stands when Colibri's is another transaction's, names none, names it by something that isn't a string, or isn't an object |
| `colibri-bound-hash-case` | the same hash in another case is the requested one; another hash isn't |
| `colibri-bound-colibri-only-other` | a Colibri-only order fails with Colibri's own refusal |
| `colibri-bound-absence-keeps-mined` | Colibri's `null` or pending answer leaves Direct's mined one |
| `colibri-bound-colibri-only-absence`, `-absence-later-sources-failed` | with nothing else in hand, Colibri's `null` or pending answer is served unverified, without trust |
| `colibri-bound-absence-no-failure` | a page's next lookup still asks Colibri |
| `colibri-bound-block-number`, `-colibri-only` | `eth_blockNumber` is Colibri's with no params alone |
| `colibri-bound-priority-fee`, `-colibri-only` | `eth_maxPriorityFeePerGas` is never Colibri's |

#### Main's #1148

How the Ant profile's scans run since freedom-browser #1148 (`b0cd6012`, for #596): the rounds, the hand-off to Direct and what each teaches ([Logs](#logs)). Blockscout's log index, the second full-history source the pinned router pairs with an endpoint, has refused scripted clients since 2026-11-06, and main dropped it there. Two of the bridge's wordings came with it and after: Nethermind's refusal `Logs request reads <n> blocks without the log index, over the maximum of <cap> per request` (#1147), and the words Ant takes for a throttle since v0.5.80, on which it no longer halves its window (#1427).

It is the reference patch `direct-scans` (`vectors/generator/chain-direct-scans.js`): main's code for the rule, applied in memory to the pinned router and to the pinned bridge. The pinned router's code for Blockscout stays, unreached, since the patched bridge doesn't name it; the scenarios that asked it are gone. `chain.json`'s Ant profile is the patched bridge's, an error the pinned one reads differently keeping that as `unpatched`.
- **The pinned router's scans** run in a read order without Direct, `[myotis, colibri, quorum]`, as main's own tests of them do since #1148: the pinned bridge excludes Direct and the patched one doesn't. The 20 that scan a numeric range come out differently, in their rounds or in what the endpoints are known to serve, and are recorded patched (`DIRECT_SCANS_PATCHED`); the rest come out the same.
- **The 35 new ones** (`ant-direct-*`, and `bridge-router-single-answer-direct`) port the test's cases from #1148, most of them in Freedom's default order, where Direct follows the quorum. Their own (from `design 0005: Logs`) add the two budgets, what Direct learns, an agreement's text, and the orders without a quorum or with Direct first.
- **A scan over no numeric range** has no span to learn from, so its members are still cut at `configured` when Direct comes next, and Direct asks again. Main's test of slow members doesn't show it (its mocked `fetch` ignores the abort); `bridge-router-slow-members-agree` is recorded over a numeric range, as every scan of Ant's is.

#### Main's #1650

**2026-12-29, an Ant scan's result cap** (freedom-browser #1650, merged into main as `e9c5c397`, its commits `639ed3eab`, `651dbfaeb`, `9c475b80d` and `07c3d283c`; the follow-up the rust-core merge needs). On main, Ant's log scan narrows its window when an answer is too big: the router drops the download past 4 MiB, before parsing, and refuses it as a response-size limit. The pinned bridge, too, answered `Chain response exceeds bridge limit` past its 16 MiB, and Ant halved on that. Through the core, an answer past the 18 MiB cap was `too_large`, a plain error with no code. The Ant profile ranked that as the endpoint's, so each endpoint was asked in turn, each answer downloaded to the cap. The bridge then rewrote it as `endpoint unavailable`, which Ant doesn't narrow on, so a scan that large failed on every try. And the truncation check took a probe too large to read as a failed check, so it accepted the answer. The core now does what main does ([Logs](#logs)):
- **The Ant profile caps each result at 4 MiB** (`LOG_SCAN_MAX_RESPONSE`, `ReadOptions::ant_scan`'s `max_answer_bytes`). A result over it is `OversizedResponseError`: `-32005`, `response size exceeds 4194304 bytes; narrow the block range`. It is ranked as the request's, and it is no range cap.
- **The truncation check fails closed:** a probe answer too large to read, past the bounds' cap, is earlier logs. Through the quorum it is one vote, which takes m members. The check's quorum groups votes by whether they say there are earlier logs, not by the whole result: such an answer and any non-empty list are the same vote, two different lists included, in every round. Before, the core grouped the check's votes by the whole result, so two members listing different earlier logs didn't agree, and the suspect answer was accepted.
- **The record:** this text and the core's tests (`fc-chain`'s `tests/machine.rs`, its `ant` unit test, and `freedom-cored`'s `tests/chain.rs`); no vector changes. Every scenario of `chain-replay.json` and `chain.json` answers far below 4 MiB, so none comes out differently. Apart from `oversized-quorum` below, it is no deviation: the core does what main does. Its full record is a reference patch, as `direct-scans` is for #1148: main's router and bridge code for the rule, applied in memory to the pinned ones, with scenarios porting #1650's tests (`ant-log-scan-routing.test.js`, `ant-chain-bridge.router.test.js`). That needs the generator run against the reference's install, and is left for the replay's next regeneration.
- **The bridge** needs no change: it keeps a safe-integer code, and a coded refusal whose "response size" wording ranks as the request's isn't rewritten, so Ant gets `-32005 Chain request failed: response size exceeds 4194304 bytes; narrow the block range` and halves its window. At one block it gets `-32005 Chain request failed: log answer over 4194304 bytes for a single block`, and abandons the pass.
- **A departure from #1650, deviation `oversized-quorum`** (Codex's reviews of core #771). #1650 drops an answer past 4 MiB unread, as a refusal of the request. That changes what the router counts, not only what it returns. Each of three reviews found a way it loses logs Ant used to get, and main has the first (freedom-browser #1653):
  - **A stale `[]` beside two answers over the cap.** On a span no quorum is known to serve (k = 3, m = 2), a stale endpoint answers `[]`, then two members send the same 5 MiB of logs. At 18 MiB those two agreed. At 4 MiB only the `[]` served the span, and Direct reused it, `verified: false`. An empty answer has no truncation check, so Ant read the span as holding no logs and never narrowed. The review reproduced it with simulated RPCs: 5,000 logs at 18 MiB, none at 4 MiB.
  - **One answer over the cap beside a range hint.** Over `0x0`–`0x4000`, `a` answers a stale `[]`, `b` `-32005 query exceeds max block range 10000`, and `c` 5 MiB. At 18 MiB `a` and `c` both served the span, so their disagreement kept it the quorum's, and Ant narrowed on `b`'s hint. At 4 MiB Direct reused the `[]`.
  - **The halved retry.** The same three, over 65,536 blocks; Ant halves. Over 32,768 blocks `b` is left out and `c` throttles. At 18 MiB `c` had served the wider span, so the quorum kept the narrower one, and Ant narrowed until `a` and `b` agreed at 8,192 blocks (631 logs in the review's model). At 4 MiB only `a` had served it, and Direct reused its `[]` at 32,768.

  Patching each case found the next, so the core kept #1650's outcome and not its bookkeeping, until the ninth review replaced that with main's bookkeeping and two checks (below). **The invariant then:** for an answer between 4 MiB and the bounds' 18 MiB, every decision is the one the core made before #1650 with the full answer. That covers served spans, votes and disagreement, cooldowns, caps learned, and so what later, narrower requests see. The outcome changes: where it would have been a result over 4 MiB, it is the refusal, with no cooldown and no cap. Three rules decided on the fourth and fifth reviews (below) also change decisions before the outcome: where a round ends, Direct's fallback, and known matches. The path before #1650 is otherwise kept whole, and the cap is one test at the outcome:
  - **Memory and main's process.** The core read each member's answer to 18 MiB before #1650, so its memory bound is unchanged. #1650 cut the download so that main's process wouldn't parse a large answer. Through the core, main parses none: `shell.rpc` relays the bytes. The bridge, which does parse the core's reply, never gets a result over 4 MiB. The cost is bandwidth: until Ant has narrowed below the cap, a scan of tens of MB downloads up to 18 MiB per member before it is refused, not 4 MiB.
  - **Past the bounds' cap** an answer is too large to read. From the fourth review to the eighth it was counted the way a read answer would be, a vote of its own with a served span; since the ninth it is the endpoint's failure, as on main, and only the `[]` bar reads it, as saying the range holds logs.
  - **A junk body** (the third review) is the endpoint's failure, as before, at any size up to the bounds' cap. With a correct `[]` first, one endpoint offline and a persistent 5 MiB body that isn't JSON, Direct reuses the `[]`, request after request. Past the bounds' cap a body can't be told from an answer, so over more than one block it counts as one, and Ant narrows. One block can't hold that many logs, so there it is the endpoint's failure again, and a junk body can't keep the scan from that block's answer.
  - **One block.** A result over 4 MiB there can't be narrowed, so it is refused in words none of Ant's needles match. Ant v0.5.81 returns it from its scan, keeps the scan's progress, and retries a failed rediscovery after 15 s, doubling to at most 5 minutes (`crates/ant-chain/src/discover.rs`, read from its `v0.5.81` tag). The core's own retries are bounded.
  - **Where the core still differs** from before #1650 for a request, it is with a refusal Ant narrows on, or at one block one it stops on, never a silent `[]` the core didn't give before; across requests, see the known limit below. Where main's #1650 and the core before it differ, the core takes the refusal (the decision on the fourth review, below). The request's error is the first of the request's rank. An answer over 4 MiB, read or not, adds its refusal at that rank, as main's error does, and a request-ranked error before it outranks it, as `-32602 query returned more than 10000 results` does. A range refusal that taught its endpoint's cap ranks lower, as a hint.
- **Codex's fourth review of core #771,** against the invariant, and against main, which is what users have today:
  - **Narrowing can lose logs an answer over the cap held.** k = 3, m = 2, a fresh span of 32,768 blocks. `a` sends 5 MiB of logs, some of them in the first 8,192 blocks; `b` and `c` name caps of 10,000 and 100 blocks.
    - Before #1650, Direct served `a`'s answer.
    - Now it is refused, and Ant halves. Over 16,384 blocks `a` throttles, and Ant is told `b`'s cap. Over 8,192 blocks only `b` can serve the span, and its stale `[]` was served unchecked.

    Main's #1650 does the same, traced through its router at `e9c5c3975`. It was first left as a known limit shared with main; the fifth review's known matches close it for an answer that is read (below).
  - **An answer over the cap keeps no round alive for a fallback.** A fresh span, k = 4, m = 3: `b` answers `-32602 query returned more than 10000 results`, `c`'s answer is over the cap, `a` would answer a stale `[]`, and `d` hangs.
    - Before #1650, with `c`'s answer past the bounds' cap, `c`'s failure left the round unable to reach m, and `b`'s error ended it. With `c`'s answer read (5 MiB), the round waited for `a`, and Direct reused its `[]`, because its reuse outranks a request-ranked error once a candidate exists.
    - Main's #1650 counts `c`'s answer as a refusal and ends with `b`'s error either way.
    - Where the two differ, the core takes the refusal. Its round ends where main's does, `a` and `d` cut, and the request ends with `b`'s error, Direct unasked. (The eighth review narrowed the bar this took; the ninth replaced it with main's bookkeeping, under which the round ends so on its own.)

    The answer over the cap still serves the span, votes, and counts for later requests as before #1650. A body that isn't an answer is the endpoint's failure, so it can't trigger this, and an agreeing quorum under the cap still wins.
    - Round 2's case now ends with `c`'s refusal in every order. Before #1650 it ended with `b`'s hint. Main's #1650 refuses in the two orders with `a` last, and serves the stale `[]` in the other four (freedom-browser #1653).
    - At m = 3, a `[]` before an answer over the cap ends with the refusal, where main and the core before #1650 both served the `[]`.
  - **One-block recovery after a wider scan.** Over 4,097 blocks, `a` answers `[]`, `b` is offline and `c` sends a body past the bounds' cap. Both `a` and `c` served the span, so Ant is refused and narrows. At one block, `c`'s earlier body still counted as served, so the quorum kept the span and Direct was barred. Now an answer too large to read is kept apart as the endpoint's unread span, which never counts for one block. Only `a` has served the span there, and Direct serves its `[]`, as before #1650. The eighth review removed unread spans: after a wider scan `c`'s body has served no span, and Direct serves `a`'s `[]` at one block.
- **Codex's fifth review of core #771:**
  - **Narrowing skipped logs both references return.** The fourth review's case, with `c` answering a late HTTP 503 over 32,768 blocks and the right logs over 16,384.
    - Main's #1650 ends its first round once `a`'s refusal and `b`'s cap leave it unable to reach m, cutting `c` without a cooldown. When `a` throttles over 16,384 blocks, Direct reuses `c`'s logs.
    - The core counted `a`'s vote and waited for `c`, which cooled down. Ant was then told `b`'s cap, and `b`'s stale `[]` was served over 8,192 blocks. The core before #1650 served `a` at once.

    Two rules fix it, and close the fourth review's first case:
    - **The round ends where main's does.** Once an answer over 4 MiB is in and the other answers can't reach m, the members still out are cut, not cooled. The scan asks no round only such an answer could complete.
    - **Known matches** ([Logs](#logs)). The blocks of the logs an answer over 4 MiB held, read and refused for its size, bind every unverified answer for those blocks until a verified quorum answer clears them or they expire. `b`'s `[]` leaves out `a`'s block and is refused as `MissingLogsError`, which Ant retries later rather than narrowing.

    With `a`'s answer read, `a` and `c` have served the 16,384 blocks, so the quorum keeps them. Ant is told the widest span a quorum verifies, and over 8,192 blocks `b`'s `[]` and `c`'s logs disagree, so the request fails for Ant to retry. With `a`'s answer past the bounds' cap, which serves no span, Direct serves `c`'s logs, as main does. With `c`'s 100-block cap instead, `c` is cut before it names it and is asked again over 16,384 blocks, as on main, and over 8,192 blocks `b`'s `[]` is refused as missing logs, where main serves it.
  - **Unread history stranded a healthy provider.** `a` sends the logs, `b` is offline, and `c` sends a body past the bounds' cap and then goes offline. Both references serve `a`. `c`'s unread span still barred Direct after its cooldown, even at one block. Now a failure of the endpoint's own at a span no wider withdraws its unread span, and an unread span never counts for one block. Since the eighth review, Direct reuses `a`'s logs at once.
  - **The known limit that stays:** an answer past the bounds' cap holds no blocks the core can read. So after one, a stale `[]` both references serve is served too: the fourth review's first case, and the halved retry's second request, which has no answer over the cap. Main and the core before #1650 serve that `[]` sooner.
- **Codex's sixth review of core #771:**
  - **Matches were lost when only an unreadable answer tripped the bar.** A fresh span of 32,768 blocks, k = 3, m = 2: `a` answers a small list with a log at block 0x10, `b` names its 10,000-block cap, and `c`'s answer is past the bounds' cap.
    - Main's #1650 reuses `a`'s answer, as does the core before #1650 with `c`'s answer past the bounds' cap. With `c`'s answer read and different from `a`'s, before #1650 `a` and `c` both served the span, so reuse was barred and `b`'s hint won.
    - The core refused it, but kept no matches, since only `c`'s answer was over the cap and it is unreadable. Over 16,384 blocks `a` and `c` throttle, withdrawing `c`'s unread span, and Ant is told `b`'s cap. Over 8,192 blocks `b`'s stale `[]` was served.
    - Now every readable answer the size rules deny is a known match, so `b`'s `[]` is refused as missing logs.
    - With `c`'s answer read (5 MiB, different from `a`'s), `a` and `c` served the span, and the quorum keeps it over 16,384 and 8,192 blocks: the request fails instead.
  - **Correct retries stayed blocked.** Collapsing to `[min, max]` refused even complete answers. In Codex's replay, Direct alone with 5,000 distinct blocks in 5 MiB, main accepts all 2,730 logs at the halved span. Now the blocks are kept exactly, within a machine-wide bound sized for one maximal answer, and the oldest filter goes whole past it.
  - **A shared clock.** Answers for disjoint ranges refreshed a filter's whole expiry. Now each answer's matches expire on their own clock.
  - **Clearing broke the bounds.** Eight verified interior cuts split a span into nine, and the next insertion merged across the holes, bringing cleared matches back. With exact blocks a verified answer removes exactly its range, and nothing merges. Cleared memory is released.
- **Codex's seventh review of core #771:**
  - **Two logs in one block could cost Ant a batch.** `a` answers 1,001 `BatchCreated` logs, the first two in block 16, and only the first names the user's batch. Both references serve `a`'s list. After narrowing, `b` silently returns the newest 1,000. Every distinct block survived, so the core served `b`'s answer, and Ant advanced without the batch. Now the known matches keep how many logs each block held, and `b`'s answer, one short at block 16, is refused as missing logs. One with the same counts is served.
  - **Five minutes bounded each entry, not the stall.** Ant v0.5.81's daemon retries with backoff and restarts wide, so each restart read the same answer over the cap and recorded the same false match again. Now a block already known, live or as a tombstone, isn't recorded again: a match blocks at most 5 minutes in any hour. Expired entries are released on every check, not only on insertion. The eighth review reversed this: a fresh answer protects its logs again (below).
- **Codex's eighth review of core #771,** with the decision to narrow the bar itself, and to choose safety over liveness for the stall:
  - **The bar narrowed** (superseded by the ninth review's model). After any answer over 4 MiB, Direct had no fallback, so the core narrowed where both references serve a good, readable answer at once, and everything after narrowing needed evidence. Now Direct's fallback after one is the first answer under the cap, if it holds logs and every known match; a `[]`, or one that leaves out a known match, stays barred. Unread spans go with it: the bar now does their job, barring the stale `[]` beside an answer past the bounds' cap, and they had kept a span the quorum's where both references serve `a` at once. The effect:
    - R5.2 and R6 past the bounds' cap serve `a`'s answer at once, as both references do;
    - so does the eighth review's first case (`a`'s 5,001 logs under the cap, `c`'s newest 5,000 over it, read);
    - R1, R2, both m = 3 cases, R4.2 and the halved retry still refuse, their fallback a `[]`;
    - R6 with `c`'s answer read still refuses, `a` and `c` having served the span.
  - **The first count won when it was too low.** `c`'s newest logs over the cap, one at block 16, came before `a`'s two, and the insertion skipped known blocks, so `b`'s newest 1,000 passed at 8,192 blocks. Now each answer's matches are kept apart, and the check holds an answer to the most any live one saw.
  - **A tombstone suppressed fresh evidence.** With a growing head, 465 s into Ant's backoff `a` supplied both events again, but its count was discarded, and over 93 more blocks `b`'s short list was served. Tombstones are gone: each answer's matches hold 5 minutes after it, and a fresh answer protects them again.
  - **Safety over liveness**, the decision: a lost batch is for good, a stall fails closed. A configured endpoint that keeps returning answers over the cap, with logs every other endpoint lacks, stalls that range for as long as it does: a known limit.
  - **Verified reads sweep** expired matches too, and the memory bound now counts the store's own overhead, its filters kept as 32-byte digests.
- **Codex's ninth review of core #771,** and the model that replaces the invariant above. Every blocker since the fourth review had one root: the core kept 0.51.0's bookkeeping for an answer over 4 MiB but main's outcome, a refusal and narrowing, and together they walked paths neither reference takes.
  - **The case.** A fresh span of 32,768 blocks, k = 3, m = 2, four providers. `b` and `c` name 10,000-block caps, then `a`'s 5,001 logs come over the cap; `d` caps at 20,000.
    - Over 16,384 blocks `a` throttles and `d` returns all 1,001 logs. Main reuses `d`'s. The core counted `a`'s wider span beside `d`'s, so the quorum kept the span and Ant halved.
    - Over 8,192 blocks `b` and `c` agreed on the newest 1,000, without the one log at block 16 that names the user, and cleared `a`'s evidence. Two matching `[]` passed too.
  - **The model now:**
    - **main's bookkeeping:** an answer over 4 MiB is the endpoint's failure for every decision, as main's `too_large` is: no served span, no vote, main's round end and cuts, main's Direct eligibility and reuse, no cooldown and no cap, main's kept error;
    - **check 1, the `[]` bar:** it refuses an answer with no logs in a request that saw an answer over the cap saying the range holds logs;
    - **check 2, known matches:** it holds every answer the core would serve, a quorum's included, to the logs recent answers over the cap held. A quorum that leaves one out is refused and clears nothing.

    The invariant: whatever the core serves for a request is what main's router serves for it, or a refusal. [Logs](#logs) states the model, why narrowing after a refusal loses no log main's sequence keeps, and the named limits (the tenth review closed the 5-minute residual case at final blocks).
  - **What it removed:** votes for answers past the bounds' cap, their served spans, the round-end tracking, the reuse bar's own fallback rules, and the keeper's refusal that ended nothing. The deque of known matches now has a fixed capacity.
  - **R9:** `d`'s list is served over 16,384 blocks, as on main. A narrower request where `b` and `c` agree without the log at block 16, or on `[]`, is refused as missing logs and clears nothing.
- **Codex's tenth review of core #771:** the per-request invariant held, with no divergence from main found. One blocker remained across requests: the 5-minute expiry lost a refused answer's logs while Ant was still retrying.
  - **The case.** A fresh span of 32,700 blocks, k = 3, m = 2. There are 6,000 events five blocks apart from offset 16. `b` answers first, over the cap, with the oldest 5,000. `a` and `c` agree on the newest 1,000, the oldest of which, at offset 25,016, names the user.
  - **Before the fix:**
    - Main and the core before #1650 serve `a` and `c`'s; the core refused them for `b`'s missing logs.
    - One new event displaces the user's log, and at 15, 45, 105 and 225 s `a` and `c` win again with the shifted list, each refusal protecting only that list. The original evidence expired at 300 s.
    - At 465 s the span passes 32,768, all three name the cap, and Ant halves. The second window passed with the shifted list, and Ant saved its progress past the user's block.
  - **The fix:** a refused answer's evidence is kept until a passing answer covers it, with finality keeping reorgs from stalling.
    - Matches at final blocks, 64 below Ant's head (the highest numeric `toBlock` of its scans), have no time expiry. Near the head they keep the 5-minute expiry, since Ant rereads its 1,024-block tail.
    - Eviction drops protection last.
    - Named limits: evidence is in memory, so a restart drops it; and a false match at a final block stalls that range until cored restarts.
  - **R3 and R5.1** end with `MissingLogsError` and `c`'s logs respectively, not another halving; the boundary scenarios above say so.
- **The truncation check's grouping holds for every read,** as on main, where every check groups so (`oversizedVotes: true`): two different non-empty lists establish truncation for a default read's quorum too, whose answers keep the bounds' 18 MiB.
- **Its boundary vector** (Goals: every deviation has one) belongs in `chain-replay.json`, recorded from the reference with #1650 patched in, which needs the generator run against the reference's install. It isn't generated here. It would hold:
  - `deviation-oversized-quorum-stale-empty`: Gnosis, the Ant profile, read order `[quorum, direct]`, k = 3 and m = 2, a fresh span `0x0`–`0x1000`; `a` answers `[]` at 10 ms, `b` and `c` the same 5 MiB of logs at 20 and 30 ms. The patched reference ends with Direct's reuse of `a`'s `[]` (`source: direct`, `verified: false`); the core, with `-32005` `response size exceeds 4194304 bytes; narrow the block range` after the three exchanges and nothing more asked;
  - `deviation-oversized-quorum-range-hint`: the same, over `0x0`–`0x4000`: `a` answers `[]`, `b` `-32005 query exceeds max block range 10000`, and `c` 5 MiB of logs. The patched reference ends with Direct's reuse of `[]`; the core, with `c`'s refusal (before #1650 it ended with `b`'s hint);
  - `deviation-oversized-quorum-halved`: two requests on one machine, over 65,536 and 32,768 blocks, with the halved retry's answers. The patched reference serves `a`'s `[]` at the first. The core refuses it (the `[]` bar), and refuses `a`'s `[]` at the second as missing logs, `c`'s read log at 0x10 being known;
  - `deviation-oversized-quorum-agrees`: `a` and `b` the same logs under the cap, `c` over it: both end with the quorum's answer, verified;
  - `deviation-oversized-quorum-known-matches`: the fourth review's first case, three requests on one machine. The patched reference serves `b`'s `[]` at the third; the core refuses it as missing logs;
  - `deviation-oversized-quorum-late-failure`: the fifth review's 503 case. The patched reference and the core both serve `c`'s logs at the second request;
  - `deviation-oversized-quorum-held`: the tenth review's case, eight requests on one machine over 465 s. The patched reference serves `a` and `c`'s newest 1,000 at the first; the core refuses every answer that leaves out the user's log, and serves the half that holds it.

  Until it is generated, these `fc-chain` tests hold the boundary, each against main's outcome:
  - `a_stale_empty_list_beside_two_answers_over_the_cap` (R1);
  - `a_stale_empty_list_a_range_hint_and_one_answer_over_the_cap` (R2 in every order, m = 3);
  - `members_out_after_an_answer_over_the_cap_end_as_on_main`;
  - `the_request_keeps_its_first_error_of_the_requests_rank`;
  - `answers_over_the_cap_end_each_round_as_on_main`;
  - `a_halved_scan_still_counts_the_answer_over_the_cap` (R3);
  - `narrowing_keeps_the_logs_an_answer_over_the_cap_held` (R4.1);
  - `an_answer_over_the_cap_keeps_no_round_alive_for_a_fallback` (R4.2);
  - `a_late_failure_doesnt_lose_the_logs_of_an_answer_over_the_cap` (R5.1);
  - `an_answer_too_large_to_read_doesnt_strand_a_healthy_provider` (R5.2);
  - `a_list_holding_every_known_match_is_reused_after_an_answer_over_the_cap` (R6);
  - `a_complete_retry_is_served_after_a_size_refusal` (R6, Direct alone);
  - `a_cutoff_inside_a_block_is_missing_logs` (R7);
  - `a_fuller_list_is_reused_beside_a_newer_one_over_the_cap` and `the_highest_count_seen_at_a_block_holds` (R8.1);
  - `fresh_evidence_after_expiry_protects_again` (R8.2);
  - `a_quorum_that_leaves_out_a_known_match_is_refused_and_clears_nothing` (R9, both variants);
  - `a_refused_answers_logs_hold_while_ant_retries` (R10, the tenth review's case);
  - `a_reorg_near_the_head_heals_and_a_final_match_holds`;
  - `a_junk_body_is_the_endpoints_failure` and `one_block_recovery_after_a_wider_scan`;
  - and the store's own, in `machine::logs::tests`.

## Implementation steps

1. **Codecs and vectors:**
   - normalization, and the `stableValue` digest with its equivalence vectors;
   - `feeQuote`, with main's #749 headroom and its block (the `fee-headroom` patch), Myotis payload classification;
   - B's combination (`fee_combinations`);
   - the Ant profile's ranking and cap parsing;
   - the broadcast refusal list and transaction hash;
   - byte parity from the pinned JS.
2. **The replay harness** (`vectors/chain-replay.json`).
3. **`fc-chain`:** the machine, replayed.
4. **`freedom-cored`:**
   - fragmented responses and bulk credit in `fc-protocol` and the transport;
   - the chain thread and the `chain.*` methods;
   - `shell.rpc`'s new parameters and `not_sent`;
   - the new verified operations;
   - `colibri_faults` in `core.hello`, and Colibri's `fault` bit.
5. **freedom-browser:**
   - the executors;
   - Colibri's `fault` bit, for a core that offers `colibri_faults`;
   - main's chain I/O pool and fragment handling;
   - the router, the fee quote and the broadcast become drivers, with main's broadcast record and reply fencing;
   - A's check at confirmation, from `chain.fee_reference`, with the floor in R at the pin bump to the core's floored quotes;
   - the wallet's intent records, nonce reservations and retry rule, with the *taken* search from its bracket, *Couldn't confirm* and closing by hand ([State history](#state-history));
   - delete the JS router.

[0002](0002-signing.md)'s non-goal on fee estimation and broadcasting is amended there: fee quotes, reads and broadcast routing move into the core with step 5, while nonces and gas limits stay in main.

## Open questions

1. **Revert agreement:** **decided** (the user, 2026-12-23): the same code and data from m providers count as agreement. See [Quorum](#quorum).
2. **Colibri's coverage.** Main's #1046 and #1060 settle most of it ([Colibri](#colibri), Unproven answers and Unbound answers). The router now asks Colibri 3.0.3 only what it proves for the requested block: no `eth_gasPrice` or `eth_feeHistory`, no `eth_call` or `eth_estimateGas` (in privacy mode Colibri runs them on code it doesn't check), no tag but `latest`, account reads at `latest` alone, and blocks at `latest`, a number or a hash. A call is Colibri's again only once a release binds the code it runs to the proven code hash and proves every call it answers. Still unknown:
   - for [State history](#state-history): how far back its prover reaches for a block by hash with its transactions, which 3.0.3 compares with the requested hash. The sender's nonce at a block hash isn't Colibri's at 3.0.3: that read goes to the quorum, within W, until a Colibri release ties an account read to the requested block.
3. **Gnosis' Direct after a failed quorum** has nothing to ask without API keys. Intended? Why they didn't run a call reaches the caller since `member-errors`; an endpoint that was only down isn't asked again.
4. **Myotis' head-of-line wait.** Methods Myotis doesn't serve take a slot before being refused. Checking the method first is a pure improvement, but observable in timing.
5. **The wallet's texts and UI** (step 5): how to show "sent, unconfirmed", unresolved and "taken" intents, and how to offer the same bytes again or a replacement at the same nonce. [State history](#state-history) decides one part (#94): *Couldn't confirm*, and closing such an intent by hand, with its text.
6. **HTTP statuses on broadcast.** A 401, 403 or 429 is ambiguous here, although a gateway usually answers it before forwarding. Is a misconfigured key showing `uncertain` acceptable, or should these be refusals?
7. **Pinning and trust** (roadmap 3.1): whether a quorum of unpinned `latest` reads may be called `verified`.
8. **Endpoints' chain** (#93): **decided** (the user, 2026-10-22): in main, re-checked hourly, and a mismatched user source isn't saved. See [Endpoints serve their chain](#endpoints-serve-their-chain-decided-93).
9. **Fee plausibility** (#92): **decided** (the user, 2026-10-22): A, with a threshold relative to the current network fee, and B across several endpoints; tightened in #109's review: mixed quotes combine as EIP-1559 where a verified header shows it, and one endpoint's reference permits no auto-approval. See [Plausibility](#plausibility-decided-92).
10. **An independent tip reference.** In A's verified case, R's priority part comes from B's quotes. The tips paid in Colibri's verified latest block, read with its transactions, would bound it independently. That read is heavier and close to C, which isn't adopted; this is open, not proposed.
11. **'Taken' evidence** (#94): **decided** (the user, 2026-10-22): the search starts from a bracket, with Colibri's proven reads where Colibri covers them; no block scan, and no state-serving or archive endpoint beyond Colibri; out of reach, an intent stays held and is shown as *Couldn't confirm*; the 8192-block bound stays; closing by hand only when the verified nonce at F is past N, with text that says it proves nothing about the payment. See [State history](#state-history).
