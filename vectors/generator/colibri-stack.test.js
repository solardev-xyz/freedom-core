'use strict';

// colibri.js's stackExhausted over synthetic runs: both ends the WASM build
// takes when the stack runs out are recorded the same way, and a run that
// differs in anything but the depth is refused (freedom-core #695's review).

const assert = require('node:assert/strict');
const test = require('node:test');
const { stackExhausted, MIN_RECURSION_READS } = require('./colibri');

const kase = { id: '1-receipt-unknown', chain: 1 };
const HASH = `0x${'c0'.repeat(31)}01`;
const miss = { op: 'store_get', key: 'tx_pending_1', found: false };
const before = [{ op: 'request', index: 0 }, { op: 'create', ctx: 1 }, { op: 'step', ctx: 1, status: '{"status": "pending"}' }];

function run({ reads = 1200, trap = 'RangeError: Maximum call stack size exceeded', extra = [], tail, outcome } = {}) {
  const range = trap.startsWith('RangeError');
  const text = range ? 'Maximum call stack size exceeded' : 'memory access out of bounds';
  return {
    recorder: {
      events: [...before, ...Array.from({ length: reads }, () => ({ ...miss })), ...extra, { op: 'step', ctx: 1, trap },
        ...(tail ?? (range ? [{ op: 'free', ctx: 1 }] : []))],
    },
    outcome: {
      requests: [{ method: 'eth_getTransactionReceipt', params: [HASH] }],
      outcomes: [outcome ?? {
        ok: false,
        error: { name: 'ProviderRpcError', message: `Error in rpc call eth_getTransactionReceipt["${HASH}"] : ${text}`, code: -32603 },
        ...(range ? {} : { traps: ['memory access out of bounds'] }),
      }],
    },
  };
}

const recorded = (r) => ({ events: r.recorder.events, outcomes: r.outcome.outcomes });

test('a RangeError and a bounds trap, at any depth, are recorded alike', () => {
  const shapes = [run(), run({ reads: 1777, trap: 'RuntimeError: memory access out of bounds' }), run({ reads: MIN_RECURSION_READS })];
  for (const r of shapes) stackExhausted(kase, r);
  for (const r of shapes.slice(1)) assert.deepEqual(recorded(r), recorded(shapes[0]));
  assert.deepEqual(shapes[0].recorder.events.slice(-2), [miss, { op: 'step', ctx: 1, trap: 'stack exhausted' }]);
  assert.deepEqual(shapes[0].outcome.outcomes, [{ ok: false, stack_exhausted: true }]);
});

test('an early bounds fault is not a recursion', () => {
  assert.throws(() => stackExhausted(kase, run({ reads: 1, trap: 'RuntimeError: memory access out of bounds' })), /not a recursion/);
  assert.throws(() => stackExhausted(kase, run({ reads: MIN_RECURSION_READS - 1 })), /not a recursion/);
});

test('any other read or write before the end is refused', () => {
  assert.throws(() => stackExhausted(kase, run({ extra: [{ op: 'store_get', key: 'tx_pending_100', found: false }] })), /pending list/);
  assert.throws(() => stackExhausted(kase, run({ extra: [{ op: 'store_del', key: 'tx_pending_1' }] })), /pending list/);
});

test('anything after the end but its own is refused', () => {
  assert.throws(() => stackExhausted(kase, run({ tail: [{ op: 'free', ctx: 1 }, { op: 'store_del', key: 'tx_pending_1' }] })), /free alone/);
  assert.throws(() => stackExhausted(kase, run({ trap: 'RuntimeError: memory access out of bounds', tail: [{ op: 'store_del', key: 'tx_pending_1' }] })), /nothing/);
  assert.throws(() => stackExhausted(kase, run({ tail: [{ op: 'free', ctx: 2 }] })), /free alone/);
});

test('another outcome or another trap is refused', () => {
  assert.throws(() => stackExhausted(kase, run({ outcome: { ok: false, error: { name: 'ProviderRpcError', message: 'bad argument', code: -32602 } } })), /outcome/);
  assert.throws(() => stackExhausted(kase, run({ outcome: { ok: true, result: null } })), /outcome/);
  assert.throws(() => stackExhausted(kase, run({ trap: 'RuntimeError: unreachable' })), /the stack's/);
});
