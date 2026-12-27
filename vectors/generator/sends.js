'use strict';

// vectors/sends.json (design 0022, SND-1 to SND-5): the rules a payment is sent
// by, and whole payments, as the sends reference decides them. Its own src/main/wallet/
// nonce-reservations.js, transaction-service.js and intent-ipc.js,
// src/main/page/page-core-sends.js, and the renderer's
// src/renderer/lib/wallet/held-payments.js, loaded whole and unpatched but
// for the renderer's `import`s, with what they require stubbed. No answer is
// computed here.

const assert = require('node:assert/strict');
const { loadWithInternals } = require('./naming');
const { buildReceipts, buildRuns } = require('./sends-run');
const { SOURCES, buildLabels, buildTracker } = require('./sends-follow');

const WALLET = 'src/main/wallet/';
const SENDER = `0x${'11'.repeat(20)}`;
const SHOP = `0x${'ab'.repeat(20)}`;
const TOKEN = `0x${'Cd'.repeat(20)}`;
const HASH = `0x${'22'.repeat(32)}`;
const CHAIN = 100;

/** What `fn` gives, or its error's code and message. */
async function answered(fn) {
  try {
    return { ok: await fn() };
  } catch (err) {
    return { error: { ...(err.code === undefined ? {} : { code: err.code }), message: err.message } };
  }
}

async function buildNonces(checkout) {
  const { reserve, __internals } = loadWithInternals(checkout, `${WALLET}nonce-reservations.js`, ['toNonce'], {});
  const read = (value) => {
    try {
      return __internals.toNonce(value);
    } catch {
      return null;
    }
  };
  const counts = ['0x0', '0x1', '0x05', '0xff', '0xFF', '0x1fffffffffffff', '0x20000000000000', '0xffffffffffffffff',
    `0x${'f'.repeat(65)}`, '0x', '', '5', ' 0x5', '0x5 ', '0x-5', '-1', '0xg', 'latest']
    .map((answer) => ({ answer, nonce: read(answer) }));
  // The reference reads a text with BigInt, the core a quantity alone.
  const deviations = { '': 'pending-quantity', 5: 'pending-quantity', ' 0x5': 'pending-quantity', '0x5 ': 'pending-quantity' };
  for (const c of counts) if (deviations[c.answer]) c.deviation = deviations[c.answer];
  const reserved = [];
  for (const [pending, held] of [[0, []], [7, []], [7, [3]], [7, [7]], [7, [9, 7, 8]], [0, [0, 1, 2]], [12, [4, 30]], [9, [8]]]) {
    const nonce = await reserve({ chainId: CHAIN, sender: SENDER, readPending: async () => pending,
      store: { ready: Promise.resolve(), heldNonces: async () => held } }, async (n) => n);
    reserved.push({ pending, held, nonce });
  }
  return { pending: counts, reserved };
}

function loadTransactionService(checkout, world) {
  return loadWithInternals(checkout, `${WALLET}transaction-service.js`,
    ['replacementFeesFor', 'refusalClass', 'toSendError', 'REFUSAL_CLASSES'], {
      '../networks/chain-data': { getFeeQuote: async () => {
        if (!world.quote) throw new Error('no quote');
        return world.quote;
      } },
      './chains': { getTxExplorerUrl: () => null },
      './remote/errors': { isRemoteSendProvablyUnsent: () => false },
      './intent-store': { closedText: String, getIntentStore: () => ({
        ready: Promise.resolve(),
        get: async () => ({ state: 'held', chainId: CHAIN, fields: world.fields }),
      }) },
      './nonce-reservations': {},
      '../core/core-client': { isStateUnknown: () => false },
    });
}

async function buildFees(service, world) {
  const dynamic = (maxFeePerGas, maxPriorityFeePerGas) => ({ maxFeePerGas: String(maxFeePerGas), maxPriorityFeePerGas: String(maxPriorityFeePerGas) });
  const legacy = (gasPrice) => ({ gasPrice: String(gasPrice) });
  const big = (1n << 255n).toString();
  const checks = [];
  for (const [old, fees] of [
    [dynamic(100, 10), dynamic(110, 11)], [dynamic(100, 10), dynamic(109, 11)], [dynamic(100, 10), dynamic(110, 10)],
    [dynamic(101, 1), dynamic(112, 2)], [dynamic(101, 1), dynamic(111, 2)], [dynamic(101, 1), dynamic(112, 1)],
    [dynamic(100, 0), dynamic(110, 0)], [dynamic(0, 0), dynamic(1, 0)], [dynamic(0, 0), dynamic(0, 0)],
    [dynamic(100, 100), dynamic(110, 111)], [dynamic(100, 100), dynamic(110, 110)], [dynamic(100, 10), legacy(1000)],
    [dynamic(3_000_000_000, 1_000_000), dynamic(3_300_000_000, 1_100_000)],
    [dynamic(3_000_000_001, 1_000_001), dynamic(3_300_000_001, 1_100_002)],
    [dynamic(3_000_000_001, 1_000_001), dynamic(3_300_000_002, 1_100_001)],
    [dynamic(3_000_000_001, 1_000_001), dynamic(3_300_000_002, 1_100_002)],
    [legacy(100), legacy(110)], [legacy(100), legacy(109)], [legacy(0), legacy(1)], [legacy(0), legacy(0)],
    [legacy(9), legacy(10)], [legacy(9), legacy(9)], [legacy(11), legacy(13)], [legacy(11), legacy(12)],
    [legacy(100), dynamic(1000, 100)],
    [legacy(big), legacy(((1n << 255n) * 11n + 9n) / 10n)], [legacy(big), legacy(((1n << 255n) * 11n + 9n) / 10n - 1n)],
  ]) {
    const fields = { type: old.gasPrice === undefined ? 2 : 0, ...old };
    checks.push({ old, fees, answer: await answered(() => service.__internals.replacementFeesFor(fields, fees)) });
  }
  const offers = [];
  for (const [old, quote] of [
    [dynamic(100, 10), null], [dynamic(100, 10), dynamic(500, 20)], [dynamic(100, 10), dynamic(50, 5)],
    [dynamic(100, 10), dynamic(105, 200)], [dynamic(100, 10), legacy(90)], [dynamic(100, 10), legacy(900)],
    [dynamic(0, 0), null], [dynamic(0, 0), dynamic(7, 1)], [dynamic(10, 10), dynamic(5, 40)], [dynamic(101, 1), null],
    [legacy(100), null], [legacy(100), legacy(500)], [legacy(100), legacy(5)], [legacy(100), dynamic(700, 3)],
    [legacy(0), null], [legacy(0), legacy(0)],
  ]) {
    world.fields = { type: old.gasPrice === undefined ? 2 : 0, ...old };
    world.quote = quote && { type: quote.gasPrice === undefined ? 'eip1559' : 'legacy', ...quote };
    const offer = await service.replacementFees('intent');
    // What it offers, it takes.
    service.__internals.replacementFeesFor(world.fields, offer);
    offers.push({ old, quote, offer });
  }
  return { checks, offers };
}

function buildFailures(service) {
  const { refusalClass, toSendError, REFUSAL_CLASSES } = service.__internals;
  const texts = [
    ...REFUSAL_CLASSES,
    'insufficient funds for gas * price + value: balance 1, tx cost 2',
    'Insufficient Funds', 'nonce too low: next nonce 5, tx nonce 4', 'nonce too high', 'Invalid Nonce', 'nonce has already been used',
    'replacement transaction underpriced: new tx gas fee cap 1', 'max fee per gas less than block base fee: address 0x1',
    'maxFeePerGas is too low', 'maxPriorityFeePerGas above', 'PriorityFee too low', 'tip above fee cap',
    'intrinsic gas too low: have 1, want 2', 'out of gas', 'execution reverted', 'transaction underpriced: gas tip cap 1',
    'SERVER_ERROR', 'HTTP 403', '429 Too Many Requests', 'invalid numeric value', 'already known', 'oversized data: 1', '', 'Zahlung abgelehnt',
  ];
  return texts.map((message) => {
    const error = Object.assign(new Error(message), {});
    const server = Object.assign(new Error(message), { code: 'SERVER_ERROR' });
    return { message, class: refusalClass(error), page: toSendError(error).message, page_server: toSendError(server).message };
  });
}

function buildPaid(checkout) {
  const { __internals } = loadWithInternals(checkout, 'src/main/page/page-core-sends.js', ['paymentContext'], {
    '../wallet/signing-confirmation': { NOT_CONFIRMED: 'SIGNING_NOT_CONFIRMED' },
    './page-custody': { guestInCustody: () => false },
    '../core/core-client': { isStateUnknown: () => false },
  });
  const word = (hex) => hex.padStart(64, '0');
  const payee = SHOP.slice(2);
  const transfer = `0xa9059cbb${word(payee)}${word('0f4240')}`;
  return [
    ['0x', '1000'], ['0x', '0'], ['0x1234', '5'], [transfer, '0'], [transfer, '7'], [transfer.toUpperCase().replace('0X', '0x'), '0'],
    [`${transfer}ffff`, '0'], [transfer.slice(0, -2), '0'], ['0xa9059cbb', '0'],
    [`0xa9059cbb${'ff'.repeat(12)}${payee}${'ff'.repeat(32)}`, '0'],
    [`0x23b872dd${word(payee)}${word(payee)}${word('01')}`, '0'],
  ].map(([data, value]) => {
    const context = __internals.paymentContext({ to: TOKEN, value, data });
    // What signAndRecord writes for a member the context hasn't.
    return { to: TOKEN, value, data, asset: context.asset ?? null, to_address: context.toAddress ?? TOKEN, amount: context.amount ?? value };
  });
}

// The renderer's module as a script: what it imports is a value that any use
// of leaves alone (a call, a member, a text), as nothing asked here reads it.
function asScript(source) {
  const script = source
    .replace(/^import \{([^}]*)\} from '[^']*';$/gm, 'const {$1} = __anything;')
    .replace(/^export /gm, '');
  assert.ok(!/^(import|export)\b/m.test(script), 'every import and export is handled');
  return `const __anything = globalThis.__anything;\n${script}`;
}

function anything() {
  const target = () => proxy;
  const proxy = new Proxy(target, {
    get: (_t, key) => (key === Symbol.toPrimitive ? () => '' : key === 'then' ? undefined : proxy),
    ownKeys: () => ['prototype'],
    apply: () => proxy,
  });
  return proxy;
}

async function buildWaiting(checkout) {
  const world = {};
  const ipc = loadWithInternals(checkout, `${WALLET}intent-ipc.js`, ['listHeldIntents'], {
    electron: { ipcMain: { handle() {} } },
    './intent-store': { closedText: String, getIntentStore: () => ({ ready: Promise.resolve(), held: async () => [world.view] }) },
    './tx-recorder': {},
    './transaction-service': {},
    './signers': {},
    '../payment-history': { getRecent: async () => (world.receipt ? [{ status: 'confirmed', metadata: { intentId: 'intent' } }] : []) },
    './signing-confirmation': { KINDS: {} },
    './intent-tracker': { getIntentTracker: () => ({ observation: () => world.observation, couldntConfirm: () => world.unconfirmed }) },
    './intent-labels': { OBSERVED: { INCLUDED: 'included', ABSENT: 'absent' } },
    './nonce-reservations': {},
    './chains': { getTxExplorerUrl: () => null },
    './rpc-errors': {},
    '../windows/request-window': {},
    '../identity-manager': { findWalletRecordByAddress: () => null, WALLET_TYPES: {} },
    './safe/safe-approvals': {},
    './safe/errors': {},
  });
  globalThis.__anything = anything();
  globalThis.window = { wallet: { intentsList: async () => ({ success: true, intents: [world.listed] }) } };
  try {
    const list = loadWithInternals(checkout, 'src/renderer/lib/wallet/held-payments.js', ['renderPayment', 'waitingPaymentBehind'], {}, '', asScript);
    const cases = [];
    const add = async (facts) => {
      const { last = null, before = [], seen = null, receipt = false, unconfirmed = null, signable = true } = facts;
      const run = last ? [...before, last] : before;
      const { handoffs = run.length, possibly_sent = run.some(({ outcome }) => outcome !== 'not_sent') } = facts;
      Object.assign(world, { receipt, observation: seen && { observed: seen },
        unconfirmed: unconfirmed && { since: 1, closable: unconfirmed.closable },
        view: { intentId: 'intent', chainId: CHAIN, sender: SENDER, nonce: 3, hash: HASH, state: 'held',
          context: { kind: 'wallet-send', origin: null, key: null, walletIndex: signable ? 0 : null },
          fields: { type: 2, to: SHOP, value: '1', data: '0x', gasLimit: '21000' }, hashes: [{ hash: HASH }], createdAt: 1, updatedAt: 1,
          handoffCount: handoffs, possiblySent: possibly_sent,
          handoffs: run.map(({ outcome, class: reasonClass = null }, i) => ({ handoffId: `h${i}`, hash: HASH, outcome: outcome && { outcome, reasonClass } })) } });
      [world.listed] = await ipc.__internals.listHeldIntents();
      const listed = world.listed;
      // A payment a receipt shows mined isn't in the list any more.
      const actions = listed.receipt ? [] : [...list.__internals.renderPayment(listed)
        .matchAll(/data-action="([a-z-]+)" (disabled)?/g)].filter(([, , disabled]) => !disabled).map(([, action]) => action);
      const behind = await list.__internals.waitingPaymentBehind(CHAIN, SENDER);
      // The reference looks at the last handoff alone.
      const out = run.slice(0, -1).some(({ outcome }) => outcome !== 'not_sent' && outcome !== 'rejected') || (run.length > 0 && handoffs > run.length && possibly_sent);
      const refused = last?.outcome === 'not_sent' && before.some(({ outcome }) => outcome === 'rejected');
      const deviation = out && ['rejected', 'not_sent'].includes(last.outcome) ? { deviation: 'earlier-handoff' }
        : refused ? { deviation: 'earlier-refusal' } : {};
      cases.push({ ...deviation, held: { before, last, handoffs, possibly_sent, seen, receipt, unconfirmed, signable },
        attention: listed.attention, mined: Boolean(listed.receipt), actions, gap: behind !== null });
    };
    const fees = 'transaction underpriced';
    const ends = [null, { outcome: null }, { outcome: 'sent' }, { outcome: 'uncertain' }, { outcome: 'not_sent' },
      { outcome: 'rejected', class: null }, { outcome: 'rejected', class: 'nonce too low' }, { outcome: 'rejected', class: fees },
      { outcome: 'rejected', class: 'replacement transaction underpriced' }, { outcome: 'rejected', class: 'max fee per gas less than block base fee' }];
    for (const last of ends) {
      await add({ last });
      await add({ last, signable: false });
      await add({ last, receipt: true });
      await add({ last, unconfirmed: { closable: false }, receipt: true });
      await add({ last, unconfirmed: { closable: true } });
    }
    for (const first of ['not_sent', 'rejected', 'uncertain', 'sent', null]) {
      for (const last of [{ outcome: 'not_sent' }, { outcome: 'rejected', class: 'nonce too low' }, { outcome: 'rejected', class: fees }, { outcome: 'sent' }]) {
        await add({ before: [{ outcome: first }], last });
      }
    }
    await add({ before: [{ outcome: 'rejected', class: fees }], last: { outcome: 'not_sent' } });
    await add({ last: { outcome: 'not_sent' }, handoffs: 3, possibly_sent: true });
    await add({ last: { outcome: 'not_sent' }, handoffs: 3, possibly_sent: false });
    for (const seen of [null, 'included', 'absent', 'unknown', 'unverifiable']) {
      await add({ handoffs: 2, possibly_sent: true, seen });
      await add({ handoffs: 2, possibly_sent: false, seen });
      await add({ last: { outcome: 'sent' }, seen });
    }
    return cases;
  } finally {
    delete globalThis.__anything;
    delete globalThis.window;
  }
}

/** `words`: the public test mnemonic whose first account pays. */
async function buildSends(checkout, words, meta) {
  const log = console.log;
  const error = console.error;
  console.log = () => {};
  console.error = () => {};
  try {
    const world = {};
    const service = loadTransactionService(checkout, world);
    return {
      meta,
      nonces: await buildNonces(checkout),
      fees: await buildFees(service, world),
      failures: buildFailures(service),
      paid: buildPaid(checkout),
      waiting: await buildWaiting(checkout),
      runs: await buildRuns(checkout, words),
      receipts: await buildReceipts(checkout),
      sources: SOURCES,
      labels: await buildLabels(checkout),
      tracker: await buildTracker(checkout),
    };
  } finally {
    console.log = log;
    console.error = error;
  }
}

module.exports = { buildSends };
