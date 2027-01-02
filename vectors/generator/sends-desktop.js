'use strict';

// vectors/sends-desktop.json (design 0025, DSK-3): the history rows
// freedom-browser's main writes today for each of desktop's callers, which
// the core's rows are compared with under the design's four differences
// ("The row"); (DSK-6a) main's sweep of the rows it wrote before the
// journal, `sweeps`; and (DSK-6c) the rows main writes for a phone's
// payment and for x402's, `phone` and `x402`, beside x402's V1 rows, which
// the design specifies (below). Its reference is the design's own:
// integration/rust-core at DESKTOP_SENDS_REFERENCE_COMMIT, whose
// src/main/wallet/tx-recorder.js the design describes, and which the other
// files' references predate.
//
// It runs by itself, apart from generate.js:
//   node vectors/generator/sends-desktop.js <generate|check> --freedom-browser <checkout>
// The checkout is clean, at DESKTOP_SENDS_REFERENCE_COMMIT. Nothing of its
// packages is read, so nothing needs to be installed there.
//
// tx-recorder.js is loaded whole and unpatched, with what it requires
// stubbed: the send itself (`signAndSendTransaction`, whose answer for an
// intent's send is scripted as transaction-service.js `broadcastIntent`
// gives it, and which notes the journal's key and context it is handed)
// and the history (which keeps the rows it is given). Each caller then
// records a payment through it:
// - a page's, through page-core-sends.js `sendDappPayment`, loaded whole
//   with its requires stubbed, whose `paymentContext` reads the
//   transaction;
// - a Safe's deployment, through safe/core-accounts.js `sendDeployment`,
//   whose `historyOf` names the Safe and the executor;
// - a site's SafeTx executed, with the display page-core-sends.js
//   `safeDisplay` gives its board;
// - the wallet's own send, the agent's transfer, a domain step, and the
//   wallet's own SafeTx executed: their contexts are built in the middle of
//   functions that need Electron, the approvals and the core to run, so
//   each is written here as its caller writes it, the file and function
//   named. What they're given is what their screens give them (the send
//   screen's `display`, renderer/lib/wallet/send.js).
// No row is computed here: each is what the recorder appended.

const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { execFileSync } = require('node:child_process');
const { loadWithInternals } = require('./naming');

const DESKTOP_SENDS_REFERENCE_COMMIT = '066a2a42939e4dc746e35e76c0b61ff27778a657';
const FILENAME = 'sends-desktop.json';
const OUTPUT = path.resolve(__dirname, '..');

const CHAIN = 100;
// The core's signer in the replay: userWallets[0] of abandon-12
// (keys.json), as ethers' `Transaction.from(raw).from` gives it.
const WALLET = '0x9858EfFD232B4033E47d90003D41EC34EcaEda94';
const SHOP = `0x${'ab'.repeat(20)}`;
// As token-registry.js and the core give a token's address.
const TOKEN = '0xCdCDCdCdcdcdcdCdcDcDCdcDcDCdCdcdCdcDCDcD';
const SAFE = '0x5a5A5a5a5A5a5a5a5a5A5a5A5A5a5a5A5A5A5A5A';
const FACTORY = `0x${'fa'.repeat(20)}`;
const REGISTRAR = `0x${'e5'.repeat(20)}`;
// Each SafeTx's, which names its execution's key.
const SAFE_TX_HASHES = [`0x${'e1'.repeat(32)}`, `0x${'e2'.repeat(32)}`];
// The hash a scripted send answers: the core's rows name what it sent.
const HASH = `0x${'22'.repeat(32)}`;
const SITE = 'https://shop.example';

const word = (hex) => hex.replace(/^0x/, '').toLowerCase().padStart(64, '0');
const transfer = (to, amount) => `0xa9059cbb${word(to)}${word(BigInt(amount).toString(16))}`;
const fees = { gasLimit: '90000', maxFeePerGas: '30000000000', maxPriorityFeePerGas: '2000000000' };
const quiet = () => {};

/** The checkout's commit, after checking it is the pinned one and clean. */
function checkedCommit(checkout) {
  const git = (...args) => execFileSync('git', args, { cwd: checkout, encoding: 'utf8' }).trim();
  const commit = git('rev-parse', 'HEAD');
  assert.equal(commit, DESKTOP_SENDS_REFERENCE_COMMIT, 'Use the pinned desktop sends reference commit');
  assert.equal(git('status', '--porcelain', '--untracked-files=all'), '',
    'The desktop sends reference checkout must be clean (node_modules is ignored)');
  return commit;
}

/** What the scripted send answers an intent's, as `broadcastIntent` does. */
const journaled = (params, from) => ({
  hash: HASH, nonce: 7, from, to: params.to, value: String(params.value ?? '0'), chainId: params.chainId,
  explorerUrl: null, intentId: 'payment-0', outcome: 'sent',
});

/** tx-recorder.js over a scripted send and a history that keeps its rows:
 * `notes` gets the journal's key and context of each send, and each row.
 * `answer` is the send's answer, an intent's unless another is given. */
function recorder(checkout, notes, answer = journaled) {
  let id = 0;
  return loadWithInternals(checkout, 'src/main/wallet/tx-recorder.js', [], {
    '../logger': { info: quiet, warn: quiet, error: quiet },
    './transaction-service': {
      signAndSendTransaction: async (params, signer, { intentKey, context }) => {
        notes.journal = { key: intentKey ?? null, kind: context.kind, origin: context.origin ?? null,
          walletIndex: context.walletIndex ?? null };
        return answer(params, await signer.getAddress());
      },
      waitForTransaction: () => new Promise(quiet),
    },
    './intent-store': { getIntentStore: () => ({}) },
    '../payment-history': {
      append: async (row) => {
        notes.row = structuredClone(row);
        id += 1;
        return { id, status: 'pending', ...row };
      },
      getById: async () => null,
      getRecent: async () => [],
      update: async () => null,
      KINDS: { WALLET_SEND: 'wallet-send', DAPP_SEND: 'dapp-send', SAFE_SEND: 'safe-send', SAFE_DEPLOY: 'safe-deploy' },
      STATUSES: { PENDING: 'pending', CONFIRMED: 'confirmed', FAILED: 'failed', TAKEN: 'taken', UNCONFIRMED: 'unconfirmed',
        UNVERIFIED: 'unverified', UNKNOWN: 'unknown' },
    },
  });
}

const signer = { getAddress: async () => WALLET };

/** page-core-sends.js, its requires stubbed: `sendDappPayment`, and its
 * board's display of a site's SafeTx. */
function pageSends(checkout) {
  return loadWithInternals(checkout, 'src/main/page/page-core-sends.js', ['safeDisplay'], {
    '../wallet/signing-confirmation': { NOT_CONFIRMED: 'NOT_CONFIRMED' },
    './page-custody': { guestInCustody: () => false },
    '../core/core-client': { isStateUnknown: () => false },
  });
}

/** What each caller records, and how. */
function callers(checkout) {
  const page = pageSends(checkout);
  const pageSend = (tx) => async (recorded) => page.sendDappPayment({ walletIndex: 0, tx, site: SITE }, {
    takeSiteTurn: async () => quiet,
    sitePaymentWaiting: async () => false,
    getSigner: async () => signer,
    signAndRecord: recorded.signAndRecord,
  });
  // safe/core-sends.js `executeOnce`: the board's SafeTx executed by the
  // executor, the Safe's record's address and the board state's display.
  // The executor's calldata (`execTransaction` to the Safe) reaches no
  // member of the row.
  const execution = (display, safeTxHash) => async (recorded) => {
    const origin = typeof display.site === 'string' && display.site ? display.site : null;
    return recorded.signAndRecord({ to: SAFE, value: '0', data: '0x', chainId: CHAIN, ...fees }, signer, {
      kind: 'safe-send',
      fromAddress: SAFE,
      toAddress: display.toAddress,
      asset: display.asset ?? null,
      amount: display.amount,
      ...(origin ? { origin } : {}),
      metadata: { safeAddress: SAFE, safeTxHash, executor: await signer.getAddress() },
    }, { intentKey: `safe-exec:${CHAIN}:${safeTxHash.toLowerCase()}` });
  };
  return [
    // wallet-ipc.js `handleSendTransaction`: `buildTxRecordContext(WALLET_SEND,
    // display)`, the send screen's display with its kind.
    ['wallet-coins', 'wallet', { to: SHOP, value: '5', data: '0x' }, (tx) => async (recorded) =>
      recorded.signAndRecord({ ...tx, chainId: CHAIN, ...fees }, signer,
        { asset: null, toAddress: SHOP, amount: '5', kind: 'wallet-send' }, { walletIndex: 0 })],
    ['wallet-token', 'wallet', { to: TOKEN, value: '0', data: transfer(SHOP, 1_500_000) }, (tx) => async (recorded) =>
      recorded.signAndRecord({ ...tx, chainId: CHAIN, ...fees }, signer,
        { asset: TOKEN, toAddress: SHOP, amount: '1500000', kind: 'wallet-send' }, { walletIndex: 0 })],
    // agent/agent-wallet-controller.js, the transfer's send.
    ['agent-token', 'agent', { to: TOKEN, value: '0', data: transfer(SHOP, 250_000) }, (tx) => async (recorded) =>
      recorded.signAndRecord({ ...tx, chainId: CHAIN, ...fees }, signer, {
        kind: 'wallet-send',
        origin: 'freedom-agent',
        asset: TOKEN,
        amount: '250000',
        toAddress: SHOP,
        metadata: { source: 'agent', assetSymbol: 'USDC' },
      })],
    // wallet/domain-transactions.js, the step's send.
    ['domain-step', 'domain', { to: REGISTRAR, value: '3000000000000000', data: `0x74694a2b${word('11'.repeat(32))}` },
      (tx) => async (recorded) => recorded.signAndRecord({ ...tx, chainId: CHAIN, ...fees }, signer, {
        kind: 'dapp-send', fromAddress: WALLET,
        metadata: { domainOperationId: 'operation-1', domain: 'example.eth', domainStep: 'register' },
      })],
    ['page-token', 'page', { to: TOKEN, value: '0', data: transfer(SHOP, 7) }, (tx) => pageSend({ ...tx, chainId: CHAIN, ...fees })],
    ['page-coins', 'page', { to: SHOP, value: '9', data: '0x' }, (tx) => pageSend({ ...tx, chainId: CHAIN, ...fees })],
    // The send screen's SafeTx, its display the screen's.
    ['safe-execution-token', 'safe', { to: TOKEN, value: '0', data: transfer(SHOP, 2_500_000) }, () =>
      execution({ asset: TOKEN, toAddress: SHOP, amount: '2500000' }, SAFE_TX_HASHES[0])],
    // A site's SafeTx, in the form page-core-sends.js `safeSend` reads it.
    ['safe-execution-site', 'safe', { to: SHOP, value: '42', data: '0x' }, (call) =>
      execution(page.__internals.safeDisplay(call, SITE), SAFE_TX_HASHES[1])],
  ];
}

/** safe/core-accounts.js `sendDeployment`, its requires stubbed: the
 * executor's signer, and the recorder. */
async function deployment(checkout, recorded) {
  const accounts = loadWithInternals(checkout, 'src/main/wallet/safe/core-accounts.js', ['sendDeployment'], {
    '../../identity-manager': { getWalletRecord: () => null, WALLET_TYPES: {} },
    './errors': { codedError: (message, code) => Object.assign(new Error(message), { code }), SAFE_UNVERIFIED: 'SAFE_UNVERIFIED' },
    './safe-accounts': {},
    '../signers': { getSigner: async () => signer },
    '../tx-recorder': recorded,
  });
  const tx = { type: 2, chain_id: String(CHAIN), to: FACTORY, value: '0', data: `0x1688f0b9${word('0')}`, gas_limit: '300000',
    max_fee_per_gas: fees.maxFeePerGas, max_priority_fee_per_gas: fees.maxPriorityFeePerGas };
  await accounts.__internals.sendDeployment({ address: SAFE }, { token: 'executor-send-token', account: 0, tx },
    `safe-deploy:${CHAIN}:${SAFE.toLowerCase()}`);
  return { to: tx.to, value: tx.value, data: tx.data };
}

async function build(checkout) {
  const rows = [];
  for (const [id, caller, tx, send] of callers(checkout)) {
    const notes = {};
    await send(tx)(recorder(checkout, notes));
    // A Safe's transaction calls the Safe with the SafeTx's call.
    const sent = caller === 'safe' ? { call: tx } : { tx };
    rows.push({ id, caller, ...sent, journal: notes.journal, row: notes.row });
  }
  const notes = {};
  const tx = await deployment(checkout, recorder(checkout, notes));
  rows.push({ id: 'safe-deployment', caller: 'safe', tx, journal: notes.journal, row: notes.row });
  return rows;
}

// === The dropped sweep (design 0025, DSK-6) ================================
//
// `sweeps`: payment-history.js `repollPending` over rows written before the
// journal, loaded whole and unpatched with its requires stubbed, and
// transaction-service.js `getTransactionStatus` as its status read, loaded
// the same way over chain-data.js, whose core driver is scripted. The rows
// are what tx-recorder.js appends for a send answered without an intent, as
// transaction-service.js answered before the journal, with its `from` and
// `nonce` (`withSentFields`), and for a phone's payment, whose answer names
// no nonce. The history is the generator's: it keeps the rows as SQLite
// holds them (`payments.pending`'s form) and applies each write the sweep
// asks for as the core's store does, so that the next pass reads them; the
// replay checks the core's own store against each pass's `history`. A pass
// is a start (a new run of main, which sweeps at once: an earlier run's
// timer went with it) or the confirming sweep's timer firing at the time it
// was set for. `Date.now()` counts from SWEEP_EPOCH, and the chain answers
// each read in turn from the pass's script, from the first source of
// READ_ORDER the read doesn't exclude.

// The replay's wall clock at 0 (crates/freedom-cored/tests/embed/follow.rs
// `START`).
const SWEEP_EPOCH = 1_790_000_000_000;
const MINUTE = 60_000;
const DAY = 24 * 60 * MINUTE;
// Chain 100's read order in the replay (follow.rs `chains`).
const READ_ORDER = ['quorum', 'direct'];
// The store's reason for a dropped row (fc-wallet-state `DROPPED_REASON`,
// the module's own before the core kept the history).
const DROPPED_REASON = 'nonce used by another transaction';

const sent = (byte) => `0x${byte.repeat(32)}`;
const [A, B, PHONE] = [sent('a1'), sent('b2'), sent('f3')];
const receipt = (hash) => ({
  transactionHash: hash, blockNumber: '0x79', blockHash: `0x${'c0'.repeat(32)}`, status: '0x1',
  gasUsed: '0x5208', effectiveGasPrice: '0x6fc23ac00',
});
// A read's answer: no receipt; the sender's `latest` nonce past 7, or at it;
// a receipt; or a failure.
const NONE = { result: null };
const PAST = { result: '0x8' };
const AT = { result: '0x7' };
const MINED = (hash) => ({ result: receipt(hash) });
const FAILS = { fails: true };

// Each scenario: its rows (`nonce` null for a phone's payment, `createdAt`
// from SWEEP_EPOCH), and its passes, each with the answers to its reads in
// their order. A row with a nonce reads its receipt, then, when there is
// none, the sender's nonce and, when that is past the row's, the receipt
// again from the same source.
const young = (hash, nonce = 7, amount = '5', createdAt = -MINUTE) => ({ hash, nonce, amount, createdAt });
const SWEEPS = [
  {
    id: 'seen-twice',
    about: 'a row seen dropped, and again two minutes later: dropped. A phone\'s row, which names no nonce, and a row whose nonce the sender hasn\'t passed, stay pending',
    rows: [young(A), young(PHONE, null, '6', -MINUTE + 1), young(B, 9, '7', -MINUTE + 2)],
    passes: [
      { by: 'start', at: 30_000, answers: [NONE, PAST, NONE, NONE, NONE, PAST] },
      { by: 'timer', at: 150_000, answers: [NONE, PAST, NONE, NONE, NONE, PAST] },
    ],
  },
  {
    id: 'seen-cleared',
    about: 'a sighting cleared by a read that finds the row pending, then seen afresh, twice: dropped',
    rows: [young(A)],
    passes: [
      { by: 'start', at: 30_000, answers: [NONE, PAST, NONE] },
      { by: 'timer', at: 150_000, answers: [NONE, AT] },
      { by: 'start', at: 600_000, answers: [NONE, PAST, NONE] },
      { by: 'timer', at: 720_000, answers: [NONE, PAST, NONE] },
    ],
  },
  {
    id: 'mined-after-all',
    about: 'a sighting cleared by the receipt the second read finds, and the receipt at the next start',
    rows: [young(A)],
    passes: [
      { by: 'start', at: 30_000, answers: [NONE, PAST, NONE] },
      { by: 'timer', at: 150_000, answers: [NONE, PAST, MINED(A)] },
      { by: 'start', at: 600_000, answers: [MINED(A)] },
    ],
  },
  {
    id: 'a-day-old',
    about: 'a row older than a day, seen dropped at a start: the confirming sweep reads it too',
    rows: [young(A, 7, '5', -2 * DAY)],
    passes: [
      { by: 'start', at: 30_000, answers: [NONE, PAST, NONE] },
      { by: 'timer', at: 150_000, answers: [NONE, PAST, NONE] },
    ],
  },
  {
    id: 'too-soon',
    about: 'seen again at a start a minute after the first sighting: nothing yet, and the confirming sweep at two minutes',
    rows: [young(A)],
    passes: [
      { by: 'start', at: 30_000, answers: [NONE, PAST, NONE] },
      { by: 'start', at: 90_000, answers: [NONE, PAST, NONE] },
      { by: 'timer', at: 150_000, answers: [NONE, PAST, NONE] },
    ],
  },
  {
    id: 'unknown',
    about: 'a nonce read that fails decides nothing and keeps the sighting, which the next start confirms',
    rows: [young(A)],
    passes: [
      { by: 'start', at: 30_000, answers: [NONE, PAST, NONE] },
      { by: 'timer', at: 150_000, answers: [NONE, FAILS] },
      { by: 'start', at: 600_000, answers: [NONE, PAST, NONE] },
    ],
  },
  {
    id: 'no-hash',
    about: 'a row whose hash is empty is never read, nor dropped, beside one that is',
    rows: [young('', 7, '4', -MINUTE - 1), young(A)],
    passes: [
      { by: 'start', at: 30_000, answers: [NONE, PAST, NONE] },
      { by: 'timer', at: 150_000, answers: [NONE, PAST, NONE] },
    ],
  },
  {
    id: 'clock-set-back',
    about: 'a sighting later than the clock, which was set back: seen again now, and dropped two minutes later',
    rows: [young(A)],
    passes: [
      { by: 'start', at: 600_000, answers: [NONE, PAST, NONE] },
      { by: 'start', at: 30_000, answers: [NONE, PAST, NONE] },
      { by: 'timer', at: 150_000, answers: [NONE, PAST, NONE] },
    ],
  },
];

/** `entry`, as the history stores it with its id and creation time: each
 * column as `payments.pending` reads it. */
function storedRow(entry, id, createdAt) {
  return {
    id, kind: entry.kind, chain_id: entry.chainId, tx_hash: entry.txHash ?? null,
    from_address: entry.fromAddress ?? null, to_address: entry.toAddress ?? null, asset: entry.asset ?? null,
    amount: entry.amount, origin: entry.origin ?? null, url: entry.url ?? null, status: entry.status ?? 'pending',
    created_at: createdAt, confirmed_at: null, gas_used: null, gas_price: null,
    metadata: entry.metadata ? JSON.stringify(entry.metadata) : null,
  };
}

/** The rows tx-recorder.js appends for `specs`' sends, each answered as a
 * send without an intent was: its hash, and its nonce where it has one. */
async function rowsBefore(checkout, specs) {
  const rows = [];
  for (const [index, spec] of specs.entries()) {
    const notes = {};
    const answer = (params, from) => ({
      hash: spec.hash, from, to: params.to, value: String(params.value ?? '0'), chainId: params.chainId,
      explorerUrl: null, ...(spec.nonce === null ? { phoneCheck: 'verified' } : { nonce: spec.nonce }),
    });
    const tx = { to: SHOP, value: spec.amount, data: '0x', chainId: CHAIN, ...fees };
    const display = { kind: 'wallet-send', asset: null, toAddress: SHOP, amount: spec.amount };
    await recorder(checkout, notes, answer).signAndRecord(tx, signer, display);
    rows.push(storedRow(notes.row, index + 1, SWEEP_EPOCH + spec.createdAt));
  }
  return rows;
}

/** The sweep's `vaultBackend.payments`: `rows`, each write noted in
 * `noted.writes` and applied as the core's store applies it. */
function history(rows, clock, noted) {
  const metadataOf = (row) => {
    try { return row.metadata ? JSON.parse(row.metadata) : null; } catch { return null; }
  };
  const pending = (id) => rows.find((row) => row.id === id && row.status === 'pending') ?? null;
  const record = (row) => row && { ...row, metadata: metadataOf(row) };
  return {
    pending: async () =>
      structuredClone(rows.filter((row) => row.status === 'pending').sort((a, b) => a.created_at - b.created_at)),
    // Only a row still pending (`dropped_seen_patch`): null removes the
    // sighting.
    setDroppedSeen: async (id, seenAt) => {
      noted.writes.push({ method: 'payments.set_dropped_seen', params: { id, seen_at: seenAt } });
      const row = pending(id);
      if (!row) return;
      const metadata = { ...(metadataOf(row) || {}) };
      if (seenAt === null) delete metadata.txDroppedSeenAt;
      else metadata.txDroppedSeenAt = seenAt;
      row.metadata = JSON.stringify(metadata);
    },
    // Only a row still pending (`dropped_patch`), final from now.
    markDropped: async (id) => {
      noted.writes.push({ method: 'payments.mark_dropped', params: { id } });
      const row = pending(id);
      if (!row) return null;
      row.metadata = JSON.stringify({ ...(metadataOf(row) || {}), failureReason: DROPPED_REASON });
      Object.assign(row, { status: 'dropped', confirmed_at: clock() });
      return record(row);
    },
    markConfirmed: async (id, gas) => {
      noted.writes.push({ method: 'payments.mark_confirmed', params: { id, receipt: gas } });
      const row = rows.find((row) => row.id === id);
      Object.assign(row, { status: 'confirmed', confirmed_at: clock(), gas_used: gas.gasUsed ?? null,
        gas_price: gas.gasPrice ?? null });
      return record(row);
    },
  };
}

/** transaction-service.js `getTransactionStatus` over chain-data.js, whose
 * core driver answers from `script.answers` and notes each read in
 * `script.reads`. */
function statusRead(checkout) {
  const script = { answers: [], reads: [] };
  const driver = {
    request: async (chainId, method, params, options = {}) => {
      assert.equal(chainId, CHAIN);
      const exclude = [...(options.excludeSources ?? [])];
      const source = READ_ORDER.find((name) => !exclude.includes(name)) ?? null;
      assert.ok(script.answers.length > 0, `an unscripted read: ${method} ${JSON.stringify(params)}`);
      const answer = script.answers.shift();
      const read = { method, params: structuredClone(params), exclude, source };
      if (answer.fails || source === null) {
        script.reads.push({ ...read, fails: true });
        throw new Error('the node failed');
      }
      script.reads.push({ ...read, result: answer.result });
      return { result: structuredClone(answer.result), source, verified: false };
    },
  };
  const driverModule = loadWithInternals(checkout, 'src/main/core/chain-driver.js', [], {
    ethers: { keccak256: () => assert.fail('no hash is computed') },
    './core-client': { JsonParams: class {} },
    './frame': loadWithInternals(checkout, 'src/main/core/frame.js', [], {}),
    './core-deadlines': loadWithInternals(checkout, 'src/main/core/core-deadlines.js', [], {}),
  });
  const chainData = loadWithInternals(checkout, 'src/main/networks/chain-data.js', [], {
    '../core/chain-driver': driverModule,
    '../core/chain': { chainDriver: () => driver },
  });
  // Its module scope builds two ABIs; the status read uses neither.
  const transactions = loadWithInternals(checkout, 'src/main/wallet/transaction-service.js', [], {
    ethers: { Interface: class {} },
    '../networks/chain-data': chainData,
    './chains': { getTxExplorerUrl: () => null },
    './remote/errors': {},
    './intent-store': {},
    '../core/core-client': {},
    './nonce-reservations': {},
    './signing-utils': {},
  });
  return { script, getTransactionStatus: transactions.getTransactionStatus };
}

/** payment-history.js for one run of main, over `payments`. */
function sweeper(checkout, payments) {
  return loadWithInternals(checkout, 'src/main/payment-history.js', [], {
    './logger': { info: quiet, warn: quiet, error: quiet },
    electron: { ipcMain: { handle() {} } },
    '../shared/ipc-channels': loadWithInternals(checkout, 'src/shared/ipc-channels.js', [], {}),
    './lib/broadcast-to-all-webcontents': { broadcastToAllWebContents: quiet },
    './core/vault-backend': { vaultBackend: { payments } },
  });
}

/** Lets every promise the sweep has settle: nothing it awaits is I/O. */
async function drained() {
  for (let turn = 0; turn < 100; turn += 1) await new Promise((resolve) => setImmediate(resolve));
}

/** One scenario's passes, with the clock, the timers and the console the
 * reference's. */
async function sweepOf(checkout, scenario) {
  const rows = await rowsBefore(checkout, scenario.rows);
  const before = structuredClone(rows);
  const read = statusRead(checkout);
  let clock = 0;
  let timers = [];
  const noted = { writes: [] };
  const payments = history(rows, () => SWEEP_EPOCH + clock, noted);
  const real = { now: Date.now, setTimeout: global.setTimeout, error: console.error };
  Date.now = () => SWEEP_EPOCH + clock;
  global.setTimeout = (fn, ms) => {
    timers.push({ fn, ms, at: clock + ms });
    return { unref() {} };
  };
  // getTransactionStatus logs a failed read there.
  console.error = quiet;
  const passes = [];
  try {
    for (const pass of scenario.passes) {
      read.script.answers = structuredClone(pass.answers);
      read.script.reads = [];
      noted.writes = [];
      if (pass.by === 'start') {
        timers = [];
        clock = pass.at;
        await sweeper(checkout, payments).repollPending(read.getTransactionStatus);
      } else {
        assert.equal(timers.length, 1, `${scenario.id}: one confirming sweep is due`);
        const [timer] = timers.splice(0);
        assert.equal(timer.at, pass.at, `${scenario.id}: the confirming sweep's time`);
        clock = timer.at;
        timer.fn();
        await drained();
      }
      assert.equal(read.script.answers.length, 0, `${scenario.id}: every answer was read`);
      assert.ok(timers.length <= 1, `${scenario.id}: one timer at most`);
      passes.push({
        by: pass.by, at: pass.at, reads: read.script.reads, writes: noted.writes,
        confirmIn: timers[0]?.ms ?? null,
        history: structuredClone([...rows].sort((a, b) => a.id - b.id)),
      });
    }
  } finally {
    Date.now = real.now;
    global.setTimeout = real.setTimeout;
    console.error = real.error;
  }
  return { id: scenario.id, about: scenario.about, rows: before, passes };
}

async function sweeps(checkout) {
  const recorded = [];
  for (const scenario of SWEEPS) recorded.push(await sweepOf(checkout, scenario));
  return recorded;
}

// === A phone's and x402's rows (design 0025, DSK-6c) ======================
//
// `phone`: tx-recorder.js, loaded as above, writing a phone payment's row
// from the phone's answer as transaction-service.js `sendThroughDevice`
// answers it (`phoneCheck`, and `phoneRecord` with the core's job and
// `answeredAt` where the core hasn't verified it), then each of its ends:
// the core's `phone.checked` for the job (`phoneChecked`), the core's
// `phone.lost` (`phoneLost`), the row's deadline (`phoneDeadline`'s timer,
// fired at its time) and a start that finds an earlier build's row with no
// job (`resumePhoneChecks`). Each caller's context is written as its caller
// writes it, as for the sends above; a page's goes through
// page-core-sends.js `sendDappPayment`. The history is the generator's
// (`store`): it keeps each record as the core's store answers it, with the
// store's defaults, and applies each write as the store does. `Date.now()`
// is the case's clock, from PHONE_EPOCH. The core's job id is JOB; the
// replay puts the core's own in its place.
//
// `x402`: x402/intercept.js, loaded whole with its requires stubbed, over a
// history that notes what `appendOnce` is handed: a payment attached to its
// request (`attachPayment`, with what sign-flow.js `setPendingPayment`
// keeps of the core's payment: `tupleFromAccept`'s chain, asset and amount,
// the entry's `payTo`, the authorization's `from`, the header's value),
// then the seller's answer (`paymentResponseLoggingHandler`) or one of
// main's four ends of a request whose answer never came. `x402V1` is
// specified, not recorded: the reference writes no V1 row (its store
// refuses one without a chain), so each is the design's, one per V1
// network, from the entry the core pays.

const PHONE_EPOCH = 1_700_000_000_000;
// tests/phone.rs's phone account (abandon-12's account 7), its recipients
// and the core's job in the reference's rows.
const PHONE_ACCOUNT = '0x8BAE832C68d7c90C11bCA5EB8Bd0f14d49bd9e8F';
const PHONE_TOKEN = '0x833589fcd6edb6e08f4c7c32d4f71b54bda02913';
const PHONE_PAYEE = '0x3333333333333333333333333333333333333333';
const JOB = 'a1'.repeat(16);
const PHONE_DAY = 24 * 60 * MINUTE;
const FINAL_STATUSES = ['confirmed', 'failed', 'settled', 'no-receipt', 'taken', 'dropped', 'unconfirmed',
  'wrong-transaction', 'unknown'];

/** The history as the core's store keeps it: each record in `rowToEntry`'s
 * form, `createdAt` and the status defaulted, `confirmedAt` stamped for a
 * final status, an update's members each kept where it gives none. */
function store(clock) {
  const rows = [];
  const find = (id) => rows.find((row) => row.id === id) ?? null;
  const copy = (row) => (row ? structuredClone(row) : null);
  return {
    rows,
    append: async (entry) => {
      const createdAt = Number.isFinite(entry.createdAt) ? entry.createdAt : clock();
      const status = entry.status || (entry.kind === 'x402' ? 'settled' : 'pending');
      const row = {
        id: rows.length + 1, kind: entry.kind, chainId: entry.chainId, txHash: entry.txHash ?? null,
        fromAddress: entry.fromAddress ?? null, toAddress: entry.toAddress ?? null, asset: entry.asset ?? null,
        amount: entry.amount, origin: entry.origin ?? null, url: entry.url ?? null, status, createdAt,
        confirmedAt: FINAL_STATUSES.includes(status) ? createdAt : null, gasUsed: null, gasPrice: null,
        metadata: entry.metadata === undefined || entry.metadata === null ? null : structuredClone(entry.metadata),
      };
      rows.push(row);
      return copy(row);
    },
    getById: async (id) => copy(find(id)),
    update: async (id, patch) => {
      const row = find(id);
      if (!row) return null;
      const given = (key) => patch[key] !== undefined && patch[key] !== null;
      for (const key of ['txHash', 'status', 'gasUsed', 'gasPrice']) if (given(key)) row[key] = patch[key];
      if (given('confirmedAt')) row.confirmedAt = patch.confirmedAt;
      else if (patch.status && FINAL_STATUSES.includes(patch.status)) row.confirmedAt = clock();
      if (given('metadata')) row.metadata = structuredClone(patch.metadata);
      return copy(row);
    },
    getRecent: async ({ status, limit = 50, offset = 0 } = {}) =>
      rows.filter((row) => !status || row.status === status)
        .sort((a, b) => b.createdAt - a.createdAt || a.id - b.id)
        .slice(offset, offset + limit)
        .map(copy),
  };
}

/** tx-recorder.js over `history`, the phone's answer `answer`. */
function phoneRecorder(checkout, history, answer) {
  return loadWithInternals(checkout, 'src/main/wallet/tx-recorder.js', [], {
    '../logger': { info: quiet, warn: quiet, error: quiet },
    './transaction-service': {
      signAndSendTransaction: async (params) => answer(params),
      waitForTransaction: () => new Promise(quiet),
    },
    './intent-store': { getIntentStore: () => ({}) },
    '../payment-history': {
      ...history,
      KINDS: { WALLET_SEND: 'wallet-send', DAPP_SEND: 'dapp-send', SAFE_SEND: 'safe-send', SAFE_DEPLOY: 'safe-deploy' },
      STATUSES: { PENDING: 'pending', CONFIRMED: 'confirmed', FAILED: 'failed', TAKEN: 'taken', UNCONFIRMED: 'unconfirmed',
        UNVERIFIED: 'unverified', UNKNOWN: 'unknown', WRONG_TRANSACTION: 'wrong-transaction' },
    },
  });
}

const phoneSigner = { getAddress: async () => PHONE_ACCOUNT };

/** What the core's `phone.checked` says of `seen`, a transaction the chain
 * shows (fc-approval `Observed::to_json`): the reference only keeps it. */
function observed(seen) {
  const data = Buffer.from(seen.input.slice(2), 'hex');
  return {
    from: seen.from.toLowerCase(), to: seen.to.toLowerCase(), value: BigInt(seen.value).toString(10),
    data_length: data.length, data_sha256: require('node:crypto').createHash('sha256').update(data).digest('hex'),
    chain_id: BigInt(seen.chainId).toString(10),
  };
}

/** The chain's view of `tx`, sent by the phone, with `changes`. */
const shown = (tx, changes = {}) => ({
  from: PHONE_ACCOUNT.toLowerCase(), to: tx.to, value: `0x${BigInt(tx.value).toString(16)}`, input: tx.data,
  chainId: '0x64', nonce: '0x3', gas: '0x5208', ...changes,
});

// Each case: its caller, the job main opens (`context`, and the `row` it
// names), the transaction, the phone's answer, and the steps after.
const PHONE_CASES = [
  {
    id: 'agent-verified', caller: 'agent', about: 'an agent transfer the chain shows at the answer: pending',
    job: { context: 'shell', row: { origin: 'freedom-agent', metadata: { source: 'agent', assetSymbol: 'USDC' } } },
    tx: { to: PHONE_TOKEN, value: '0', data: transfer(PHONE_PAYEE, 250_000) }, answer: { phoneCheck: 'verified' },
    steps: [],
  },
  {
    id: 'page-verified-later', caller: 'page', about: 'a page\'s token transfer unverified, then verified by the core\'s check',
    job: { context: 'page', row: null },
    tx: { to: PHONE_TOKEN, value: '0', data: transfer(PHONE_PAYEE, 7) }, answer: { phoneCheck: 'unverified', job: JOB },
    steps: [{ does: 'checked', at: 1_000, outcome: 'verified' }],
  },
  {
    id: 'wallet-mismatch', caller: 'wallet', about: 'the wallet\'s coins unverified, then another transaction at the check',
    job: { context: 'shell', row: { kind: 'wallet-send' } },
    tx: { to: PHONE_PAYEE, value: '5', data: '0x' }, answer: { phoneCheck: 'unverified', job: JOB },
    steps: [{ does: 'checked', at: 1_000, outcome: 'mismatch', seen: { to: PHONE_TOKEN } }],
  },
  {
    id: 'domain-unknown', caller: 'domain', about: 'a domain step unverified, then unknown when its record\'s day ends',
    job: { context: 'shell', row: { kind: 'dapp-send', metadata: { domainOperationId: 'operation-1', domain: 'example.eth', domainStep: 'register' } } },
    tx: { to: PHONE_PAYEE, value: '3000000000000000', data: `0x74694a2b${word('11'.repeat(32))}` },
    answer: { phoneCheck: 'unverified', job: JOB },
    steps: [{ does: 'checked', at: PHONE_DAY, outcome: 'unknown' }],
  },
  {
    id: 'page-unsaved', caller: 'page', about: 'a page\'s coins whose record the core couldn\'t save, verified at its check all the same',
    job: { context: 'page', row: null },
    tx: { to: PHONE_PAYEE, value: '9', data: '0x' }, answer: { phoneCheck: 'unknown', job: JOB, durable: false },
    steps: [{ does: 'checked', at: 1_000, outcome: 'verified' }],
  },
  {
    id: 'wallet-lost', caller: 'wallet', about: 'the wallet\'s token transfer unverified, then the core\'s records lost',
    job: { context: 'shell', row: { kind: 'wallet-send' } },
    tx: { to: PHONE_TOKEN, value: '0', data: transfer(PHONE_PAYEE, 1_500_000) }, answer: { phoneCheck: 'unverified', job: JOB },
    steps: [{ does: 'lost', at: 2_000 }],
  },
  {
    id: 'wallet-deadline', caller: 'wallet', about: 'the wallet\'s coins unverified, past a day and 10 minutes with no check',
    job: { context: 'shell', row: null },
    tx: { to: PHONE_PAYEE, value: '5', data: '0x' }, answer: { phoneCheck: 'unverified', job: JOB },
    steps: [{ does: 'deadline', at: PHONE_DAY + 10 * MINUTE }],
  },
  {
    id: 'earlier-build', caller: 'wallet', about: 'an earlier build\'s unverified row, with no job, at a start',
    job: { context: 'shell', row: null },
    tx: { to: PHONE_PAYEE, value: '5', data: '0x' }, answer: { phoneCheck: 'unverified' },
    steps: [{ does: 'resume', at: 3_000 }],
  },
];

/** The context each caller records a phone's payment with, as it writes
 * it: wallet-ipc.js `handleSendTransaction`'s (the send screen's display),
 * agent-wallet-controller.js's, domain-transactions.js's; a page's goes
 * through `sendDappPayment`. */
function phoneSend(checkout, caller, tx) {
  const paid = decoded(tx);
  switch (caller) {
    case 'page': {
      const page = pageSends(checkout);
      return (recorded) => page.sendDappPayment({ walletIndex: 7, tx, site: 'https://app.example' }, {
        takeSiteTurn: async () => quiet,
        sitePaymentWaiting: async () => false,
        getSigner: async () => phoneSigner,
        signAndRecord: recorded.signAndRecord,
      });
    }
    case 'agent':
      return (recorded) => recorded.signAndRecord(tx, phoneSigner, {
        kind: 'wallet-send', origin: 'freedom-agent', asset: paid.asset, amount: paid.amount, toAddress: paid.toAddress,
        metadata: { source: 'agent', assetSymbol: 'USDC' },
      });
    case 'domain':
      return (recorded) => recorded.signAndRecord(tx, phoneSigner, {
        kind: 'dapp-send', fromAddress: PHONE_ACCOUNT,
        metadata: { domainOperationId: 'operation-1', domain: 'example.eth', domainStep: 'register' },
      });
    default:
      return (recorded) => recorded.signAndRecord(tx, phoneSigner,
        { asset: paid.asset, toAddress: paid.toAddress, amount: paid.amount, kind: 'wallet-send' });
  }
}

/** The send screen's display of `tx`: a token's transfer, or coins. */
function decoded(tx) {
  if (tx.data.startsWith('0xa9059cbb')) {
    return { asset: tx.to, toAddress: `0x${tx.data.slice(34, 74)}`, amount: BigInt(`0x${tx.data.slice(74, 138)}`).toString(10) };
  }
  return { asset: null, toAddress: tx.to, amount: tx.value };
}

async function phoneCase(checkout, spec) {
  let clock = 0;
  let timers = [];
  const real = { now: Date.now, setTimeout: global.setTimeout, clearTimeout: global.clearTimeout };
  Date.now = () => PHONE_EPOCH + clock;
  global.setTimeout = (fn, ms) => {
    const timer = { fn, at: clock + ms, unref() {} };
    timers.push(timer);
    return timer;
  };
  global.clearTimeout = (timer) => { timers = timers.filter((t) => t !== timer); };
  try {
    const history = store(() => PHONE_EPOCH + clock);
    const answer = (params) => ({
      hash: HASH, from: PHONE_ACCOUNT, to: params.to, value: params.value, chainId: params.chainId, explorerUrl: null,
      phoneCheck: spec.answer.phoneCheck,
      ...(spec.answer.job ? { phoneRecord: { job: spec.answer.job, answeredAt: PHONE_EPOCH,
        ...(spec.answer.durable === false ? { durable: false } : {}) } } : {}),
    });
    const recorder = phoneRecorder(checkout, history, answer);
    const tx = { ...spec.tx, chainId: CHAIN, ...fees };
    const reply = await phoneSend(checkout, spec.caller, tx)(recorder);
    const answered = structuredClone(history.rows);
    const steps = [];
    for (const step of spec.steps) {
      clock = step.at;
      let data;
      if (step.does === 'checked') {
        data = { job: JOB, outcome: step.outcome };
        if (step.outcome === 'mismatch') {
          Object.assign(data, { reason: 'wrong_transaction', transaction: observed(shown(spec.tx, step.seen)) });
        }
        await recorder.phoneChecked(data);
      } else if (step.does === 'lost') {
        await recorder.phoneLost();
      } else if (step.does === 'deadline') {
        assert.equal(timers.length, 1, `${spec.id}: the row's deadline is set`);
        assert.equal(timers[0].at, step.at, `${spec.id}: at a day and 10 minutes`);
        timers.shift().fn();
        await drained();
      } else {
        await recorder.resumePhoneChecks();
      }
      steps.push({ ...step, ...(data ? { data } : {}), history: structuredClone(history.rows) });
    }
    return {
      id: spec.id, about: spec.about, caller: spec.caller, job: spec.job, tx: spec.tx, answer: spec.answer,
      answeredAt: PHONE_EPOCH, recorded: { paymentId: reply.paymentId ?? null, phoneCheck: reply.phoneCheck },
      history: answered, steps,
    };
  } finally {
    Date.now = real.now;
    global.setTimeout = real.setTimeout;
    global.clearTimeout = real.clearTimeout;
  }
}

async function phoneRows(checkout) {
  const recorded = [];
  for (const spec of PHONE_CASES) recorded.push(await phoneCase(checkout, spec));
  return recorded;
}

// x402's: the seller's URL, its entry on Base, and the core's payment, as
// crates/freedom-cored/tests/x402.rs pays it (account 0, a fixed nonce).
const SELLER = 'https://paid.example';
const X402_URL = `${SELLER}/article`;
const X402_USDC = '0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913';
const X402_ETH_USDC = '0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48';
const PAY_TO = '0x209693bc6afc0c5328ba36faf03c514ef312287c';
const X402_NONCE = `0x${'4e4f4e4345'.repeat(6)}4e4f`;
const X402_ENTRY = {
  scheme: 'exact', network: 'eip155:8453', amount: '10000', asset: X402_USDC, payTo: PAY_TO,
  maxTimeoutSeconds: 60, extra: { name: 'USD Coin', version: '2' },
};
const X402_TX = `0x${'5f'.repeat(32)}`;
// A seller's hash in mixed case, which the reference keeps as it came.
const X402_TX_MIXED = `0x${'aB'.repeat(32)}`;
const settleResponse = (body) => ({ 'PAYMENT-RESPONSE': [Buffer.from(JSON.stringify(body)).toString('base64')] });

// Each: how the request's answer reached main, or didn't.
const X402_CASES = [
  { id: 'settled', about: 'a 2xx answer naming its settlement\'s transaction',
    end: { response: { statusLine: 'HTTP/1.1 200 OK', responseHeaders: settleResponse({ success: true, transaction: X402_TX }) } } },
  { id: 'settled-mixed-case', about: 'a 2xx answer naming its transaction in mixed case',
    end: { response: { statusLine: 'HTTP/1.1 200 OK', responseHeaders: settleResponse({ success: true, transaction: X402_TX_MIXED }) } } },
  { id: 'failed-with-hash', about: 'a settlement that says it failed, naming a transaction, on a 2xx',
    end: { response: { statusLine: 'HTTP/1.1 200 OK', responseHeaders: settleResponse({ success: false, transaction: X402_TX }) } } },
  { id: 'failed', about: 'a 402 answer, with no settlement',
    end: { response: { statusLine: 'HTTP/1.1 402 Payment Required', responseHeaders: {} } } },
  { id: 'no-hash', about: 'a 2xx answer with no usable hash: no-receipt, no reason',
    end: { response: { statusLine: 'HTTP/1.1 200 OK', responseHeaders: settleResponse({ success: true, transaction: '0x12' }) } } },
  { id: 'reissued', about: 'another payment attached to the same request', end: { reissued: true } },
  { id: 'tab-destroyed', about: 'the tab destroyed before the answer', end: { tabDestroyed: true } },
  { id: 'request-failed', about: 'the request failed', end: { error: 'net::ERR_CONNECTION_RESET' } },
  { id: 'no-headers', about: 'the request completed with no response headers', end: { completed: true } },
];

/** intercept.js, its requires stubbed, over a history that notes each
 * record `appendOnce` is handed in `appended`. */
function interceptor(checkout, appended) {
  const utils = loadWithInternals(checkout, 'src/main/x402/payment-utils.js', [], { './caps': { getPermission: () => null } });
  const intercept = loadWithInternals(checkout, 'src/main/x402/intercept.js', ['attachPayment'], {
    electron: { webContents: { fromId: () => null } },
    '../logger': { info: quiet, warn: quiet, error: quiet },
    '@x402/core/schemas': { parsePaymentRequired: () => ({ success: false }) },
    '../webrequest-dispatcher': { registerWebRequestHandler() {} },
    '../ipfs/gateway-transport': { isGatewayTransportRequest: () => false },
    '../payment-history': {
      appendOnce: (entry) => { appended.push(structuredClone(entry)); },
      releaseHistorySlot() {},
      KINDS: { X402: 'x402' },
      STATUSES: { SETTLED: 'settled', FAILED: 'failed', NO_RECEIPT: 'no-receipt' },
    },
    './payment-utils': utils,
    './caps': { settle: async () => false, settleSent: async () => ({ sent: true }), getPermission: () => null },
    '../wallet/vault-errors': { isVaultLockedError: () => false },
    '../wallet/agent-tab-custody': { userPageCustodyVersion: () => 1, hasUserPageCustodyVersion: () => true },
    '../windows/request-window': { chromeWindowIdOf: () => null },
  });
  return { intercept, utils };
}

/** The core's payment as sign-flow.js `setPendingPayment` keeps it: the
 * entry's cap tuple, its `payTo`, the authorization's `from`, the header. */
function signedPayment(utils, accept, from) {
  const tuple = utils.tupleFromAccept(accept);
  const payload = { x402Version: 2, payload: { authorization: { from, nonce: X402_NONCE } }, accepted: accept };
  return {
    header: 'PAYMENT-SIGNATURE', value: Buffer.from(JSON.stringify(payload)).toString('base64'), origin: SELLER,
    chainId: tuple?.chainId, asset: tuple?.asset, amount: tuple?.amount, payTo: accept.payTo ?? null,
    fromAddress: from, authorizedBy: 'manual',
  };
}

async function x402Rows(checkout) {
  const recorded = [];
  for (const spec of X402_CASES) {
    const appended = [];
    const { intercept, utils } = interceptor(checkout, appended);
    const signed = signedPayment(utils, X402_ENTRY, WALLET);
    const details = { id: 7, webContentsId: 3, url: X402_URL, requestHeaders: {} };
    intercept.__internals.attachPayment(signed, details);
    const end = spec.end;
    if (end.response) intercept.paymentResponseLoggingHandler({ id: 7, url: X402_URL, ...end.response });
    else if (end.reissued) intercept.__internals.attachPayment(signed, details);
    else if (end.tabDestroyed) intercept.cleanupWebContents(3);
    else if (end.error) intercept.clearRequestContextHandler({ id: 7, error: end.error });
    else intercept.clearRequestContextHandler({ id: 7 });
    assert.equal(appended.length, 1, `${spec.id}: one record`);
    recorded.push({ id: spec.id, about: spec.about, accept: X402_ENTRY, url: X402_URL, end, row: appended[0] });
  }
  return recorded;
}

/** V1 entries' rows, specified: each network's chain, its USDC in
 * lowercase, its `maxAmountRequired`, as the core resolved them to pay. */
function x402V1() {
  return [['base', 8453, X402_USDC], ['ethereum', 1, X402_ETH_USDC]].map(([network, chainId, usdc]) => ({
    id: `v1-${network}`,
    accept: { scheme: 'exact', network, maxAmountRequired: '5000', resource: `${SELLER}/v1`, description: '',
      payTo: PAY_TO, maxTimeoutSeconds: 60, asset: usdc, extra: { name: 'USD Coin', version: '2' } },
    url: `${SELLER}/v1`,
    row: { kind: 'x402', url: `${SELLER}/v1`, origin: SELLER, chainId, asset: usdc.toLowerCase(), amount: '5000',
      fromAddress: WALLET, toAddress: PAY_TO, txHash: null, status: 'no-receipt',
      metadata: { authorizationNonce: X402_NONCE } },
  }));
}

async function main() {
  const [mode, flag, checkout, ...rest] = process.argv.slice(2);
  const generator = 'vectors/generator/sends-desktop.js';
  assert.ok(['generate', 'check'].includes(mode) && flag === '--freedom-browser' && checkout && rest.length === 0,
    `Usage: node ${generator} <generate|check> --freedom-browser <checkout>`);
  const reference = path.resolve(checkout);
  // Nothing here depends on Node's version, which the file doesn't name.
  const meta = { freedomBrowserCommit: checkedCommit(reference), generator };
  const file = {
    meta, rows: await build(reference), sweeps: await sweeps(reference), phone: await phoneRows(reference),
    x402: await x402Rows(reference), x402V1: x402V1(),
  };
  const text = JSON.stringify(file, null, 2) + '\n';
  const destination = path.join(OUTPUT, FILENAME);
  if (mode === 'check') {
    const committed = fs.readFileSync(destination, 'utf8');
    const [a, b] = [committed.split('\n'), text.split('\n')];
    const line = a.findIndex((value, index) => value !== b[index]);
    assert.ok(committed === text, `Byte mismatch: ${FILENAME}, line ${line + 1}:\n- ${a[line]}\n+ ${b[line]}`);
  } else {
    fs.writeFileSync(destination, text);
  }
  console.log(`${mode}: ${FILENAME}`);
}

main().catch((error) => {
  console.error(error.stack || error);
  process.exitCode = 1;
});
