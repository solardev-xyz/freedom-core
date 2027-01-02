'use strict';

// vectors/sends-desktop.json (design 0025, DSK-3): the history rows
// freedom-browser's main writes today for each of desktop's callers, which
// the core's rows are compared with under the design's four differences
// ("The row"). Its reference is the design's own: integration/rust-core at
// DESKTOP_SENDS_REFERENCE_COMMIT, whose src/main/wallet/tx-recorder.js the
// design describes, and which the other files' references predate.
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

/** tx-recorder.js over a scripted send and a history that keeps its rows:
 * `notes` gets the journal's key and context of each send, and each row. */
function recorder(checkout, notes) {
  const answer = (params, from) => ({
    hash: HASH, nonce: 7, from, to: params.to, value: String(params.value ?? '0'), chainId: params.chainId,
    explorerUrl: null, intentId: 'payment-0', outcome: 'sent',
  });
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

async function main() {
  const [mode, flag, checkout, ...rest] = process.argv.slice(2);
  const generator = 'vectors/generator/sends-desktop.js';
  assert.ok(['generate', 'check'].includes(mode) && flag === '--freedom-browser' && checkout && rest.length === 0,
    `Usage: node ${generator} <generate|check> --freedom-browser <checkout>`);
  const reference = path.resolve(checkout);
  // Nothing here depends on Node's version, which the file doesn't name.
  const meta = { freedomBrowserCommit: checkedCommit(reference), generator };
  const text = JSON.stringify({ meta, rows: await build(reference) }, null, 2) + '\n';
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
