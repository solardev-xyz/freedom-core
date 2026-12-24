'use strict';

// The `sends` of vectors/sends.json (design 0022, SND-3): whole payments, as
// the sends reference's own src/main/wallet/transaction-service.js,
// nonce-reservations.js, signing-utils.js and tx-recorder.js send and record
// them, loaded whole and unpatched. The world around them is scripted: the
// chain answers what a scenario says, the signer is a public test key, and the
// journal and the history keep what they are given and note each call. No
// answer is computed here.

const Module = require('node:module');
const path = require('node:path');
const { loadWithInternals } = require('./naming');

const WALLET = 'src/main/wallet/';
const CHAIN = 100;
const SHOP = `0x${'ab'.repeat(20)}`;
const TOKEN = `0x${'cd'.repeat(20)}`;
const GWEI = 10n ** 9n;

// The chain's answers to a broadcast: `node`, what the core's own test node
// answers, and what main's driver makes of it (core/chain-driver.js).
const TAKEN = { node: 'accepts', driver: ({ hash }) => ({ result: hash, source: 'direct' }) };
const refused = (message, code = -32000) => ({
  node: { error: { code, message } },
  driver: () => { throw Object.assign(new Error(message), { code, outcome: 'rejected' }); },
});
const UNSENT = { node: 'unsent', driver: () => { throw Object.assign(new Error('No source could take it'), { outcome: 'not_sent' }); } };
const LOST = {
  node: { error: { code: -32603, message: 'Internal error' } },
  driver: ({ hash }) => ({ result: hash, source: 'direct', outcome: 'uncertain' }),
};

const dynamic = (max, tip) => ({ maxFeePerGas: String(max * GWEI), maxPriorityFeePerGas: String(tip * GWEI) });
const legacy = (price) => ({ gasPrice: String(price * GWEI) });
const word = (hex) => hex.padStart(64, '0');
const coins = (value, fees = dynamic(30n, 2n)) => ({ to: SHOP, value: String(value), gasLimit: '21000', ...fees });
const transfer = (amount) => ({ to: TOKEN, value: '0', gasLimit: '65000', ...dynamic(30n, 2n),
  data: `0xa9059cbb${word(SHOP.slice(2))}${word(amount.toString(16))}` });
const start = (tx, chain, more = {}) => ({ do: 'start', count: '0x7', tx, ...more, chain });
const again = (chain, more = {}) => ({ do: 'again', payment: 0, ...more, chain });
const replace = (fees, chain) => ({ do: 'replace', payment: 0, fees, chain });

const SCENARIOS = [
  ['a-coin', [start(coins(5), TAKEN)]],
  ['a-token', [start(transfer(1_500_000), TAKEN)]],
  ['a-token-and-coins', [start({ ...transfer(1), value: '9' }, TAKEN)]],
  ['nothing', [start(coins(0), TAKEN)]],
  ['a-gas-price', [start(coins(5, legacy(10n)), TAKEN)]],
  ['nonce-zero', [start(coins(5), TAKEN, { count: '0x0' })]],
  ['above-what-is-held', [start(coins(1), UNSENT), start(coins(2), TAKEN), start(coins(3), TAKEN, { count: '0xa' }), start(coins(4), TAKEN)]],
  ['lost-then-again', [start(coins(5), LOST), again(TAKEN), again(LOST)]],
  ['unsent-then-again', [start(transfer(7), UNSENT), again(refused('nonce too low: next nonce 8, tx nonce 7')), again(TAKEN)]],
  ['refused-then-unsent', [start(coins(5), refused('insufficient funds for gas * price + value')), again(UNSENT), again(LOST)]],
  ['underpriced-then-more', [start(coins(5), refused('transaction underpriced')), replace(dynamic(33n, 3n), TAKEN)]],
  ['more-and-more', [start(coins(5), LOST), replace(dynamic(40n, 3n), refused('replacement transaction underpriced')),
    replace(dynamic(50n, 4n), TAKEN), again(TAKEN, { of: 0 })]],
  ['a-higher-gas-price', [start(transfer(9), LOST), replace(dynamic(60n, 60n), LOST)]],
  ['gas-price-replaced', [start(coins(5, legacy(10n)), LOST), replace(legacy(11n), TAKEN)]],
  ['too-little-more', [start(coins(5), LOST), replace(dynamic(32n, 3n), TAKEN)]],
  ...[['nonce', 'nonce too low'], ['gas', 'intrinsic gas too low: have 1, want 2'], ['size', 'oversized data: transaction size 1'],
    ['base-fee', 'max fee per gas less than block base fee: address 0x1'], ['block-gas', 'exceeds block gas limit']]
    .map(([id, message]) => [`refused-${id}`, [start(coins(5), refused(message))]]),
];

/** Its journal and history, which keep what they are given. */
function world(notes, Transaction) {
  const intents = [];
  const rows = [];
  const view = (intent) => {
    const { raw, hash } = intent.signed.at(-1);
    const tx = Transaction.from(raw);
    const fees = tx.type === 2
      ? { maxFeePerGas: tx.maxFeePerGas.toString(), maxPriorityFeePerGas: tx.maxPriorityFeePerGas.toString() }
      : { gasPrice: tx.gasPrice.toString() };
    return { ...intent.of, state: 'held', hash,
      fields: { type: tx.type, to: tx.to.toLowerCase(), value: tx.value.toString(), data: tx.data, gasLimit: tx.gasLimit.toString(), ...fees } };
  };
  const find = (id) => intents.find(({ of }) => of.intentId === id);
  const store = {
    ready: Promise.resolve(),
    get: async (id) => view(find(id)),
    heldNonces: async () => intents.map(({ of }) => of.nonce),
    commit: async (args) => {
      notes.journal.push({ commit: args });
      let intent = args.intentId && find(args.intentId);
      if (!intent) {
        const { chainId, sender, nonce, context } = args;
        intent = { of: { intentId: `payment-${intents.length}`, chainId, sender: sender.toLowerCase(), nonce, context }, signed: [], handoffs: 0 };
        intents.push(intent);
      }
      intent.signed.push({ raw: args.raw, hash: args.hash });
      return view(intent);
    },
    handoff: async (id, hash) => {
      const intent = find(id);
      const signed = hash ? intent.signed.find((one) => one.hash === hash) : intent.signed.at(-1);
      notes.journal.push({ handoff: { intentId: id, hash: signed.hash } });
      intent.handoffs += 1;
      return { handoffId: `${id}-handoff-${intent.handoffs}`, ...signed };
    },
    outcome: async (args) => { notes.journal.push({ outcome: args }); },
  };
  const history = {
    append: async (row) => {
      rows.push({ id: rows.length + 1, status: 'pending', ...row });
      return rows.at(-1);
    },
    update: async (id, patch) => Object.assign(rows[id - 1], patch),
    getById: async (id) => rows[id - 1] ?? null,
    getRecent: async () => [...rows].reverse(),
  };
  return { intents, rows, store, history };
}

async function buildRuns(checkout, words) {
  const { Transaction, Wallet, HDNodeWallet, Mnemonic } = Module.createRequire(path.join(checkout, 'package.json'))('ethers');
  const { privateKey } = HDNodeWallet.fromMnemonic(Mnemonic.fromPhrase(words), "m/44'/60'/0'/0/0");
  const key = new Wallet(privateKey);
  const signer = { getAddress: async () => key.address, signTransaction: async (tx) => key.signTransaction(tx) };
  const reservations = require(path.join(checkout, WALLET, 'nonce-reservations.js'));
  const runs = [];
  for (const [id, steps] of SCENARIOS) {
    const notes = { journal: [], sent: [] };
    const { intents, rows, store, history } = world(notes, Transaction);
    let step;
    const service = loadWithInternals(checkout, `${WALLET}transaction-service.js`, [], {
      '../networks/chain-data': {
        request: async (_chain, method) => {
          if (method !== 'eth_getTransactionCount') throw new Error(`Not asked here: ${method}`);
          return { result: step.count, source: 'direct' };
        },
        broadcastRawTransaction: async (_chain, raw) => {
          notes.sent.push(raw);
          return step.chain.driver({ hash: Transaction.from(raw).hash });
        },
      },
      './chains': { getTxExplorerUrl: () => null },
      './remote/errors': { isRemoteSendProvablyUnsent: () => false },
      './intent-store': { closedText: String, getIntentStore: () => store },
      // Named, as a stub of another section's would answer for it.
      './nonce-reservations': reservations,
    });
    const recorder = loadWithInternals(checkout, `${WALLET}tx-recorder.js`, [], {
      '../logger': { info() {}, warn() {}, error() {} },
      // The receipts are the tracker's here (SND-5).
      './transaction-service': { ...service, waitForTransaction: () => new Promise(() => {}) },
      './intent-store': { getIntentStore: () => store },
      '../payment-history': { ...history,
        KINDS: { WALLET_SEND: 'wallet-send' }, STATUSES: { PENDING: 'pending', UNVERIFIED: 'unverified', UNKNOWN: 'unknown' } },
    });
    const took = [];
    for (step of steps) {
      Object.assign(notes, { journal: [], sent: [] });
      const intentId = `payment-${step.payment}`;
      const hash = step.of === undefined ? undefined : intents[step.payment].signed[step.of].hash;
      const does = {
        start: () => recorder.signAndRecord({ ...step.tx, chainId: CHAIN }, signer, { kind: 'wallet-send', ...paidBy(step.tx) },
          { walletIndex: 0 }),
        again: () => recorder.resendAndRecord(intentId, { hash }),
        replace: () => recorder.replaceAndRecord(intentId, step.fees, signer),
      }[step.do];
      let answer;
      try {
        const { outcome, hash: sent, nonce, paymentId } = await does();
        answer = { outcome, hash: sent, nonce, paymentId };
      } catch (err) {
                answer = { outcome: err.outcome ?? null, code: err.code ?? null, reasonClass: err.reasonClass ?? null };
      }
      const { chain, ...asked } = step;
      took.push(structuredClone({ ...asked, node: chain.node, sent: notes.sent, journal: notes.journal, history: rows, answer }));
    }
    runs.push({ id, steps: took });
  }
  return runs;
}

// What the wallet's own screen says it pays (renderer/lib/wallet/send.js).
function paidBy({ to, data }) {
  if (!data) return {};
  return { asset: to, toAddress: `0x${data.slice(34, 74)}`, amount: BigInt(`0x${data.slice(74, 138)}`).toString() };
}

module.exports = { buildRuns };
