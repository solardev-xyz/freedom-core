'use strict';

// ledger-grammar.json's `sends` (design 0025, "A Ledger's send"; DSK-4): the
// three parents a Ledger's send opens on desktop (`send.start` and
// `send.replace` of a Ledger account's payment, and a page's
// `eip1193.request` for `eth_sendTransaction`), main's
// `shell.ledger_prepare { for, tx }` for each, and the APDUs main admits for
// them once it has admitted that exchange, and before.
//
// What is recorded, and what is specified. No freedom-browser commit has the
// three parents or the exchange: at design 0025's reference (066a2a429) main's
// grammar (`core/ledger-grammar.js` `operationOf`) opens no operation for any
// of them, and no commit has `shell.ledger_prepare`. Both are main's coming
// DSK-7e. So:
// - **recorded:** each honest case's stream. It is `sign.transaction`'s, of
//   the transaction main pinned at the nonce the core prepared, and the ledger
//   reference's own signer.js sends it over hw-app-eth 7.11.1, as it does
//   every transaction of ledger.json: the run records its exchanges and its
//   signed transaction (`reference`), and the grammar's check holds them to
//   the case's stream (the reference sends no B0 01, app-check; nothing else
//   may differ);
// - **specified:** which requests are parents, what main pins for each, the
//   exchange, its refusals, and the APDUs main refuses before it or outside
//   the stream, from design 0025 ("A Ledger's send", "Methods and protocol",
//   its amendment of 0016) and 0016's rules. Every such entry names the text
//   it is written from (`specified`); none is a recording. `prepareRule`
//   below is that text as code: each refused entry's rule is checked with it,
//   as ledger-grammar.js checks the recorded streams.

const assert = require('node:assert/strict');
const g = require('./ledger-grammar');
const { checkCase, streamDeviations } = require('./ledger-grammar-file');

const hexOf = (b) => Buffer.from(b).toString('hex');
const GWEI = 1_000_000_000n;
const gwei = (n) => (BigInt(n) * GWEI).toString();

const LIVE0 = "44'/60'/0'/0/0";
const LEGACY3 = "44'/60'/0'/3";
// ledger.json's recipient, and the core's tests' page world: its shop and
// the shop's `approve(0x5555…, 1000)`.
const ADDRESS = '0x8ba1f109551bD432803012645Ac136ddd64DBA72';
const SHOP = '0xABaBaBaBABabABabAbAbABAbABabababaBaBABaB';
const APPROVE = '0x095ea7b3000000000000000000000000555555555555555555555555555555555555555500000000000000000000000000000000000000000000000000000000000003e8';
// USDC on Polygon, and `transfer(ADDRESS, 1000000)`.
const USDC_POLYGON = '0x3c499c542cEF5E3811e1192ce70d8cC03d5c3359';
const TRANSFER = '0xa9059cbb' + ADDRESS.slice(2).toLowerCase().padStart(64, '0') + (1_000_000).toString(16).padStart(64, '0');
const MAX_NONCE = 2n ** 53n - 1n;
const DECIMAL = /^(0|[1-9][0-9]*)$/;

const DESIGN = {
  parents: "0025, A Ledger's send, 1 and 3; its amendment of 0016, `shell.ledger_apdu`",
  prepare: "0025, A Ledger's send, 3; Methods and protocol, `shell.ledger_prepare`",
  none_before: "0025's amendment of 0016, `shell.ledger_apdu`: parents of sign.transaction's row, each once main has admitted its `shell.ledger_prepare`, and none before",
  page: "0025, A Ledger's send, 3: a page's send with no approve opens no parent",
  stream: "0016, The APDU grammar (What main checks), over the stream main builds from the pinned transaction, that nonce and the pinned path (0025, A Ledger's send, 3)",
  // Where the text leaves the rule open, 0025's Vectors section records the file's choice.
  nonce: "0025, A Ledger's send, 3 (the nonce, a decimal of at most 2^53 − 1); Vectors: a nonce main doesn't take is payload",
  count: "0025, A Ledger's send, 3 (one exchange per request); Vectors: count whatever the first's answer",
  held: "0025's amendment of 0016, `shell.ledger_apdu` (none before); Vectors: parent while main holds the exchange or after it refused it",
};

/** A type 2 transaction in sign.transaction's form, without its nonce. */
function dynamic(chainId, fields) {
  return { type: 2, chain_id: chainId, gas_limit: '21000', to: ADDRESS, value: '5000000000000000', data: '0x',
    max_fee_per_gas: gwei(30), max_priority_fee_per_gas: gwei(2), ...fields };
}

/** A type 0 transaction in sign.transaction's form, without its nonce. */
function legacy(chainId, fields) {
  return { type: 0, chain_id: chainId, gas_limit: '21000', to: ADDRESS, value: '1000000000000000', data: '0x',
    gas_price: gwei(20), ...fields };
}

/** `tx` with `nonce` last, as the core adds it (sends.rs `at_nonce`). */
const atNonce = (tx, nonce) => ({ ...tx, nonce });

/** A transaction's fee members, as sign.transaction names them. */
const feesOf = (tx) => (tx.type === 0 ? { gas_price: tx.gas_price }
  : { max_fee_per_gas: tx.max_fee_per_gas, max_priority_fee_per_gas: tx.max_priority_fee_per_gas });

/**
 * A replacement as the core sends it to main: the held payment as its
 * journal keeps it, at its nonce, with the new fees (sends/held.rs
 * `Record::transaction`): the fees first, lowercase hex.
 */
function journalForm(held, fees) {
  return { ...fees, type: held.type, chain_id: held.chain_id, nonce: held.nonce, gas_limit: held.gas_limit,
    to: held.to === null ? null : held.to.toLowerCase(), value: held.value, data: held.data.toLowerCase() };
}

/** The first data length whose legacy `P ‖ T`, at `nonce`, takes hw-app-eth's smaller piece (safeChunkTransaction). */
function legacyShrinking(ethers, toEthersTx, path, nonce) {
  for (let n = 200; n < 1200; n++) {
    const tx = legacy('1', { gas_limit: '100000', data: '0x' + 'ab'.repeat(n) });
    const t = Buffer.from(ethers.Transaction.from(toEthersTx(atNonce(tx, nonce))).unsignedSerialized.slice(2), 'hex');
    const length = g.schemePath(path).length + t.length;
    const vrs = Buffer.from(ethers.getBytes(ethers.encodeRlp(ethers.decodeRlp(t).slice(-3)))).length - 1;
    const last = length % 255;
    if (length > 255 && last >= 1 && last <= vrs) return tx;
  }
  throw new Error('no data length takes the smaller piece');
}

/**
 * The honest cases: for each, the parent main sent, what it pinned, the
 * exchange the core sends it, the nonce, and the transaction the device signs.
 */
function sendCases(env) {
  const { ethers } = env;
  const live = { index: 1_000_000, path: LIVE0, address: env.account(0).address };
  const legacyRecord = { index: 1_000_001, path: LEGACY3, address: ethers.HDNodeWallet.fromPhrase(env.mnemonic, '', `m/${LEGACY3}`).address };
  const start = (id, what, record, tx, nonce) => ({
    case: id, parent: 'send.start', what, record,
    request: { account: record.index, expect: { address: record.address, kind: 'ledger' }, tx },
    pinned: { tx, nonce: 'prepared' },
    prepare: { tx: atNonce(tx, nonce) },
    nonce,
    signs: atNonce(tx, nonce),
  });
  const replace = (id, what, record, held, fees) => {
    const pinned = { ...held, ...fees };
    return {
      case: id, parent: 'send.replace', what, record,
      held: { tx: held },
      // Its `intent_id` names `held`, whose id the journal gives.
      request: { fees },
      pinned: { tx: pinned, nonce: 'pinned' },
      prepare: { tx: journalForm(held, fees) },
      nonce: held.nonce,
      signs: pinned,
    };
  };
  const page = (id, what, record, asked, chainId, approved, nonce) => {
    // What main pins at the approve: the page's own `to`, `value` and
    // `data`, its chain, the prompt's gas limit and fees (`preparedTx`).
    const type = approved.gas_price === undefined ? 2 : 0;
    const tx = { type, chain_id: chainId, gas_limit: approved.gas_limit, to: asked.to,
      value: BigInt(asked.value ?? '0x0').toString(), data: asked.data ?? '0x', ...feesOf({ type, ...approved }) };
    return {
      case: id, parent: 'eip1193.request', what, record,
      request: { method: 'eth_sendTransaction', params: [asked] },
      approved: { chain_id: chainId, ...approved },
      pinned: { tx, nonce: 'prepared' },
      prepare: { tx: atNonce(tx, nonce) },
      nonce,
      signs: atNonce(tx, nonce),
    };
  };
  const toEthersTx = env.toEthersTx;
  return [
    start('send-start-type2', 'the send screen\'s payment: type 2, chain 100', live, dynamic('100'), '7'),
    start('send-start-type0', 'a legacy payment, chain 1, nonce 0', live, legacy('1'), '0'),
    start('send-start-legacy-path', 'from a record at the legacy scheme\'s path', legacyRecord, dynamic('100'), '12'),
    start('send-start-token', 'an ERC-20 transfer on chain 137', live,
      dynamic('137', { gas_limit: '65000', to: USDC_POLYGON, value: '0', data: TRANSFER, max_fee_per_gas: gwei(50), max_priority_fee_per_gas: gwei(30) }), '255'),
    start('send-start-pieces', 'a call whose P ‖ T takes three pieces', live,
      dynamic('100', { gas_limit: '100000', value: '0', data: '0x' + 'cd'.repeat(600) }), '256'),
    start('send-start-legacy-pieces', 'a legacy call in the smaller pieces hw-app-eth\'s safeChunkTransaction picks', live,
      legacyShrinking(ethers, toEthersTx, LIVE0, '1024'), '1024'),
    start('send-start-nonce-max', 'at the largest nonce main takes, 2^53 − 1', live, dynamic('100'), MAX_NONCE.toString()),
    replace('send-replace-type2', 'the held type 2 payment again, at 40 and 3 gwei', live, atNonce(dynamic('100'), '7'),
      { max_fee_per_gas: gwei(40), max_priority_fee_per_gas: gwei(3) }),
    replace('send-replace-type0', 'the held legacy payment again, at 25 gwei', live, atNonce(legacy('1'), '3'), { gas_price: gwei(25) }),
    page('page-send-approve', 'a page\'s approve call, approved at 60000 gas and 78 and 2 gwei', legacyRecord,
      { to: SHOP, value: '0x1', data: APPROVE }, '100', { gas_limit: '60000', max_fee_per_gas: gwei(78), max_priority_fee_per_gas: gwei(2) }, '7'),
    page('page-send-transfer', 'a page\'s transfer with no data', legacyRecord,
      { to: ADDRESS, value: '0x2386f26fc10000' }, '100', { gas_limit: '60000', max_fee_per_gas: gwei(78), max_priority_fee_per_gas: gwei(2) }, '9'),
  ];
}

/** A request's id, as main reads `for`: a safe integer of at least 1. */
const isRequestId = (value) => Number.isSafeInteger(value) && value >= 1;

/**
 * T of `tx` as sign.transaction reads it (each field's value, not its text),
 * or null where it can't be read: the unsigned serialization, nonce included.
 */
function readTx(ethers, tx) {
  if (!tx || typeof tx !== 'object' || (tx.type !== 0 && tx.type !== 2)) return null;
  const allowed = ['type', 'chain_id', 'nonce', 'gas_limit', 'to', 'value', 'data', ...(tx.type === 0 ? ['gas_price'] : ['max_fee_per_gas', 'max_priority_fee_per_gas'])];
  if (Object.keys(tx).some((k) => !allowed.includes(k)) || allowed.some((k) => !Object.hasOwn(tx, k))) return null;
  const quantities = allowed.filter((k) => !['type', 'to', 'data'].includes(k));
  if (quantities.some((k) => typeof tx[k] !== 'string' || !DECIMAL.test(tx[k]))) return null;
  if (BigInt(tx.nonce) > MAX_NONCE || BigInt(tx.chain_id) === 0n) return null;
  if (tx.to !== null && (typeof tx.to !== 'string' || !/^0x[0-9a-fA-F]{40}$/.test(tx.to))) return null;
  if (typeof tx.data !== 'string' || !/^0x(?:[0-9a-fA-F]{2})*$/.test(tx.data)) return null;
  const fields = { type: tx.type, chainId: BigInt(tx.chain_id), nonce: Number(tx.nonce), gasLimit: BigInt(tx.gas_limit),
    to: tx.to === null ? null : tx.to.toLowerCase(), value: BigInt(tx.value), data: tx.data.toLowerCase() };
  if (tx.type === 0) fields.gasPrice = BigInt(tx.gas_price);
  else Object.assign(fields, { maxFeePerGas: BigInt(tx.max_fee_per_gas), maxPriorityFeePerGas: BigInt(tx.max_priority_fee_per_gas) });
  return ethers.Transaction.from(fields).unsignedSerialized;
}

/**
 * Main's answer to a `shell.ledger_prepare`, as design 0025 specifies it
 * ("A Ledger's send", 3): null when it admits it, else the rule. `state`:
 * `open`, whether `for` names a parent main opened in this start of the
 * core that prepares (one of the three, pinned); `exchanged`, whether one
 * exchange for it came before; `pinned`, `withNonce`.
 */
function prepareRule(ethers, state, exchange) {
  if (!isRequestId(exchange.for) || !state.open) return 'parent';
  if (state.exchanged) return 'count';
  const tx = exchange.tx;
  if (!tx || typeof tx.nonce !== 'string' || !DECIMAL.test(tx.nonce) || BigInt(tx.nonce) > MAX_NONCE) return 'payload';
  const got = readTx(ethers, tx);
  if (!got) return 'payload';
  const want = readTx(ethers, state.withNonce ? state.pinned : atNonce(state.pinned, tx.nonce));
  return got === want ? null : 'payload';
}

/** The stream main builds for a parent once it admits its exchange: sign.transaction's, of the pinned transaction at the nonce. */
function streamOf(env, path, tx) {
  const unsigned = env.ethers.Transaction.from(env.toEthersTx(tx)).unsignedSerialized;
  return [...g.signatureHead(path), ...g.transactionStream(env.ethers, path, unsigned, tx.type)];
}

/** One byte of a decimal field moved on: `n + 1`. */
const plusOne = (text) => (BigInt(text) + 1n).toString();
const flipAddress = (a) => a.slice(0, -1) + (a.endsWith('0') ? '1' : '0');

/**
 * The section. `runCase` runs one ledger.json-shaped case against the ledger
 * reference (ledger.js), over the same environment.
 */
async function buildSends(env, runCase) {
  const { ethers } = env;
  const cases = sendCases(env);
  const honest = [];
  const byId = new Map();
  for (const c of cases) {
    // The pinned transaction and the exchange agree, as main reads them.
    const state = { open: true, exchanged: false, pinned: c.pinned.tx, withNonce: c.pinned.nonce === 'pinned' };
    assert.equal(prepareRule(ethers, state, { for: 1, tx: c.prepare.tx }), null, `${c.case}: main admits its exchange`);
    assert.equal(c.prepare.tx.nonce, c.nonce, `${c.case}: the exchange names the nonce`);
    assert.equal(readTx(ethers, c.signs), readTx(ethers, c.prepare.tx), `${c.case}: the device signs the exchange's transaction`);
    // The reference's signer over the transaction at that nonce.
    const recorded = { id: c.case, family: 'transaction', operation: 'sign.transaction',
      record: { path: c.record.path, address: c.record.address }, request: { tx: c.signs } };
    const run = await runCase(env, recorded);
    assert.equal(run.result.status, 'success', `${c.case}: ${JSON.stringify(run.result)}`);
    assert.deepEqual(streamDeviations(env, recorded, run), ['app-check'], `${c.case}: only app-check tells the reference's stream from the core's`);
    const stream = checkCase(env, { ...recorded, deviation: 'app-check' }, run).honest.map(hexOf);
    assert.deepEqual(stream, streamOf(env, c.record.path, c.signs).map(hexOf));
    const raw = ethers.Transaction.from(run.result.raw);
    assert.equal(raw.unsignedSerialized, readTx(ethers, c.signs), `${c.case}: the reference signed the pinned transaction at the nonce`);
    assert.equal(raw.from, ethers.getAddress(c.record.address), `${c.case}: signed by the record's key`);
    const entry = { case: c.case, parent: c.parent, what: c.what, record: c.record };
    for (const key of ['held', 'request', 'approved', 'pinned', 'prepare', 'nonce']) if (c[key] !== undefined) entry[key] = c[key];
    entry.apdus = stream;
    entry.reference = { tx: c.signs, exchanges: run.exchanges, transport: run.transport, result: run.result };
    honest.push(entry);
    byId.set(c.case, { c, stream, state });
  }

  // The exchanges main refuses, each checked against prepareRule.
  const refused = [];
  const refuse = (id, exchange, rule, what, specified, extra = {}) => {
    const { state } = byId.get(id);
    const forOf = { parent: 1, unsent: 1, ended: 1, other: 1, literal: exchange.for.value };
    const s = { ...state, open: exchange.for.kind === 'parent', exchanged: Boolean(extra.first) };
    assert.equal(prepareRule(ethers, s, { for: forOf[exchange.for.kind], tx: exchange.tx }), rule, `${id}: ${what}`);
    if (extra.first) {
      const first = prepareRule(ethers, state, { for: 1, tx: extra.first.tx });
      assert.equal(first ?? 'admitted', extra.first.answer, `${id}: ${what}: the first exchange`);
    }
    refused.push({ case: id, ...extra, for: exchange.for, tx: exchange.tx, rule, what, specified });
  };
  const tx = (id) => byId.get(id).c.prepare.tx;
  const changed = (id, edit) => {
    const out = structuredClone(tx(id));
    edit(out);
    return out;
  };
  const B = 'send-start-type2';
  const parent = { kind: 'parent' };
  // `parent`: `for` names no parent open in this start of the core that prepares.
  refuse(B, { for: { kind: 'unsent' }, tx: tx(B) }, 'parent', 'for names no request main sent in this start of the core', DESIGN.prepare);
  refuse(B, { for: { kind: 'ended' }, tx: tx(B) }, 'parent', 'for names the parent after the core answered it', DESIGN.prepare);
  refuse(B, { for: { kind: 'other', method: 'send.start', params: { account: 0, expect: { address: env.account(0).address, kind: 'vault' }, tx: byId.get(B).c.pinned.tx } }, tx: tx(B) },
    'parent', 'for names a vault account\'s send.start, which prepares nothing', DESIGN.parents);
  refuse(B, { for: { kind: 'other', method: 'sign.transaction', params: { key: { kind: 'ledger', index: 1_000_000 }, tx: tx(B) } }, tx: tx(B) },
    'parent', 'for names a Ledger key\'s sign.transaction, whose stream is its own params\', with no exchange', DESIGN.parents);
  const P = 'page-send-approve';
  refuse(P, { for: { kind: 'other', method: 'eip1193.request', params: byId.get(P).c.request, approved: null }, tx: tx(P) },
    'parent', 'for names the page\'s eth_sendTransaction with no approve main accepted (a rule\'s answer)', DESIGN.page);
  refuse(B, { for: { kind: 'literal', value: 0 }, tx: tx(B) }, 'parent', 'for 0, no request\'s id', DESIGN.prepare);
  refuse(B, { for: { kind: 'literal', value: '1' }, tx: tx(B) }, 'parent', 'for a string', DESIGN.prepare);
  // `payload`: the transaction isn't the one main pinned, as sign.transaction reads it.
  for (const [what, edit] of [
    ['chain_id changed', (t) => { t.chain_id = plusOne(t.chain_id); }],
    ['gas_limit changed', (t) => { t.gas_limit = plusOne(t.gas_limit); }],
    ['to changed', (t) => { t.to = flipAddress(t.to); }],
    ['to null, a creation', (t) => { t.to = null; }],
    ['value changed', (t) => { t.value = plusOne(t.value); }],
    ['data changed', (t) => { t.data = '0x00'; }],
    ['max_fee_per_gas changed', (t) => { t.max_fee_per_gas = plusOne(t.max_fee_per_gas); }],
    ['max_priority_fee_per_gas changed', (t) => { t.max_priority_fee_per_gas = plusOne(t.max_priority_fee_per_gas); }],
    ['type 0, at the pinned max fee', (t) => {
      t.type = 0;
      t.gas_price = t.max_fee_per_gas;
      delete t.max_fee_per_gas;
      delete t.max_priority_fee_per_gas;
    }],
  ]) refuse(B, { for: parent, tx: changed(B, edit) }, 'payload', what, DESIGN.prepare);
  refuse('send-start-type0', { for: parent, tx: changed('send-start-type0', (t) => { t.gas_price = plusOne(t.gas_price); }) }, 'payload', 'gas_price changed', DESIGN.prepare);
  // The nonce: a decimal string of at most 2^53 − 1, as unsignedTransaction takes it.
  for (const [what, edit] of [
    ['no nonce', (t) => { delete t.nonce; }],
    ['the nonce a number', (t) => { t.nonce = 7; }],
    ['the nonce in hex', (t) => { t.nonce = '0x7'; }],
    ['the nonce with a leading zero', (t) => { t.nonce = '07'; }],
    ['a negative nonce', (t) => { t.nonce = '-1'; }],
    ['an empty nonce', (t) => { t.nonce = ''; }],
    ['the nonce with a fraction', (t) => { t.nonce = '7.0'; }],
    ['the nonce 2^53, past what main takes', (t) => { t.nonce = (MAX_NONCE + 1n).toString(); }],
    ['the nonce 2^64', (t) => { t.nonce = (2n ** 64n).toString(); }],
  ]) refuse(B, { for: parent, tx: changed(B, edit) }, 'payload', what, DESIGN.nonce);
  // A replacement's nonce is pinned too, and its fees are the new ones.
  const R = 'send-replace-type2';
  refuse(R, { for: parent, tx: changed(R, (t) => { t.nonce = plusOne(t.nonce); }) }, 'payload', 'the nonce after the held payment\'s', DESIGN.prepare);
  refuse(R, { for: parent, tx: changed(R, (t) => { t.nonce = (BigInt(t.nonce) - 1n).toString(); }) }, 'payload', 'the nonce before the held payment\'s', DESIGN.prepare);
  refuse(R, { for: parent, tx: changed(R, (t) => Object.assign(t, feesOf(byId.get(R).c.held.tx))) }, 'payload', 'the held payment\'s own fees, not the new ones', DESIGN.prepare);
  // A page's: the approve main accepted, on the page's own to, value and data.
  for (const [what, edit] of [
    ['value changed', (t) => { t.value = plusOne(t.value); }],
    ['gas_limit not the approved prompt\'s', (t) => { t.gas_limit = plusOne(t.gas_limit); }],
    ['max_fee_per_gas not the approved prompt\'s', (t) => { t.max_fee_per_gas = plusOne(t.max_fee_per_gas); }],
    ['to changed', (t) => { t.to = flipAddress(t.to); }],
    ['data changed', (t) => { t.data = t.data.slice(0, -1) + '9'; }],
    ['chain_id changed', (t) => { t.chain_id = plusOne(t.chain_id); }],
  ]) refuse(P, { for: parent, tx: changed(P, edit) }, 'payload', what, DESIGN.prepare);
  // `count`: one exchange per request.
  refuse(B, { for: parent, tx: tx(B) }, 'count', 'a second exchange, after the first was admitted', DESIGN.prepare,
    { first: { tx: tx(B), answer: 'admitted' } });
  refuse(B, { for: parent, tx: tx(B) }, 'count', 'a second exchange, after the first was refused', DESIGN.count,
    { first: { tx: changed(B, (t) => { t.value = plusOne(t.value); }), answer: 'payload' } });

  // The APDUs main refuses for these parents.
  const forbidden = [];
  const forbid = (id, state, at, apdu, rule, what, specified, extra = {}) => {
    const { stream } = byId.get(id);
    assert.ok(at <= stream.length, `${id}: ${what}`);
    forbidden.push({ case: id, state, ...extra, rule, at, apdu: typeof apdu === 'string' ? apdu : hexOf(apdu), what, specified });
  };
  const streamOfCase = (id) => byId.get(id).stream;
  const [address, app] = streamOfCase(B);
  // None before its exchange is admitted.
  forbid(B, 'unprepared', 0, address, 'parent', 'the address check before the exchange', DESIGN.none_before);
  forbid(B, 'unprepared', 0, app, 'parent', 'B0 01 before the exchange', DESIGN.none_before);
  forbid(B, 'preparing', 0, address, 'parent', 'the address check while main holds the exchange unanswered', DESIGN.held);
  forbid(B, 'refused', 0, address, 'parent', 'the address check after main refused the exchange', DESIGN.held, { refused: 'payload' });
  forbid(R, 'unprepared', 0, streamOfCase(R)[0], 'parent', 'a replacement\'s address check before its exchange', DESIGN.none_before);
  forbid(P, 'unprepared', 0, streamOfCase(P)[0], 'parent', 'a page\'s address check before its exchange', DESIGN.none_before);
  forbid(P, 'unprepared', 0, streamOfCase(P)[0], 'parent', 'the page\'s send with no approve main accepted, which opens no parent', DESIGN.page,
    { parent: { method: 'eip1193.request', params: byId.get(P).c.request, approved: null } });
  forbid(B, 'unprepared', 0, address, 'parent', 'a vault account\'s send.start, which opens no parent', DESIGN.parents,
    { parent: { method: 'send.start', params: { account: 0, expect: { address: env.account(0).address, kind: 'vault' }, tx: byId.get(B).c.pinned.tx } } });
  // Once admitted, the stream main built: sign.transaction's rules.
  const other = (id, t) => streamOf(env, byId.get(id).c.record.path, t)[2];
  const bumped = other(B, atNonce(byId.get(B).c.pinned.tx, plusOne(byId.get(B).c.nonce)));
  assert.equal(bumped.subarray(0, 4).toString('hex'), 'e0040000');
  forbid(B, 'prepared', 2, bumped, 'payload', 'the first piece of the pinned transaction at the next nonce, not the one prepared', DESIGN.stream);
  const earlier = other(R, byId.get(R).c.held.tx);
  forbid(R, 'prepared', 2, earlier, 'payload', 'the first piece of the held payment at its earlier fees', DESIGN.stream);
  const unapproved = other(P, { ...byId.get(P).c.signs, gas_limit: plusOne(byId.get(P).c.signs.gas_limit) });
  forbid(P, 'prepared', 2, unapproved, 'payload', 'the first piece with a gas limit not the approved prompt\'s', DESIGN.stream);
  const last = streamOfCase(B).at(-1);
  forbid(B, 'prepared', streamOfCase(B).length, last, 'ended', 'the last piece again, after the operation\'s end', DESIGN.stream);
  forbid('send-start-legacy-path', 'prepared', 0, g.apdu(0xe0, 0x02, 0x00, 0x00, g.schemePath(LIVE0)), 'path', 'another record\'s path', DESIGN.stream);
  forbid(B, 'prepared', 1, streamOfCase(B)[2], 'order', 'the first piece in B0 01\'s place', DESIGN.stream);
  forbid(B, 'prepared', 2, address, 'count', 'the address check again', DESIGN.stream);
  for (const f of forbidden) {
    if (f.rule === 'payload') {
      const want = streamOfCase(f.case)[f.at];
      assert.equal(f.apdu.slice(0, 8), want.slice(0, 8), `${f.case}: ${f.what}: the same header`);
      assert.notEqual(f.apdu, want, `${f.case}: ${f.what}: other bytes`);
    }
  }

  return {
    design: "0025, DSK-4 (A Ledger's send; Methods and protocol; Vectors)",
    parents: [
      { parent: 'send.start', opens: 'a Ledger account\'s payment: `expect.kind` "ledger", the record\'s index and address',
        pinned: 'its own params\' `tx`, before the request goes; its nonce is the core\'s', compared: 'without its nonce', specified: DESIGN.parents },
      { parent: 'send.replace', opens: 'a held payment whose account is a Ledger\'s (`send.list`\'s `may` offers `replace`, the account found as `replacementAccountOf` finds it)',
        pinned: 'the transaction its `intent-replace` token binds, nonce included', compared: 'with its nonce', specified: DESIGN.parents },
      { parent: 'eip1193.request', method: 'eth_sendTransaction', opens: 'a Ledger account\'s send with an approve main accepted while the request was open (`entry.approved`); none without one',
        pinned: 'at that decision: the page\'s own `to`, `value` and `data`, its chain, and the approved prompt\'s gas limit and fees (`preparedTx`)', compared: 'without its nonce', specified: DESIGN.parents },
    ],
    prepare: {
      method: 'shell.ledger_prepare',
      params: '{ for, tx }: `for` the parent\'s envelope ID; `tx` the transaction in sign.transaction\'s form with its `nonce`, a decimal string (for send.start main\'s own `tx` with the nonce added; for send.replace the payment as the journal holds it, with the new fees)',
      reply: {},
      refused: 'invalid_argument with data: { rule }, nothing signed: the core ends the send LEDGER_UNKNOWN, the token burnt, the nonce free',
      compares: 'each field\'s value as sign.transaction reads it (quantities as numbers, addresses and data as bytes), not its text: the pinned transaction without the nonce for send.start and a page\'s, with it for send.replace',
      nonce: 'a decimal string (0 or no leading zero) of at most 2^53 − 1, as unsignedTransaction takes it; the one byte main takes from the core',
      once: 'one exchange per request, before its first APDU; from then main admits the request\'s APDUs by the stream it built from the pinned transaction, that nonce and the pinned path',
      reply_bound: 584,
      specified: DESIGN.prepare,
    },
    rules: {
      parent: '`for` names no parent open in this start of the core that prepares (an ID main never sent, a request that ended, a vault account\'s send, a Ledger key\'s sign.*, a page\'s send with no approve main accepted, no request ID); for an APDU, a parent whose exchange main hasn\'t admitted',
      payload: 'the transaction isn\'t the one main pinned, as sign.transaction reads it, or its nonce isn\'t one main takes',
      count: 'a second exchange for one request, whatever the first\'s answer',
    },
    honest,
    refused,
    forbidden,
  };
}

const SENDS_FORMAT = 'design 0025\'s Ledger sends (DSK-4): `parents`, the three requests main opens an exchange for and what it pins for each; `prepare`, the exchange `shell.ledger_prepare`; `rules`, its refusals. `honest`: each case\'s parent (`request`, as main sent it, the token left out, and a replacement\'s `intent_id`, which names `held`; `held`, the payment a replacement replaces; `approved`, what a page\'s prompt showed at the approve main accepted), the record, what main pinned (`pinned.tx`, `pinned.nonce`: `prepared` when the core\'s exchange brings it, `pinned` when main pinned it), the exchange the core sends (`prepare.tx`) and its `nonce`, then the stream main admits after it (`apdus`, sign.transaction\'s row). The stream is recorded: `reference` is the ledger reference\'s own signer.js run over the transaction at that nonce (ledger.json\'s reference, device and form: its exchanges, transport and signed transaction), which sends no B0 01 (app-check) and otherwise these APDUs. The parents, the exchange, `refused` and `forbidden` are specified, not recorded: no freedom-browser commit has them yet (at 0025\'s reference main\'s `operationOf` opens no operation for the three); each entry names its design text in `specified`. `refused`: exchanges main refuses with `rule`, for the case\'s parent: `for.kind` `parent` the case\'s, open and not yet prepared; `unsent` an ID main never sent; `ended` the parent after the core answered it; `other` another request main sent (`method`, `params`); `literal` a `for` that is no request ID (`value`); `first`, an exchange for the same parent before it, and main\'s answer to it. `forbidden`: single APDUs main refuses with `rule`, at position `at` of the case\'s stream (the APDUs before it as honest), in `state`: `unprepared` (no exchange yet), `preparing` (main holds it unanswered), `refused` (main refused it with `refused`), `prepared` (admitted); `parent`, where given, the request the APDU names instead of the case\'s.';

module.exports = { buildSends, sendCases, prepareRule, readTx, SENDS_FORMAT };
