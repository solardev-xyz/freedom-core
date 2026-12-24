'use strict';

// vectors/sends.json's `labels` and `tracker` (design 0022, SND-2): how the
// sends reference reads whether the finalized chain has settled a held
// payment, and when it reads. Its own src/main/wallet/intent-labels.js and
// intent-tracker.js, loaded whole and unpatched, over a scripted chain
// (`Chain`), clock and records. No label and no time is computed here.
//
// The chain is described, not recorded, as a day of reads is long: the
// replay answers from the same description (crates/fc-sends/tests/chain/).

const assert = require('node:assert/strict');
const { loadWithInternals } = require('./naming');

const WALLET = 'src/main/wallet/';
const SENDER = `0x${'11'.repeat(20)}`;
const STRANGER = `0x${'22'.repeat(20)}`;
const START = Date.UTC(2026, 9, 13, 12);
const SECOND = 1000;
const MINUTE = 60 * SECOND;

/** Who answers a read, as the chain's replies say it. */
const SOURCES = {
  quorum: { source: 'quorum', trust: { level: 'verified', method: 'quorum', quorum: { k: 3, m: 2, achieved: true } } },
  myotis: { source: 'myotis', trust: { level: 'verified', method: 'myotis', quorum: { k: 1, m: 1, achieved: true } } },
  colibri: { source: 'colibri', trust: { level: 'verified', method: 'colibri', quorum: { k: 1, m: 1, achieved: true } } },
  'quorum of one': { source: 'quorum', trust: { level: 'verified', method: 'quorum', quorum: { k: 1, m: 1, achieved: true } } },
  'quorum not reached': { source: 'quorum', trust: { level: 'verified', method: 'quorum', quorum: { k: 3, m: 2, achieved: false } } },
  direct: { source: 'direct', trust: { level: 'unverified', method: 'direct', quorum: { k: 3, m: 2, achieved: false } } },
  blockscout: { source: 'blockscout', trust: { level: 'verified', method: 'blockscout', quorum: { k: 2, m: 2, achieved: true } } },
  'another source': { source: 'direct', trust: { level: 'verified', method: 'quorum', quorum: { k: 3, m: 2, achieved: true } } },
  'not verified': { source: 'myotis', trust: { level: 'unverified', method: 'myotis', quorum: { k: 1, m: 1, achieved: true } } },
  'no trust': { source: 'quorum' },
};

const hex = (n) => `0x${n.toString(16)}`;
const word = (prefix, height) => `0x${prefix}${height.toString(16).padStart(62, '0')}`;

/**
 * A chain as its nodes answer it. `txs`: the finalized chain's transactions,
 * `{ block, hash, nonce, status, from }`. `views`: other nodes', each a fork
 * above `at` with its own `txs`, or a node behind (`head`, `finalized`).
 * `routes`: which view answers a kind of read. `sources`: who vouches for it
 * (SOURCES). `patches`: what a kind's answers have instead. `window`: how far
 * below its head a node still has a state. With `block_ms` the chain grows.
 */
class Chain {
  constructor(spec) {
    this.spec = { head: 120, finalized: 100, start: 7, window: null, block_ms: null, txs: [], views: {}, routes: {}, sources: {}, patches: {}, ...spec };
  }

  view(kind, elapsed) {
    const { spec } = this;
    const own = spec.views[spec.routes[kind]] ?? {};
    const grown = spec.block_ms === null ? 0 : Math.floor(elapsed / spec.block_ms);
    const at = own.at ?? Infinity;
    const later = (height) => (height === null ? null : height + grown);
    return {
      head: later(own.head ?? spec.head),
      finalized: later(own.finalized === undefined ? spec.finalized : own.finalized),
      hashOf: (height) => word(height > at ? 'f1' : 'c0', height),
      txs: [...spec.txs.filter((tx) => tx.block <= at), ...(own.txs ?? [])],
    };
  }

  /** The kind of a read, and the block or transaction it is about. */
  static kind(method, params) {
    switch (method) {
      case 'eth_getBlockByNumber': return params[0] === 'finalized' ? ['finalized'] : ['number', Number(BigInt(params[0]))];
      case 'eth_getBlockByHash': return [params[1] ? 'block' : 'hash', params[0]];
      case 'eth_getTransactionCount': return ['count', params[1].blockHash];
      case 'eth_getTransactionReceipt': return ['receipt', params[0]];
      default: throw new Error(`unscripted ${method}`);
    }
  }

  /** A reply, or a thrown error. */
  answer(method, params, elapsed) {
    const [kind, about] = Chain.kind(method, params);
    const view = this.view(kind, elapsed);
    const block = (height, whole) => (height === null || height > view.head ? null : {
      number: hex(height),
      hash: view.hashOf(height),
      parentHash: height === 0 ? `0x${'00'.repeat(32)}` : view.hashOf(height - 1),
      transactions: view.txs.filter((tx) => tx.block === height)
        .map((tx) => (whole ? { hash: tx.hash, from: tx.from ?? SENDER, nonce: hex(tx.nonce) } : tx.hash)),
    });
    const heightOf = (hash) => {
      const height = Number.parseInt(hash.slice(4), 16);
      return height <= view.head && view.hashOf(height) === hash ? height : null;
    };
    let height = null;
    let result;
    if (kind === 'finalized') result = block(view.finalized, false);
    else if (kind === 'number') result = block((height = about), false);
    else if (kind === 'hash' || kind === 'block') result = block((height = heightOf(about)), kind === 'block');
    else if (kind === 'count') {
      height = heightOf(about);
      if (height === null) throw new Error('header for hash not found');
      if (this.spec.window !== null && view.head - height > this.spec.window) throw new Error('missing trie node');
      result = hex(this.spec.start + view.txs.filter((tx) => (tx.from ?? SENDER) === SENDER && tx.block <= height).length);
    } else {
      const tx = view.txs.find(({ hash }) => hash === about);
      result = tx && tx.block <= view.head
        ? { transactionHash: tx.hash, from: tx.from ?? SENDER, blockNumber: hex(tx.block), blockHash: view.hashOf(tx.block), status: hex(tx.status ?? 1) }
        : null;
    }
    const patch = this.spec.patches[kind];
    const reply = { ...SOURCES[this.spec.sources[kind] ?? this.spec.sources.all ?? 'quorum'] };
    if (patch && !(patch.below !== undefined && height >= patch.below)) {
      if (patch.fails) throw new Error('the node failed');
      if (patch.missing) return { result: undefined, ...reply };
      if (Object.hasOwn(patch, 'answer')) result = patch.answer;
      if (result !== null && typeof result === 'object') {
        result = { ...result, ...patch.set };
        for (const member of patch.without ?? []) delete result[member];
        if (patch.many) result.transactions = [...result.transactions, ...Array(patch.many - result.transactions.length).fill({ hash: word('dd', 1), from: STRANGER, nonce: '0x0' })];
        if (patch.upper) result = JSON.parse(JSON.stringify(result).replace(/"0x([0-9a-f]{40,})"/g, (_, digits) => `"0x${digits.toUpperCase()}"`));
      }
    }
    return { result, ...reply };
  }
}

/** A hash as the lists name it: a block by its height, a transaction by its first byte. */
const named = (hash) => (/^0x(c0|f1)0/.test(hash) ? `${hash.startsWith('0xc0') ? '' : 'fork '}${Number.parseInt(hash.slice(4), 16)}` : hash.slice(2, 4));

/** Reads as a text: heights asked for one after another as a range. */
function listed(reads) {
  const parts = [];
  for (const [method, params] of reads) {
    const [kind, about] = Chain.kind(method, params);
    const last = parts.at(-1);
    if (kind === 'number' && last?.kind === 'number' && last.to === about + 1) last.to = about;
    else parts.push({ kind, about, to: about });
  }
  return parts.map(({ kind, about, to }) => {
    if (kind === 'finalized') return kind;
    if (kind === 'number') return `number ${about === to ? about : `${about}..${to}`}`;
    return `${kind} ${named(about)}`;
  }).join(', ');
}

const OWN = `0x${'aa'.repeat(32)}`;
const AGAIN = `0x${'bb'.repeat(32)}`;
const OTHER = `0x${'ee'.repeat(32)}`;
const own = (block, more = {}) => ({ block, hash: OWN, nonce: 7, ...more });
const other = (block, more = {}) => ({ block, hash: OTHER, nonce: 7, ...more });
const fork = (at, txs, more = {}) => ({ at, txs, ...more });
const canonical = (number) => ({ number, hash: word('c0', number) });

/** The chain of each label, and what is read on it, one read after another over the same headers and bracket. */
function labelCases() {
  const cases = [];
  const add = (id, spec, ...steps) => cases.push({ id, steps: (steps.length ? steps : [{}]).map(({ chain = {}, ...step }) => ({ chain: { ...spec, ...chain }, ...step })) });
  add('paid', { txs: [own(90)] });
  add('failed', { txs: [own(90, { status: 0 })] });
  add('paid by a replacement', { txs: [own(90, { hash: AGAIN })] }, { hashes: [OWN, AGAIN] });
  add('paid in the finalized block itself', { txs: [own(100)] });
  add('taken', { txs: [other(90)] });
  add('taken, beside a stranger with the same nonce', { txs: [other(90, { from: STRANGER, hash: word('dd', 1) }), other(90)] });
  add('its own, beside a stranger with the same nonce and another payment, and no receipt yet', { start: 6, views: { behind: { head: 85 } }, routes: { receipt: 'behind' },
    txs: [other(90, { from: STRANGER, hash: word('dd', 1) }), other(90, { nonce: 6 }), own(90)] });
  add('taken in the finalized block itself', { txs: [other(100)] });
  add('on chain, not final yet', { txs: [own(110)] });
  add('not on chain', {});
  add('no finalized block', { txs: [own(90)], finalized: null });
  add('hashes in capitals', { txs: [own(90)], patches: { finalized: { upper: true }, number: { upper: true }, receipt: { upper: true } } });
  add('a block in capitals', { txs: [other(90)], patches: { block: { upper: true } } });

  // Who vouches for an answer.
  for (const all of ['myotis', 'colibri']) add(`paid by ${all}'s answers`, { txs: [own(90)], sources: { all } });
  for (const source of Object.keys(SOURCES).filter((name) => !['quorum', 'myotis', 'colibri'].includes(name))) {
    add(`a receipt from ${source}`, { txs: [own(90)], sources: { receipt: source } });
  }
  for (const kind of ['finalized', 'number', 'count', 'block']) {
    add(`${kind} from a single node`, { txs: [kind === 'block' ? other(90) : own(90)], sources: { [kind]: 'direct' } });
  }

  // Answers of nodes that see different chains, each of them honest.
  const seenByFork = (status) => ({ views: { fork: fork(80, [own(90, { status })]) }, routes: { receipt: 'fork' } });
  add("a fork's receipt", seenByFork(1));
  for (const status of [1, 0]) add(`a fork's receipt and headers, status ${status}`, { ...seenByFork(status), routes: { receipt: 'fork', number: 'fork' } });
  add("a fork's receipt, and the nonce used on the finalized chain", { ...seenByFork(1), txs: [other(85)], views: { fork: fork(80, [own(90)]) } });
  add('no receipt from a node behind, though its own transaction used the nonce', { txs: [own(90)], views: { behind: { head: 85 } }, routes: { receipt: 'behind' } });
  add("a finalized block of a node behind", { txs: [own(90)], views: { behind: { head: 98, finalized: 95 } }, routes: { finalized: 'behind' } });
  add("a fork's headers by height, the chain's by hash", { txs: [own(90)], views: { fork: fork(80, []) }, routes: { number: 'fork' } });
  add("a fork's headers, by hash too", { txs: [own(90)], views: { fork: fork(80, []) }, routes: { number: 'fork', hash: 'fork' } });

  // Answers that aren't well formed, and reads that fail.
  for (const [what, patch] of [
    ['for another transaction', { set: { transactionHash: AGAIN } }], ['of another sender', { set: { from: STRANGER } }], ['without a sender', { without: ['from'] }],
    ['with status 2', { set: { status: '0x2' } }], ['without a status', { without: ['status'] }], ['with a number as its status', { set: { status: 1 } }],
    ['without a block', { without: ['blockNumber'] }], ['in block "ninety"', { set: { blockNumber: 'ninety' } }],
    ['in a block past 64 bits', { set: { blockNumber: `0x${'f'.repeat(64)}` } }],
    ['without its block\'s hash', { without: ['blockHash'] }], ['with a short block hash', { set: { blockHash: '0xcd' } }],
    ['that is a list', { answer: [] }], ['that is missing', { missing: true }], ['that fails', { fails: true }],
  ]) add(`a receipt ${what}`, { txs: [own(90)], patches: { receipt: patch } });
  add('a missing receipt, and the nonce taken', { txs: [other(90)], patches: { receipt: { missing: true } } });
  for (const [what, patch] of [['fails', { fails: true }], ['is no quantity', { answer: '8' }], ['is empty', { answer: '0x' }], ['is null', { answer: null }],
    ['is past 32 bytes', { answer: `0x1${'0'.repeat(64)}` }], ["disagrees with the receipt", { answer: '0x7' }]]) {
    add(`a nonce that ${what}`, { txs: [own(90)], patches: { count: patch } });
  }
  for (const [what, patch] of [['fails', { fails: true }], ['has no hash', { without: ['hash'] }], ['has no parent', { without: ['parentHash'] }],
    ['has no number', { without: ['number'] }], ['is missing', { missing: true }]]) {
    add(`a finalized block that ${what}`, { txs: [own(90)], patches: { finalized: patch } });
  }
  const headers = (patch) => ({ number: patch, hash: patch });
  add('headers by height that fail, and by hash don\'t', { txs: [own(97)], patches: { number: { fails: true } } });
  add('headers without a hash', { txs: [own(90)], patches: headers({ without: ['hash'] }) });
  add('headers of another height', { txs: [own(90)], patches: headers({ set: { number: '0x1' } }) });
  add('headers without a parent', { txs: [own(90)], patches: headers({ without: ['parentHash'] }) });
  for (const [what, patch] of [['without transactions', { without: ['transactions'] }], ['with none', { set: { transactions: [] } }],
    ['with a transaction that is none', { set: { transactions: [null, 'tx'] } }], ['with as many as there may be', { many: 65536 }], ['with one more', { many: 65537 }], ['of another height', { set: { number: '0x1' } }],
    ['with another hash', { set: { hash: word('c0', 1) } }], ['that fails', { fails: true }], ['that isn\'t there', { answer: null }]]) {
    add(`the block that used the nonce ${what}`, { txs: [other(90)], patches: { block: patch } });
  }

  // The verified chain, kept from one read to the next.
  add('the next payment of a chain', { txs: [own(90), other(80, { nonce: 6, hash: AGAIN })], start: 6 }, {}, { hashes: [AGAIN], nonce: 6 }, { hashes: [word('dd', 2)], nonce: 8 });
  add('the chain goes on', { txs: [own(90)] }, {}, { chain: { head: 130, finalized: 110 } }, { chain: { head: 131, finalized: 111 } });
  add('a finalized block that doesn\'t link to the chain before', {}, {}, { chain: { views: { fork: fork(95, []) }, routes: { finalized: 'fork', number: 'fork', hash: 'fork' }, head: 130, finalized: 110 } }, { chain: { head: 130, finalized: 110 } });
  add('another finalized block at the same height', {}, {}, { chain: { views: { fork: fork(95, []) }, routes: { finalized: 'fork' } } });
  add('an older finalized block of another chain', {}, {}, { chain: { views: { fork: fork(80, [], { finalized: 90 }) }, routes: { finalized: 'fork' } } });
  add('an older finalized block', { txs: [own(90)] }, { nonce: 8, hashes: [AGAIN] }, { chain: { finalized: 95 } });
  add('a walk that fails on the way goes on from there', { txs: [own(40)] }, { chain: { patches: { number: { fails: true, below: 60 }, hash: { fails: true, below: 60 } } } }, {});
  add('a finalized block far above the last', { head: 9000 }, { chain: { finalized: 100 } }, { chain: { finalized: 100 + 8192 } }, { chain: { finalized: 100 + 8192 + 50 } }, { chain: { head: 20000, finalized: 100 + 8192 + 50 + 8193 } });
  add('a finalized block far below the last', { head: 9000 }, { chain: { finalized: 8900 } }, { chain: { finalized: 8900 - 8192 } }, { chain: { finalized: 8900 - 8193 } });
  for (const [what, tx] of [['paid', own], ['taken', other]]) {
    add(`${what} at the deepest block`, { head: 9000, finalized: 8990, txs: [tx(8990 - 8192)] });
    add(`${what} below the deepest block`, { head: 9000, finalized: 8990, txs: [tx(8990 - 8193)] });
  }
  add('taken in the first block', { txs: [other(1)] });
  add('taken before the first block', { start: 8 });

  // How far back nodes know a nonce, and the bracket.
  add('taken, further back than the nodes know', { txs: [other(70)], window: 40 });
  add('taken, further back, but above the bracket', { txs: [other(85)], window: 40 }, { chain: { head: 95, finalized: 82 } }, {});
  add('the nonce at the finalized block, further back than the nodes know', { txs: [other(85)], window: 10 }, { bracket: canonical(84) });
  add('the bracket moves up, and not down', {}, { bracket: canonical(90) }, { chain: { finalized: 95 } }, { chain: { head: 130, finalized: 110 } });
  add('a payment that is made leaves the bracket', { txs: [own(90)] }, { bracket: canonical(80) });
  add('a nonce that disagrees leaves the bracket', { txs: [own(90)], patches: { count: { answer: '0x7' } } }, { bracket: canonical(80) });
  add('a bracket of another chain', { txs: [other(90)] }, { bracket: { number: 80, hash: word('f1', 80) } });
  add('a bracket at the finalized block', { txs: [other(90)] }, { bracket: canonical(100) });
  add('a bracket above the finalized block, nonce unused', {}, { bracket: canonical(105) });
  add('a bracket whose check fails', { txs: [other(90)], patches: headers({ fails: true, below: 85 }) }, { bracket: canonical(80) }, { chain: { patches: {} } });
  add('a bracket just below the deepest block', { head: 9000, finalized: 8990, txs: [other(900)] }, { bracket: canonical(8990 - 8193) });
  add('a bracket below that', { head: 9000, finalized: 8990, txs: [other(8980)] }, { bracket: canonical(8990 - 8194) });
  add('a bracket right below the block', { txs: [other(90)] }, { bracket: canonical(89) });
  return cases;
}

async function buildLabels(checkout) {
  const { readLabel, createChainSegment, READ_OPTIONS } = loadWithInternals(checkout, `${WALLET}intent-labels.js`, [], {});
  const cases = [];
  for (const { id, steps } of labelCases()) {
    const segment = createChainSegment();
    let kept = null;
    const read = [];
    for (const { chain, nonce = 7, hashes = [OWN], bracket = kept } of steps) {
      const world = new Chain(chain);
      const reads = [];
      const found = await readLabel({ chainId: 100, sender: SENDER, nonce, hashes: hashes.map((hash) => ({ hash })) }, {
        segment,
        bracket,
        request: async (_chain, method, params, options) => {
          assert.deepEqual(options, READ_OPTIONS);
          reads.push([method, params]);
          return world.answer(method, params, 0);
        },
      });
      kept = found.bracket;
      read.push({ chain, nonce, hashes, bracket, reads: listed(reads), found: {
        label: found.label,
        ...(found.label === 'held' ? { seen: found.observed } : { hash: found.hash, block: found.block }),
        nonce: found.nonceAtF && { block: found.nonceAtF.block, hash: found.nonceAtF.hash, used: found.nonceAtF.used },
        bracket: found.bracket,
      }, headers: segment.headers.size });
    }
    cases.push({ id, steps: read });
  }
  return cases;
}

/**
 * Days of held payments: the chains, the payments at the start, what happens
 * when, and until when. `at` and `until` are milliseconds from the start.
 */
function trackerCases() {
  const cases = [];
  const add = (id, days) => cases.push({ id, ...days });
  const minutes = (n) => n * MINUTE;
  const payment = (id, more = {}) => ({ id, chain_id: 100, nonce: 7, hashes: [OWN], handed_over_at: null, possibly_sent: false, updated_at: 0, bracket: null, unread_since: null, ...more });
  const grows = (more = {}) => ({ 100: { block_ms: 12000, head: 120, finalized: 100, ...more } });
  const sent = (at) => ({ handed_over_at: at, possibly_sent: true, updated_at: at });

  add('nothing held', { chains: grows(), payments: [], events: [], until: minutes(30) });
  add('committed, handed over, on chain, final', { chains: grows({ txs: [own(131)] }), payments: [],
    events: [{ at: minutes(1), put: payment('a', { updated_at: minutes(1) }) }, { at: minutes(1) + 2000, put: payment('a', sent(minutes(1) + 2000)) }], until: minutes(12) });
  add('a payment nobody handed over', { chains: grows(), payments: [payment('a')], events: [], until: minutes(100) });
  add('handed over again after an hour', { chains: grows(), payments: [payment('a')],
    events: [{ at: minutes(75) + 7000, put: payment('a', sent(minutes(75) + 7000)) }], until: minutes(82) });
  add('sent, and never on chain', { chains: grows(), payments: [payment('a', sent(-minutes(200)))], events: [], until: minutes(9) });
  add('committed while the last read runs', { chains: grows(), payments: [payment('a', { updated_at: -minutes(90) })],
    events: [{ during: 'receipt aa', put: payment('b', { nonce: 8, hashes: [AGAIN], updated_at: 15000 }) }], until: minutes(5) });
  add('the only one ends while the last read runs, and another is committed', { chains: grows({ txs: [own(90)] }), payments: [payment('a')],
    events: [{ during: 'receipt aa', put: payment('b', { nonce: 8, hashes: [AGAIN], updated_at: 15000 }) }], until: minutes(5) });
  add('replaced while its label is read', { chains: grows({ txs: [own(90)] }), payments: [payment('a', sent(-minutes(5)))],
    events: [{ during: 'receipt aa', put: payment('a', { ...sent(15000), hashes: [OWN, AGAIN] }) }], until: minutes(4) });
  add('replaced while its label is read, after it was seen missing', { chains: grows({ txs: [own(105)] }), payments: [payment('a', sent(-minutes(5)))],
    events: [{ during: 'count 111', put: payment('a', { ...sent(135000), hashes: [OWN, AGAIN], bracket: canonical(101) }) }], until: minutes(4) });
  add('handed over while a pass runs', { chains: grows(), payments: [payment('a')],
    events: [{ during: 'count 101', put: payment('a', sent(15000)) }], until: minutes(4) });
  add('ended by hand between two passes', { chains: { ...grows(), 1: {} }, payments: [payment('a', sent(-minutes(5))), payment('b', { chain_id: 1, nonce: 3, hashes: [AGAIN] })],
    events: [{ at: minutes(1), end: 'a' }, { at: minutes(3), end: 'b' }], until: minutes(6) });
  add('ended by hand while its label is read', { chains: grows(), payments: [payment('a', sent(-minutes(5)))],
    events: [{ during: 'receipt aa', end: 'a' }], until: minutes(6) });
  add('two of one account, one of another chain', { chains: { ...grows({ txs: [own(90), other(95, { nonce: 8 })] }), 1: { block_ms: 12000, start: 3, patches: { finalized: { fails: true } } } },
    payments: [payment('a', sent(-minutes(5))), payment('b', { ...sent(-minutes(4)), nonce: 8, hashes: [AGAIN] }), payment('c', { chain_id: 1, nonce: 3, hashes: [word('dd', 3)] }), payment('d', { ...sent(-minutes(3)), nonce: 9, hashes: [word('dd', 4)] })],
    events: [], until: minutes(5) });
  const unreadable = { patches: { count: { fails: true } } };
  add('unread for a day', { chains: grows(unreadable), payments: [payment('a')], events: [{ at: minutes(1460), chain: { 100: { patches: {} } } }], until: minutes(1490) });
  add('unread since before the start', { chains: grows(unreadable), payments: [payment('a', { ...sent(-minutes(1500)), unread_since: -minutes(1435) })],
    events: [{ at: minutes(10), chain: { 100: { patches: {} } } }, { at: minutes(14), chain: { 100: unreadable } }], until: minutes(20) });
  add('its nonce used where the nodes don\'t reach, for a day', { chains: grows({ txs: [other(40)], window: 30 }),
    payments: [payment('a', { ...sent(-minutes(1500)), unread_since: -minutes(1435) })],
    // Then a node behind answers, whose finalized block is older than that
    // one; two minutes later its is newer, and nodes reach it.
    events: [{ at: minutes(9), chain: { 100: { views: { behind: { head: 10, finalized: -13 } }, routes: { finalized: 'behind' }, window: null } } }], until: minutes(20) });
  return cases;
}

/** `listed`'s text of each chain's reads. */
const byChain = (reads) => Object.fromEntries([...new Set(reads.map(([chain]) => chain))].sort((a, b) => a - b)
  .map((chain) => [chain, listed(reads.filter(([of]) => of === chain).map(([, ...read]) => read))]));

async function buildTracker(checkout) {
  const { createIntentTracker, SCHEDULE, CONCURRENCY, COULDNT_CONFIRM_AFTER_MS } = loadWithInternals(checkout, `${WALLET}intent-tracker.js`, [], { '../logger': { info() {}, warn() {}, error() {} } });
  assert.deepEqual({ ...SCHEDULE }, { startupMs: 15000, afterBroadcastMs: 60000, fastMs: 120000, slowMs: 600000, slowAfterMs: 3600000, coreDownMs: 30000 });
  assert.deepEqual([CONCURRENCY, COULDNT_CONFIRM_AFTER_MS], [4, 86400000]);
  const cases = [];
  for (const { id, chains, payments, events, until } of trackerCases()) {
    let clock = 0;
    let timer = null;
    let out = 0;
    let most = 0;
    let now = { reads: [], keeps: [], ends: [], changed: false };
    const specs = structuredClone(chains);
    const held = new Map();
    const listeners = new Set();
    // The records' view of a payment (fc-wallet-state's), of what the
    // tracker reads.
    const view = ({ chain_id: chainId, nonce, hashes, handed_over_at: at, possibly_sent: possiblySent, updated_at: updatedAt, bracket, unread_since: unreadSince, id: intentId }) => ({
      intentId, chainId, sender: SENDER, nonce, state: 'held', hashes: hashes.map((hash) => ({ hash })), handoffs: at === null ? [] : [{ at: START + at }],
      possiblySent, createdAt: START + updatedAt, updatedAt: START + updatedAt, bracket, unreadSince: unreadSince === null ? null : START + unreadSince });
    const ended = new Set();
    const get = (intentId) => held.get(intentId) ?? (ended.has(intentId) ? { intentId, state: 'settled' } : null);
    const changed = (intentId) => { now.changed = true; for (const listener of listeners) listener(intentId); };
    const store = {
      ready: Promise.resolve(),
      held: async () => [...held.values()].sort((a, b) => a.chainId - b.chainId || a.nonce - b.nonce),
      get: async (intentId) => get(intentId),
      settle: async ({ intentId, label, hash, block, hashes }) => {
        const current = held.get(intentId);
        if (JSON.stringify(current.hashes.map((entry) => entry.hash)) !== JSON.stringify(hashes)) {
          now.ends.push(`${intentId} refused`);
          throw Object.assign(new Error('changed'), { code: 'INTENT_CHANGED' });
        }
        now.ends.push(`${intentId} ${label}${hash ? ` ${named(hash)}` : ''} at ${block}`);
        held.delete(intentId);
        ended.add(intentId);
        changed(intentId);
      },
      track: async ({ intentId, bracket, unreadSince }) => {
        if (!held.has(intentId)) throw Object.assign(new Error('not held'), { code: 'INTENT_NOT_HELD' });
        now.keeps.push(`${intentId}: ${bracket ? named(bracket.hash) : 'none'}${unreadSince === null ? '' : `, unread since ${(unreadSince - START) / SECOND}`}`);
        held.set(intentId, { ...held.get(intentId), bracket, unreadSince });
      },
      onChange: (listener) => { listeners.add(listener); return () => listeners.delete(listener); },
    };
    const happens = (event) => {
      if (event.chain) for (const [chain, spec] of Object.entries(event.chain)) specs[chain] = { ...specs[chain], ...spec };
      if (event.end) { held.delete(event.end); ended.add(event.end); changed(event.end); }
      if (event.put) { held.set(event.put.id, view(event.put)); changed(event.put.id); }
    };
    for (const payment of payments) held.set(payment.id, view(payment));
    const during = events.filter((event) => event.during);
    const tracker = createIntentTracker({
      store,
      recordSettlement: async () => {},
      coreReady: () => true,
      now: () => START + clock,
      timers: { setTimeout: (fn, wait) => (timer = { fn, at: clock + wait }), clearTimeout: (of) => { if (timer === of) timer = null; } },
      request: async (chain, method, params) => {
        now.reads.push([chain, method, params]);
        out += 1;
        most = Math.max(most, out);
        await null;
        out -= 1;
        const i = during.findIndex((event) => event.during === listed([[method, params]]));
        if (i !== -1) happens(during.splice(i, 1)[0]);
        return new Chain(specs[chain]).answer(method, params, clock);
      },
    });
    tracker.onChange(() => { now.changed = true; });
    tracker.start();
    const settled = () => new Promise((resolve) => { setImmediate(resolve); });
    const log = [];
    const note = () => {
      const seen = {};
      const unconfirmed = {};
      for (const { intentId } of [...held.values()].sort((a, b) => a.chainId - b.chainId || a.nonce - b.nonce)) {
        const observation = tracker.observation(intentId);
        if (observation) seen[intentId] = observation.observed;
        const state = tracker.couldntConfirm(held.get(intentId));
        if (state) unconfirmed[intentId] = state.closable ? 'closable' : 'not closable';
      }
      const headers = Object.fromEntries(Object.keys(chains).map((chain) => [chain, tracker.verifiedHeaderCount(Number(chain))]).filter(([, count]) => count));
      const next = tracker.nextPassAt();
      const some = (value) => (Object.keys(value).length ? value : undefined);
      log.push(JSON.parse(JSON.stringify({ at: clock / SECOND, reads: some(byChain(now.reads)), keeps: some(now.keeps), ends: some(now.ends), seen: some(seen),
        unconfirmed: some(unconfirmed), headers: some(headers), changed: now.changed || undefined, next: next === null ? null : (next - START) / SECOND })));
      now = { reads: [], keeps: [], ends: [], changed: false };
    };
    note();
    const timed = events.filter((event) => event.at !== undefined);
    for (;;) {
      const event = timed[0]?.at ?? Infinity;
      const due = timer?.at ?? Infinity;
      clock = Math.min(event, due);
      if (clock > until) break;
      if (event <= due) happens(timed.shift());
      else {
        const { fn } = timer;
        timer = null;
        fn();
      }
      await settled();
      note();
    }
    assert.equal(during.length + timed.length, 0, `${id}: every event happens`);
    assert.ok(most <= 4, 'four reads at once');
    cases.push({ id, chains, payments, events, until, log });
  }
  return cases;
}

module.exports = { SOURCES, buildLabels, buildTracker };
