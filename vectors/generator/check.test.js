'use strict';

const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { spawnSync } = require('node:child_process');
const test = require('node:test');

const SOURCE = path.resolve(__dirname, '..');
const REFERENCE = process.env.FREEDOM_BROWSER_CHECKOUT || '/root/herdr/freedom-browser';
// The Radicle vectors' reference (generate.js, RADICLE_REFERENCE_COMMIT).
const RADICLE_REFERENCE = process.env.FREEDOM_BROWSER_RADICLE_CHECKOUT || '/root/herdr/freedom-browser-wt/radicle-reference';
// The approvals vectors' reference (generate.js, APPROVALS_REFERENCE_COMMIT).
const APPROVALS_REFERENCE = process.env.FREEDOM_BROWSER_APPROVALS_CHECKOUT || '/root/herdr/freedom-browser-wt/approvals-reference';
// The set-A stores' reference (generate.js, STORES_REFERENCE_COMMIT).
const STORES_REFERENCE = process.env.FREEDOM_BROWSER_STORES_CHECKOUT || '/root/herdr/freedom-browser-wt/stores-reference';
// The Colibri vectors' reference (generate.js, COLIBRI_REFERENCE_COMMIT).
const COLIBRI_REFERENCE = process.env.FREEDOM_BROWSER_COLIBRI_CHECKOUT || '/root/herdr/freedom-browser-wt/colibri-reference';
// The window.swarm vectors' reference (generate.js, SWARM_REFERENCE_COMMIT).
const SWARM_REFERENCE = process.env.FREEDOM_BROWSER_SWARM_CHECKOUT || '/root/herdr/freedom-browser-wt/swarm-reference';
// The Safe phone owners' reference (generate.js, SAFE_PHONE_REFERENCE_COMMIT).
const SAFE_PHONE_REFERENCE = process.env.FREEDOM_BROWSER_SAFE_PHONE_CHECKOUT || '/root/herdr/freedom-browser-wt/safe-phone-reference';
// A whole check, colibri.json's 160-odd runs of the WASM verifier included.
const CHECK_TIMEOUT = 180000;
const FILES = ['keys.json', 'mnemonic-validation.json', 'identity-formats.json', 'signing.json', 'naming.json', 'naming-replay.json',
  'chain.json', 'chain-replay.json', 'fixtures/vaults.json', 'fixtures/bee-keystores.json', 'fixtures/radicle-openssh.json',
  'generator/generate.js', 'generator/site-keys.js', 'generator/signing.js', 'generator/naming.js', 'generator/naming-replay.js', 'generator/chain.js',
  'generator/chain-replay.js', 'generator/chain-direct-scans.js'];

FILES.push('dweb.json', 'dweb-verify-plans.json', 'generator/dweb.js');
FILES.push('streams.json', 'generator/streams.js');
FILES.push('radicle-reads.json', 'generator/radicle-reads.js');
FILES.push('radicle-blob.json', 'generator/radicle-blob.js');
FILES.push('radicle-network.json', 'generator/radicle-network.js');
FILES.push('radicle-stats.json', 'generator/radicle-stats.js');
FILES.push('radicle-import.json', 'generator/radicle-import.js');
FILES.push('approvals.json', 'generator/approvals.js', 'generator/approval-stores.js', 'generator/approval-x402.js',
  ...fs.readdirSync(path.join(SOURCE, 'generator/approval-patches')).map((name) => `generator/approval-patches/${name}`));
FILES.push('profiles.json', 'generator/profiles.js');
FILES.push('origin-keys.json', 'generator/origin-keys.js');
FILES.push('secrets.json', 'generator/secrets.js');
FILES.push('keystore.json', 'generator/keystore.js', 'generator/hpke.js');
FILES.push('layout.json', 'generator/layout.js');
FILES.push('wallet-copy.json', 'generator/wallet-copy.js');
FILES.push('sends.json', 'generator/sends.js', 'generator/sends-follow.js', 'generator/sends-run.js');
FILES.push('generator/approval-rules.js', 'generator/approval-decisions.js');
FILES.push('eip1193.json', 'generator/eip1193.js');
FILES.push('stores.json', 'generator/stores.js', 'generator/stores-intents.js', 'generator/stores-safe-pending.js', 'generator/stores-rpc-keys.js');
FILES.push('generator/tx-decode.js');
FILES.push('safe.json', 'generator/safe.js');
FILES.push('journal.json', 'generator/journal.js');
FILES.push('sqlite.json', 'generator/sqlite.js', 'generator/sqlite-payments.js');
FILES.push('bee-seal.json', 'generator/bee-seal.js');
FILES.push('colibri.json', 'generator/colibri.js', 'generator/colibri-cases.js', 'generator/colibri-contract.js',
  'generator/colibri-capture.js', 'fixtures/colibri/sessions.json',
  ...fs.readdirSync(path.join(SOURCE, 'fixtures/colibri/bodies')).map((name) => `fixtures/colibri/bodies/${name}`),
  ...['mainnet', 'gnosis'].flatMap((network) => ['proof.ssz', 'responses.json', 'verified-checkpoint.json']
    .map((name) => `fixtures/colibri/checkpoints/${network}/${name}`)));

// Every module of the swarm generator (`swarm.js` and each `swarm-*.js`, its
// workers and helpers included), read from the directory so a new one can't
// be left out of the copy, and main's patches it applies.
FILES.push('swarm.json', 'swarm-grammar.json', 'dweb-verify.json',
  ...fs.readdirSync(path.join(SOURCE, 'generator')).filter((name) => /^swarm(-[a-z]+)*\.js$/.test(name)).sort()
    .map((name) => `generator/${name}`),
  ...fs.readdirSync(path.join(SOURCE, 'generator/swarm-patches')).map((name) => `generator/swarm-patches/${name}`));

FILES.push('ledger.json', 'ledger-grammar.json', 'generator/ledger.js', 'generator/ledger-device.js', 'generator/ledger-cases.js',
  'generator/ledger-grammar.js', 'generator/ledger-grammar-file.js', 'generator/ledger-sends.js');

function checkArgs(generator, overrides = {}) {
  const refs = { freedom: REFERENCE, radicle: RADICLE_REFERENCE, approvals: APPROVALS_REFERENCE, stores: STORES_REFERENCE,
    colibri: COLIBRI_REFERENCE, swarm: SWARM_REFERENCE, safePhone: SAFE_PHONE_REFERENCE, ...overrides };
  return [generator, 'check', '--freedom-browser', refs.freedom, '--radicle-browser', refs.radicle,
    '--approvals-browser', refs.approvals, '--stores-browser', refs.stores, '--colibri-browser', refs.colibri,
    '--swarm-browser', refs.swarm, '--safe-phone-browser', refs.safePhone];
}

/** A check over a copy of every file, `damage` applied to the copy's directory first. */
function damagedCheck(damage) {
  const copy = fs.mkdtempSync(path.join(os.tmpdir(), 'freedom-core-vectors-'));
  let result;
  try {
    for (const file of FILES) {
      const destination = path.join(copy, file);
      fs.mkdirSync(path.dirname(destination), { recursive: true });
      fs.copyFileSync(path.join(SOURCE, file), destination);
    }
    damage(copy);
    result = spawnSync(process.execPath, checkArgs(path.join(copy, 'generator/generate.js')), { encoding: 'utf8', timeout: CHECK_TIMEOUT });
  } finally {
    fs.rmSync(copy, { recursive: true, force: true });
  }
  assert.equal(result.error, undefined, result.error?.message);
  assert.equal(result.status, 1, result.stdout + result.stderr);
  return result.stderr;
}

function corruptedCheck(filename, corrupt) {
  const copy = fs.mkdtempSync(path.join(os.tmpdir(), 'freedom-core-vectors-'));
  let result;
  // Everything after the directory exists, setup included, is undone.
  try {
    for (const file of FILES) {
      const destination = path.join(copy, file);
      fs.mkdirSync(path.dirname(destination), { recursive: true });
      fs.copyFileSync(path.join(SOURCE, file), destination);
    }
    const destination = path.join(copy, filename);
    const contents = JSON.parse(fs.readFileSync(destination, 'utf8'));
    corrupt(contents);
    fs.writeFileSync(destination, JSON.stringify(contents, null, 2) + '\n');
    result = spawnSync(process.execPath, checkArgs(path.join(copy, 'generator/generate.js')), { encoding: 'utf8', timeout: CHECK_TIMEOUT });
  } finally {
    fs.rmSync(copy, { recursive: true, force: true });
  }
  assert.equal(result.error, undefined, result.error?.message);
  assert.equal(result.status, 1, result.stdout + result.stderr);
  return result.stderr;
}

test('check rejects a changed deterministic private key', () => {
  const stderr = corruptedCheck('keys.json', (contents) => {
    contents.vectors[0].userWallets[0].privateKey = '0x' + '00'.repeat(32);
  });
  assert.match(stderr, /Byte mismatch: keys.json/);
});

test('check rejects a changed signature', () => {
  const stderr = corruptedCheck('signing.json', (contents) => {
    const entry = contents.typedData.find((item) => item.result.status === 'success');
    entry.result.signature = entry.result.signature.slice(0, -2) + '1b';
  });
  assert.match(stderr, /Byte mismatch: signing.json/);
});

test('check rejects a changed transaction verdict', () => {
  const stderr = corruptedCheck('signing.json', (contents) => {
    const entry = contents.transactionDecoding.find((item) => item.result.verdict === 'not_canonical');
    entry.result = { verdict: 'accepted' };
  });
  assert.match(stderr, /Byte mismatch: signing.json/);
});

test('check rejects a changed transaction signer', () => {
  const stderr = corruptedCheck('signing.json', (contents) => {
    const entry = contents.transactionDecoding.find((item) => item.result.signer === null);
    entry.result.signer = '0x' + '00'.repeat(20);
  });
  assert.match(stderr, /Byte mismatch: signing.json/);
});

test('check rejects a changed naming result', () => {
  const stderr = corruptedCheck('naming.json', (contents) => {
    contents.contenthash[0].js.decoded = 'Qm' + 'x'.repeat(44);
  });
  assert.match(stderr, /Byte mismatch: naming.json/);
});

test('check rejects a changed chain-data codec result', () => {
  const stderr = corruptedCheck('chain.json', (contents) => {
    const entry = contents.normalization.find((item) => item.id === 'decimal-negative');
    entry.js.params = entry.js.params.replace('0x-1', '0x1');
  });
  assert.match(stderr, /Byte mismatch: chain.json/);
});

test('check rejects a changed chain-data aggregate text', () => {
  const stderr = corruptedCheck('chain.json', (contents) => {
    contents.failure_texts.request[0].failures[0].message_json = '"other"';
  });
  assert.match(stderr, /Byte mismatch: chain.json/);
});

test('check rejects a changed Myotis classification', () => {
  const stderr = corruptedCheck('chain.json', (contents) => {
    contents.myotis.reads.find((item) => item.id === 'invalid-params').js.error.final = false;
  });
  assert.match(stderr, /Byte mismatch: chain.json/);
});

test('check rejects a changed log-scan rank and a changed broadcast refusal', () => {
  for (const corrupt of [
    (contents) => { contents.ant_profile.errors[0].js.rank = 3; },
    (contents) => { contents.broadcast_refusals.errors[0].design = { class: 'ambiguous' }; },
  ]) {
    assert.match(corruptedCheck('chain.json', corrupt), /Byte mismatch: chain.json/);
  }
});

test('check rejects a changed chain replay exchange', () => {
  const stderr = corruptedCheck('chain-replay.json', (contents) => {
    const exchange = contents.scenarios.find((scenario) => scenario.id === 'router-quorum-settles-at-m').io[2];
    exchange.outcome = 'answered';
  });
  assert.match(stderr, /Byte mismatch: chain-replay.json/);
});

test('check decrypts vault fixtures and rejects a damaged authentication tag', () => {
  const stderr = corruptedCheck('fixtures/vaults.json', (contents) => {
    const vault = JSON.parse(contents.fixtures[0].fileContents);
    const encrypted = JSON.parse(vault.encrypted);
    const data = Buffer.from(encrypted.data, 'base64');
    data[data.length - 1] ^= 1;
    encrypted.data = data.toString('base64');
    vault.encrypted = JSON.stringify(encrypted);
    contents.fixtures[0].fileContents = JSON.stringify(vault, null, 2);
  });
  assert.match(stderr, /Incorrect password/);
});

test('check decrypts Bee fixtures and rejects a damaged ciphertext', () => {
  const stderr = corruptedCheck('fixtures/bee-keystores.json', (contents) => {
    const keystore = JSON.parse(contents.fixtures[0].keystore);
    const data = Buffer.from(keystore.Crypto.ciphertext, 'hex');
    data[0] ^= 1;
    keystore.Crypto.ciphertext = data.toString('hex');
    contents.fixtures[0].keystore = JSON.stringify(keystore);
  });
  assert.match(stderr, /incorrect password/i);
});

test('check requires the positive legacy fallback fixture', () => {
  const stderr = corruptedCheck('fixtures/vaults.json', (contents) => {
    delete contents.legacyFixtures;
  });
  assert.match(stderr, /Missing positive legacy vault fixture/);
});

test('check decrypts the positive legacy fallback fixture', () => {
  const stderr = corruptedCheck('fixtures/vaults.json', (contents) => {
    const vault = JSON.parse(contents.legacyFixtures[0].fileContents);
    const payload = JSON.parse(vault.encrypted);
    const data = Buffer.from(payload.data, 'base64');
    data[data.length - 1] ^= 1;
    payload.data = data.toString('base64');
    vault.encrypted = JSON.stringify(payload);
    contents.legacyFixtures[0].fileContents = JSON.stringify(vault, null, 2);
  });
  assert.match(stderr, /Incorrect password/);
});

test('check parses OpenSSH and rejects unequal check integers', () => {
  const stderr = corruptedCheck('fixtures/radicle-openssh.json', (contents) => {
    const identity = contents.fixtures[0].identity;
    const lines = identity.privateKeyFile.trimEnd().split('\n');
    const data = Buffer.from(lines.slice(1, -1).join(''), 'base64');
    let offset = 15;
    // cipher, KDF name, KDF options
    for (let field = 0; field < 3; field += 1) offset += 4 + data.readUInt32BE(offset);
    offset += 4; // key count
    offset += 4 + data.readUInt32BE(offset); // public key blob
    offset += 4; // private section length
    data[offset] ^= 1;
    const base64 = data.toString('base64');
    identity.privateKeyFile = lines[0] + '\n' + base64.match(/.{1,70}/g).join('\n') + '\n' + lines.at(-1) + '\n';
  });
  assert.match(stderr, /AssertionError/);
  assert.match(stderr, /parseOpenSSH/);
});

test('check rejects a changed replay request', () => {
  const stderr = corruptedCheck('naming-replay.json', (contents) => {
    contents.scenarios[0].io[0].params = ['0x1'];
  });
  assert.match(stderr, /Byte mismatch: naming-replay.json/);
});

// The replay runs in this process: it must not see or leave global state.
const replay = require('./naming-replay');

function referenceEthers() {
  return require('node:module').createRequire(path.join(REFERENCE, 'package.json'))('ethers').ethers;
}

function globalsSnapshot(ethers) {
  return {
    random: Math.random,
    date: Date,
    setTimeout,
    load: require('node:module')._load,
    getUrl: new ethers.FetchRequest('https://snapshot.invalid').getUrlFunc,
    env: { ETH_RPC: process.env.ETH_RPC, TEZOS_RPC: process.env.TEZOS_RPC },
  };
}

function definition(ethers, id) {
  return replay.scenarioDefinitions(ethers).find((scenario) => scenario.id === id);
}

test('replay ignores the ambient resolver environment', async () => {
  const ethers = referenceEthers();
  const FakeTimers = replay.loadFakeTimers(REFERENCE);
  const clean = await replay.runScenario(REFERENCE, ethers, FakeTimers, definition(ethers, 'quorum-agree'));
  process.env.ETH_RPC = 'https://ambient.rpc.example';
  process.env.TEZOS_RPC = 'https://ambient.tez.example';
  try {
    assert.deepEqual(await replay.runScenario(REFERENCE, ethers, FakeTimers, definition(ethers, 'quorum-agree')), clean);
    assert.equal(process.env.ETH_RPC, 'https://ambient.rpc.example');
    assert.equal(process.env.TEZOS_RPC, 'https://ambient.tez.example');
  } finally {
    delete process.env.ETH_RPC;
    delete process.env.TEZOS_RPC;
  }
});

test('replay leaves its input unchanged and repeats exactly', async () => {
  const ethers = referenceEthers();
  const FakeTimers = replay.loadFakeTimers(REFERENCE);
  const scenario = definition(ethers, 'ccip-slow-gateway-then-another-name');
  const before = structuredClone(scenario);
  const first = await replay.runScenario(REFERENCE, ethers, FakeTimers, scenario);
  assert.deepEqual(scenario, before);
  assert.deepEqual(await replay.runScenario(REFERENCE, ethers, FakeTimers, scenario), first);
});

test('replay restores every global, also when setup fails', async () => {
  const ethers = referenceEthers();
  const FakeTimers = replay.loadFakeTimers(REFERENCE);
  const before = globalsSnapshot(ethers);
  await replay.runScenario(REFERENCE, ethers, FakeTimers, definition(ethers, 'quorum-agree'));
  assert.deepEqual(globalsSnapshot(ethers), before);
  await assert.rejects(replay.runScenario(path.join(os.tmpdir(), 'no-such-checkout'), ethers, FakeTimers, definition(ethers, 'quorum-agree')), /ENOENT/);
  assert.deepEqual(globalsSnapshot(ethers), before);
});

test('replay patches the reference per scenario, and loudly', async () => {
  const ethers = referenceEthers();
  const FakeTimers = replay.loadFakeTimers(REFERENCE);
  const scenario = definition(ethers, 'deviation-ccip-urls');
  const patched = await replay.runScenario(REFERENCE, ethers, FakeTimers, scenario);
  assert.deepEqual(patched.patches.map((patch) => patch.id), ['ccip-urls']);
  // A patched module never outlives its scenario.
  const plain = await replay.runScenario(REFERENCE, ethers, FakeTimers, { ...scenario, deviation: undefined, patches: [] });
  assert.notDeepEqual(plain.steps, patched.steps);
  assert.deepEqual(await replay.runScenario(REFERENCE, ethers, FakeTimers, scenario), patched);
  await assert.rejects(replay.runScenario(REFERENCE, ethers, FakeTimers, { ...scenario, patches: ['no-such-patch'] }), /unknown patch no-such-patch/);
  // An edit whose text isn't there exactly once fails the run.
  replay.PATCHES.stale = () => ({ text: 'stale', source: { 'ens-resolver.js': { edits: [['no such text', '']], append: [] } } });
  try {
    await assert.rejects(replay.runScenario(REFERENCE, ethers, FakeTimers, { ...scenario, patches: ['stale'] }), /patch for ens-resolver\.js: 0 matches/);
  } finally {
    delete replay.PATCHES.stale;
  }
  // So does one for a module the resolver loads lazily, before any global
  // changes.
  const before = globalsSnapshot(ethers);
  replay.PATCHES.staleLazy = () => ({ text: 'stale', source: { 'ens/myotis-resolver.js': { edits: [['no such text', '']], append: [] } } });
  try {
    await assert.rejects(replay.runScenario(REFERENCE, ethers, FakeTimers, { ...definition(ethers, 'myotis-ccip'), patches: ['staleLazy'] }), /patch for ens\/myotis-resolver\.js: 0 matches/);
  } finally {
    delete replay.PATCHES.staleLazy;
  }
  assert.deepEqual(globalsSnapshot(ethers), before);
});

test('replay\'s request-size patch leaves verifier adapters\' CCIP alone', async () => {
  const ethers = referenceEthers();
  const FakeTimers = replay.loadFakeTimers(REFERENCE);
  // Myotis' own CCIP with a 3,000-byte callData over an 8 KiB frame: the
  // adapter's networking is main's, so the patch changes nothing.
  const coder = ethers.AbiCoder.defaultAbiCoder();
  const scenario = structuredClone(definition(ethers, 'myotis-ccip'));
  scenario.world.bounds = { messageBytes: 8192 };
  const UR = '0xeEeEEEeE14D718C2B47D9923Deab1335E144EeEe';
  scenario.world.myotis.calls.resolve = { revert: '0x556f1830' + coder.encode(
    ['address', 'string[]', 'bytes', 'bytes4', 'bytes'],
    [UR, ['https://gw.example/{sender}/{data}.json'], '0x' + 'ab'.repeat(3000), '0xdeadbeef', '0x09']).slice(2) };
  const plain = await replay.runScenario(REFERENCE, ethers, FakeTimers, scenario);
  const patched = await replay.runScenario(REFERENCE, ethers, FakeTimers, { ...scenario, deviation: 'request-size', patches: ['request-size'] });
  assert.ok(plain.io.some((item) => item.kind === 'gateway'), 'the adapter fetched its gateway');
  assert.deepEqual(patched.steps, plain.steps);
  assert.deepEqual(patched.io, plain.io);
});

test('core sizes substitute endpoint references only where results name endpoints', () => {
  const refOf = (text) => ({ 'a.rpc.example': 'https://a.rpc.example/x', 'https://t1.tez.example': 'https://t1.tez.example' })[text];
  const value = {
    type: 'ok',
    record: { ttl: { urls: ['https://t1.tez.example'] }, agreed: ['a.rpc.example'] },
    urls: ['a.rpc.example'],
    trust: { agreed: ['a.rpc.example', 'myotis-p2p'], dissented: [], queried: ['a.rpc.example'], prover: 'a.rpc.example', block: { hash: 'a.rpc.example' } },
    groups: [{ value: 'a.rpc.example', urls: ['https://t1.tez.example'] }],
  };
  const ref = { ref: 'https://a.rpc.example/x' };
  assert.deepEqual(replay.__toCore(value, refOf), {
    ...value,
    trust: { agreed: [ref, 'myotis-p2p'], dissented: [], queried: [ref], prover: ref, block: { hash: 'a.rpc.example' } },
    groups: [{ value: 'a.rpc.example', urls: [{ ref: 'https://t1.tez.example' }] }],
  });
  assert.equal(replay.__toCore('text', refOf), 'text');
});

test('replay\'s size patches refuse a host that two endpoint URLs share', async () => {
  const ethers = referenceEthers();
  const FakeTimers = replay.loadFakeTimers(REFERENCE);
  // Three URLs on a.rpc.example: a wave queries more than one, so the
  // host in its trust lists could name any of them.
  const scenario = structuredClone(definition(ethers, 'deviation-reply-size'));
  scenario.world.endpoints = ['x', 'y', 'z'].map((path) => `https://a.rpc.example/${path}`);
  await assert.rejects(replay.runScenario(REFERENCE, ethers, FakeTimers, scenario), /one host from several endpoint URLs/);
});

test('a host named like an Object property is declared only when the world lists it', async () => {
  const ethers = referenceEthers();
  const FakeTimers = replay.loadFakeTimers(REFERENCE);
  for (const host of ['constructor', '__proto__', 'unlisted.example']) {
    const scenario = structuredClone(definition(ethers, 'rpc-redirect-then-429'));
    scenario.world.hosts['a.rpc.example'].location = `https://${host}/`;
    await assert.rejects(replay.runScenario(REFERENCE, ethers, FakeTimers, scenario), new RegExp(`undeclared RPC endpoint ${host}`));
  }
  // Listed, it is declared and answers.
  const scenario = structuredClone(definition(ethers, 'rpc-redirect-then-429'));
  scenario.world.hosts['a.rpc.example'].location = 'https://constructor/';
  scenario.world.hosts.constructor = {};
  const result = await replay.runScenario(REFERENCE, ethers, FakeTimers, scenario);
  assert.ok(result.io.some((item) => item.host === 'constructor'));
});

test('replay\'s verified-failure-text patch refuses failures returned as a status', async () => {
  const ethers = referenceEthers();
  const FakeTimers = replay.loadFakeTimers(REFERENCE);
  // A NameNFT call through Myotis that comes back { status: 'error' }.
  const scenario = structuredClone(definition(ethers, 'myotis-wns-call-unavailable'));
  scenario.world.network = { ...scenario.world.network, verification: { order: ['myotis'], preferVerified: false } };
  Object.assign(scenario, { deviation: 'verified-failure-text', patches: ['verified-failure-text'] });
  await assert.rejects(replay.runScenario(REFERENCE, ethers, FakeTimers, scenario), /failure returned as a status/);
});

test('replay\'s memory-budgets patch refuses what it can\'t model', async () => {
  const ethers = referenceEthers();
  const FakeTimers = replay.loadFakeTimers(REFERENCE);
  const run = (sessionBytes) => {
    const scenario = structuredClone(definition(ethers, 'deviation-memory-budgets'));
    scenario.world.bounds = { sessionBytes };
    return replay.runScenario(REFERENCE, ethers, FakeTimers, scenario);
  };
  // The first probes' requests cross 100 bytes: the core charges a poll's
  // requests together, which the patch can't model.
  await assert.rejects(run(100), /a request crossed the budget/);
  // Nothing crosses a megabyte: no deviation to show.
  await assert.rejects(run(1 << 20), /finished under its budget/);
  // A redirect is a hop, not an exchange the core charges.
  const redirected = structuredClone(definition(ethers, 'deviation-memory-budgets'));
  redirected.world.hosts = { 'a.rpc.example': { statuses: [302], location: 'https://r.rpc.example/' }, 'r.rpc.example': {} };
  await assert.rejects(replay.runScenario(REFERENCE, ethers, FakeTimers, redirected), /no redirects or 429s/);
  // An empty name ends at once, with no answer to cross the budget.
  const empty = structuredClone(definition(ethers, 'deviation-memory-budgets'));
  empty.steps[0].call = { fn: 'resolveEnsContent', args: [''] };
  await assert.rejects(replay.runScenario(REFERENCE, ethers, FakeTimers, empty), /ended otherwise/);
  // A name is charged as the core keys it, normalized: a decomposed name
  // and its composed form record the same trace. At 3,000 bytes the first
  // block answer crosses; charged as written, the decomposed name's 800
  // bytes more would cross at the head answers instead.
  const named = (name) => {
    const scenario = structuredClone(definition(ethers, 'deviation-memory-budgets'));
    scenario.steps[0].call = { fn: 'resolveEnsContent', args: [name] };
    scenario.world.bounds = { sessionBytes: 3_000 };
    return replay.runScenario(REFERENCE, ethers, FakeTimers, scenario);
  };
  const decomposed = `${('e' + String.fromCharCode(0x301)).repeat(100)}.eth`;
  const trace = (vector) => [vector.steps.map((s) => s.results), vector.io.map((e) => [e.t, e.end, e.host, e.outcome])];
  assert.deepEqual(trace(await named(decomposed)), trace(await named(decomposed.normalize('NFC'))));
});

test('verified revert data is bytes, checked in constant stack', () => {
  const { revertData } = replay;
  assert.equal(revertData({ data: '0xABcd' }), '0xABcd');
  assert.equal(revertData({ info: { error: { data: '0x12' } } }), '0x12');
  for (const data of ['0x123', '0X12', '0xzz', ' 0x12', 12, undefined]) assert.equal(revertData({ data }), null);
  // V8's unoptimized regexp tier backtracks on the stack: a 2 MB revert
  // must still be recognized there.
  const { execFileSync } = require('node:child_process');
  const script = `const { revertData } = require(${JSON.stringify(require.resolve('./naming-replay.js'))});
    const data = '0x' + 'ab'.repeat(2_000_000);
    process.stdout.write(String(revertData({ data }) === data));`;
  assert.equal(execFileSync(process.execPath, ['--no-regexp-optimization', '-e', script], { encoding: 'utf8' }), 'true');
});

test('replay\'s overall-deadline patch refuses what it can\'t model', async () => {
  const ethers = referenceEthers();
  const FakeTimers = replay.loadFakeTimers(REFERENCE);
  const scenario = structuredClone(definition(ethers, 'deviation-overall-deadline'));
  scenario.steps.push({ after: 1000, call: scenario.steps[0].call });
  await assert.rejects(replay.runScenario(REFERENCE, ethers, FakeTimers, scenario), /one step with one call/);
});

test('replay\'s response-caps patch leaves verifier adapters\' CCIP alone', async () => {
  const ethers = referenceEthers();
  const FakeTimers = replay.loadFakeTimers(REFERENCE);
  // Myotis' own CCIP with a gateway answer over the lowered cap: the
  // adapter keeps its 4 MiB cap, so the patch changes nothing.
  const scenario = structuredClone(definition(ethers, 'myotis-ccip'));
  scenario.world.bounds = { answerBytes: 4096 };
  scenario.world.gateways['gw.example'].body = JSON.stringify({ data: '0xcafe', pad: 'x'.repeat(5000) });
  const plain = await replay.runScenario(REFERENCE, ethers, FakeTimers, scenario);
  const patched = await replay.runScenario(REFERENCE, ethers, FakeTimers, { ...scenario, deviation: 'response-caps', patches: ['response-caps'] });
  assert.deepEqual(patched.steps, plain.steps);
  assert.deepEqual(patched.io, plain.io);
});

test('replay fails loudly on unscripted I/O', async () => {
  const ethers = referenceEthers();
  const FakeTimers = replay.loadFakeTimers(REFERENCE);
  const unscriptedCall = structuredClone(definition(ethers, 'quorum-agree'));
  delete unscriptedCall.world.calls.resolve;
  await assert.rejects(replay.runScenario(REFERENCE, ethers, FakeTimers, unscriptedCall), /unscripted I\/O: resolve:contenthash call to/);
  const undeclaredGateway = structuredClone(definition(ethers, 'ccip-fast-gateway'));
  delete undeclaredGateway.world.gateways;
  await assert.rejects(replay.runScenario(REFERENCE, ethers, FakeTimers, undeclaredGateway), /undeclared gateway gw\.example/);
});

test('replay transport keeps ethers\' cancel and timeout semantics', async () => {
  const ethers = referenceEthers();
  const FakeTimers = replay.loadFakeTimers(REFERENCE);
  const probe = (options, hosts = {}) => replay.runScenario(REFERENCE, ethers, FakeTimers, {
    id: 'transport-probe',
    world: { endpoints: ['https://a.rpc.example'], hosts: { 'a.rpc.example': { delay: 10, ...hosts } } },
    steps: [{ call: { fn: '$fetch', args: ['https://a.rpc.example', options] } }],
  });
  const outcome = async (options, hosts) => {
    const run = await probe(options, hosts);
    const [result] = run.steps[0].results;
    return { thrown: result.thrown ?? null, settled: result.settled, io: run.io[0] };
  };
  // A cancel at the reply's own instant wins, as checkSignal() does natively.
  const sameInstant = await outcome({ cancelAt: 10 });
  assert.match(sameInstant.thrown, /cancelled/);
  assert.equal(sameInstant.io.outcome, 'answered');
  assert.equal(sameInstant.io.rejected.code, 'CANCELLED');
  // The inactivity timeout, either side of a 10 ms reply.
  assert.match((await outcome({ timeout: 9 })).thrown, /request timeout/);
  // Zero turns the timer off.
  assert.equal((await outcome({ timeout: 0 })).thrown, null);
  const inTime = await outcome({ timeout: 11 });
  assert.equal(inTime.thrown, null);
  assert.equal(inTime.io.rejected, undefined);
  // A hang rejects at ethers' default 300 s and the exchange stays open.
  const hang = await outcome({}, { hang: true });
  assert.match(hang.thrown, /request timeout/);
  assert.equal(hang.settled, 300_000);
  assert.equal(hang.io.outcome, 'open');
});

test('replay attributes every verifier raw call to its operation', async () => {
  const vectors = JSON.parse(fs.readFileSync(path.join(SOURCE, 'naming-replay.json'), 'utf8'));
  const attributed = (scenario) => {
    const ops = new Map(scenario.io.filter((e) => e.kind === 'verified-op').map((e) => [e.id, e]));
    for (const entry of scenario.io) {
      if (entry.kind !== 'verified' && entry.within === undefined) continue;
      const op = ops.get(entry.within);
      assert.ok(op, `${scenario.id}: exchange ${entry.id} has no operation`);
      assert.ok(entry.t >= op.t && (op.end === null || entry.t <= op.end), `${scenario.id}: exchange ${entry.id} outside operation ${op.id}`);
      if (entry.kind === 'verified') assert.equal(entry.host, op.host, `${scenario.id}: exchange ${entry.id} attributed to another verifier`);
    }
  };
  for (const scenario of vectors.scenarios) attributed(scenario);
  // Two operations at once, each owning its raw call: Colibri's, as the
  // pinned reference runs them. Main's #1076 keeps names off Colibri, so
  // the recorded scenario asks it nothing.
  const ethers = referenceEthers();
  const plain = { ...definition(ethers, 'colibri-concurrent'), patches: [] };
  const concurrent = await replay.runScenario(REFERENCE, ethers, replay.loadFakeTimers(REFERENCE), plain);
  attributed(concurrent);
  const owners = concurrent.io.filter((e) => e.kind === 'verified').map((e) => e.within);
  assert.equal(new Set(owners).size, 2, 'each concurrent operation owns its raw call');
});

// Main's #1076: no recorded scenario asks Colibri for a name, and each the
// reference patch changes records it, with the pinned reference's results.
test('naming replay asks Colibri nothing, and records main\'s #1076 where it applies', () => {
  const vectors = JSON.parse(fs.readFileSync(path.join(SOURCE, 'naming-replay.json'), 'utf8'));
  for (const scenario of vectors.scenarios) {
    assert.ok(!scenario.io.some((e) => e.host === 'colibri'), `${scenario.id} asks Colibri`);
    for (const result of scenario.steps.flatMap((step) => step.results)) {
      assert.notEqual(result.value?.trust?.method, 'colibri', `${scenario.id}: a Colibri label`);
    }
  }
  const patched = vectors.scenarios.filter((s) => (s.patches ?? []).some((p) => p.id === 'no-colibri-names'));
  assert.deepEqual(patched.map((s) => s.id).sort(), [...replay.NO_COLIBRI_NAMES_SCENARIOS].sort());
  for (const scenario of patched) {
    assert.ok(Array.isArray(scenario.unpatched), `${scenario.id}: no unpatched results`);
  }
  // The ports of main's tests: the pinned reference took Colibri's forgery.
  for (const scenario of patched.filter((s) => s.id.startsWith('no-colibri-names-'))) {
    assert.match(JSON.stringify(scenario.unpatched), /"method":"colibri"/, `${scenario.id}: the pinned reference didn't use Colibri`);
  }
});

// The chain replay runs in this process too.
const chainReplay = require('./chain-replay');
const TEST_KEY = '0x1ab42cc412b618bdea3a599e3c9bae199ebf030895b039e9db1e30dafb12b727';

function chainDefinition(id) {
  return chainReplay.scenarioDefinitions(referenceEthers(), TEST_KEY).find((scenario) => scenario.id === id);
}

function chainGlobals() {
  return { fetch: globalThis.fetch, date: Date, setTimeout, load: require('node:module')._load };
}

test('chain replay leaves its input unchanged and repeats exactly', async () => {
  const FakeTimers = chainReplay.loadFakeTimers(REFERENCE);
  for (const id of ['router-colibri-cooldown-escalation', 'ant-direct-first-scan']) {
    const scenario = chainDefinition(id);
    const before = structuredClone(scenario);
    const first = await chainReplay.runScenario(REFERENCE, FakeTimers, scenario);
    assert.deepEqual(scenario, before);
    assert.deepEqual(await chainReplay.runScenario(REFERENCE, FakeTimers, scenario), first);
  }
});

test('chain replay restores every global, also when setup fails', async () => {
  const FakeTimers = chainReplay.loadFakeTimers(REFERENCE);
  const before = chainGlobals();
  await chainReplay.runScenario(REFERENCE, FakeTimers, chainDefinition('router-quorum-settles-at-m'));
  assert.deepEqual(chainGlobals(), before);
  await assert.rejects(chainReplay.runScenario(path.join(os.tmpdir(), 'no-such-checkout'), FakeTimers, chainDefinition('router-quorum-settles-at-m')), /ENOENT/);
  assert.deepEqual(chainGlobals(), before);
  // No router module survives its scenario.
  assert.ok(!Object.keys(require.cache).some((key) => key.includes(`${path.sep}src${path.sep}main${path.sep}networks${path.sep}`)));
});

test('chain replay fails loudly on unscripted I/O', async () => {
  const FakeTimers = chainReplay.loadFakeTimers(REFERENCE);
  const undeclared = structuredClone(chainDefinition('router-quorum-settles-at-m'));
  delete undeclared.world.rpc['https://c.example'];
  await assert.rejects(chainReplay.runScenario(REFERENCE, FakeTimers, undeclared), /undeclared RPC endpoint https:\/\/c\.example/);
  const myotis = structuredClone(chainDefinition('router-myotis-balance'));
  delete myotis.world.myotis[100].ops.account;
  await assert.rejects(chainReplay.runScenario(REFERENCE, FakeTimers, myotis), /unscripted Myotis account on chain 100/);
  const colibri = structuredClone(chainDefinition('router-colibri-deadline'));
  delete colibri.world.colibri;
  await assert.rejects(chainReplay.runScenario(REFERENCE, FakeTimers, colibri), /unscripted Colibri eth_getBalance/);
});

test('chain replay attributes every request to its call', () => {
  const vectors = JSON.parse(fs.readFileSync(path.join(SOURCE, 'chain-replay.json'), 'utf8'));
  const ids = new Set();
  for (const scenario of vectors.scenarios) {
    assert.ok(!ids.has(scenario.id), `${scenario.id} twice`);
    ids.add(scenario.id);
    for (const entry of scenario.io) {
      if (entry.kind === 'event') continue;
      assert.equal(typeof entry.call, 'number', `${scenario.id}: ${entry.kind} ${entry.id} has no call`);
      const calls = scenario.steps[entry.step].calls;
      assert.ok(entry.call < calls.length && entry.t >= calls[entry.call].started, `${scenario.id}: ${entry.id} before its call`);
      if (entry.kind === 'rpc') assert.match(entry.body, /^\{"jsonrpc":"2\.0","id":0,"method":"/);
    }
  }
  // No key in the file is an encoding: values are text.
  const keys = (value) => (Array.isArray(value) ? value.flatMap(keys) : value && typeof value === 'object'
    ? Object.entries(value).flatMap(([key, item]) => [key, ...keys(item)]) : []);
  assert.deepEqual(keys(vectors).filter((key) => key.startsWith('$')), []);
});

test('chain replay records values as JSON text, apart from its encodings', () => {
  const { jsonText, jsonField, entriesOf, textField, recordError } = chainReplay;
  // A missing value and values that look like the old tags stay apart.
  assert.deepEqual(jsonField('result', undefined), { result_undefined: true });
  assert.deepEqual(jsonField('result', { $undefined: true }), { result_json: '{"$undefined":true}' });
  assert.deepEqual(jsonField('result', { $repeat: { head: '', unit: 'x', count: 2, tail: '' } }), { result_json: '{"$repeat":{"head":"","unit":"x","count":2,"tail":""}}' });
  assert.deepEqual(entriesOf({ result: undefined, source: 'quorum' }), [{ key: 'result', undefined: true }, { key: 'source', json: '"quorum"' }]);
  // Every value JSON.parse makes survives its text.
  for (const text of ['-0', '1e400', '-1e400', '{"__proto__":1,"b":[null,true,"x"]}']) assert.equal(jsonText(JSON.parse(text)), text);
  assert.ok(Object.is(JSON.parse(jsonText(-0)), -0));
  const lone = String.fromCharCode(0xd800);
  assert.equal(jsonText(lone), `"${String.fromCharCode(92)}ud800"`);
  assert.equal(JSON.parse(jsonText(lone)), lone);
  const deep = `${'['.repeat(600)}${']'.repeat(600)}`;
  assert.equal(jsonText(JSON.parse(deep)), deep);
  // What no record could keep fails the generation.
  assert.throws(() => jsonText({ a: undefined }), /nested undefined/);
  assert.throws(() => jsonText([undefined]), /nested undefined/);
  assert.throws(() => jsonText(Number.NaN), /NaN/);
  assert.throws(() => jsonText(() => 1), /function/);
  // A large text takes its field's repeat form, verified.
  const body = `{"result":"0x${'0'.repeat(128)}${'61'.repeat(40_000)}00"}`;
  const { body_repeat: repeat } = textField('body', body);
  assert.equal(repeat.head + repeat.unit.repeat(repeat.count) + repeat.tail, body);
  assert.equal(repeat.length, body.length);
  assert.deepEqual(textField('body', 'short'), { body: 'short' });
  assert.throws(() => textField('body', Array.from({ length: 70_000 }, (_, i) => String.fromCharCode(33 + ((i * 7919) % 90))).join('')), /no repeat form/);
  // A thrown error keeps its class, name, message and own properties in order.
  const error = Object.assign(new Error('execution reverted'), { code: 3, data: undefined });
  assert.deepEqual(recordError(error), {
    class: 'Error', name: 'Error', message_json: '"execution reverted"',
    props: [{ key: 'code', json: '3' }, { key: 'data', undefined: true }],
  });
});

test('chain replay keeps the router\'s values as data, literal tags included', async () => {
  const FakeTimers = chainReplay.loadFakeTimers(REFERENCE);
  const resultOf = (run, step) => run.steps[step].results[0].value.find((entry) => entry.key === 'result');
  const repeat = await chainReplay.runScenario(REFERENCE, FakeTimers, chainDefinition('boundary-result-literal-repeat-tag'));
  assert.deepEqual(resultOf(repeat, 0), { key: 'result', json: '{"$repeat":{"head":"","unit":"x","count":2,"tail":""}}' });
  const undef = await chainReplay.runScenario(REFERENCE, FakeTimers, chainDefinition('boundary-result-literal-undefined-tag'));
  assert.deepEqual(resultOf(undef, 0), { key: 'result', json: '{"$undefined":true}' });
  assert.deepEqual(undef.steps[1].results[0].thrown.props.find((entry) => entry.key === 'data'), { key: 'data', json: '{"$undefined":true}' });
  const empty = await chainReplay.runScenario(REFERENCE, FakeTimers, chainDefinition('boundary-result-empty-body'));
  assert.deepEqual(resultOf(empty, 0), { key: 'result', undefined: true });
  assert.deepEqual(resultOf(empty, 1), { key: 'result', json: 'null' });
});

test('chain replay fails when a fixture drifts from its source test\'s settle time', async () => {
  const FakeTimers = chainReplay.loadFakeTimers(REFERENCE);
  // chain-data-router.test.js:1842 answers the full range at once; a 10 ms
  // reply moves the settle time off the test's 5,000 ms.
  const drifted = structuredClone(chainDefinition('truncation-direct-check-one-attempt'));
  for (const plan of Object.values(drifted.world.rpc)) plan.rules[0].then.delay = 10;
  await assert.rejects(chainReplay.runScenario(REFERENCE, FakeTimers, drifted), /settled after 5010 ms, not 5000/);
});

test('check rejects a changed dweb outcome', () => {
  const stderr = corruptedCheck('dweb.json', (contents) => {
    const entry = contents.requests.find((item) => item.id === 'bzz-headers-allowlist');
    entry.js.fetch.headers.push(['cookie', 'a=1']);
  });
  assert.match(stderr, /Byte mismatch: dweb.json/);
});

test('check rejects a changed dweb validation expectation', () => {
  const stderr = corruptedCheck('dweb.json', (contents) => {
    const entry = contents.validation.find((item) => item.id === 'path-bzz-dot-dot');
    entry.expect = 'valid';
  });
  assert.match(stderr, /Byte mismatch: dweb.json/);
});

test('check rejects a changed verify plan', () => {
  const stderr = corruptedCheck('dweb-verify-plans.json', (contents) => {
    const entry = contents.requests.find((item) => item.id === 'bzz-hash-verify');
    entry.plan.verify.trust.content = 'node_asserted';
  });
  assert.match(stderr, /Byte mismatch: dweb-verify-plans.json/);
});

test('check rejects a changed verify validation expectation', () => {
  const stderr = corruptedCheck('dweb-verify-plans.json', (contents) => {
    const entry = contents.validation.find((item) => item.id === 'root-swarm-63');
    entry.expect = 'valid';
  });
  assert.match(stderr, /Byte mismatch: dweb-verify-plans.json/);
});

test('check rejects a changed stream expectation', () => {
  const stderr = corruptedCheck('streams.json', (contents) => {
    const entry = contents.sender.find((item) => item.id === 'abort-purges-queued-data');
    entry.steps.find((step) => step.write)?.write.unshift(['data', 41, 1000, 50000]);
  });
  assert.match(stderr, /Byte mismatch: streams.json/);
});

test('check rejects a changed secrets-file transition', () => {
  const stderr = corruptedCheck('secrets.json', (contents) => {
    const entry = contents.transitions.find((item) => item.id === 'begin-fifth-refused');
    entry.refused = 'named';
  });
  assert.match(stderr, /Byte mismatch: secrets.json/);
});

test('check rejects a changed secrets-file ciphertext', () => {
  const stderr = corruptedCheck('secrets.json', (contents) => {
    const entry = contents.files.find((item) => item.id === 'enrolled');
    entry.text = entry.text.replace('"ciphertext": "', '"ciphertext": "A');
  });
  assert.match(stderr, /Byte mismatch: secrets.json/);
});

test('check rejects a changed key-store answer', () => {
  const stderr = corruptedCheck('keystore.json', (contents) => {
    const entry = contents.answers.find((item) => item.id === 'open-sealed-for-another-item');
    entry.outcome = { key: entry.sealed.wrap };
  });
  assert.match(stderr, /Byte mismatch: keystore.json/);
});

test('check rejects a changed key-store seal', () => {
  const stderr = corruptedCheck('keystore.json', (contents) => {
    const entry = contents.helper.find((item) => item.id === 'create');
    entry.line = entry.line.replace('"key":"', '"key":"A');
  });
  assert.match(stderr, /Byte mismatch: keystore.json/);
});

test('check rejects a changed move outcome', () => {
  const stderr = corruptedCheck('layout.json', (contents) => {
    const entry = contents.rollback.find((item) => item.id === 'ant-data-copied-dir-dir-missing');
    entry.steps = ['rename_back'];
  });
  assert.match(stderr, /Byte mismatch: layout.json/);
});

test('check rejects a changed backup copy outcome', () => {
  const stderr = corruptedCheck('wallet-copy.json', (contents) => {
    contents.read.find((row) => row.outcome.unreadable === 'mismatch').outcome.unreadable = 'form';
  });
  assert.match(stderr, /Byte mismatch: wallet-copy.json/);
});

test('check rejects a changed replacement fee', () => {
  const stderr = corruptedCheck('sends.json', (contents) => {
    contents.fees.offers[0].offer.maxFeePerGas = '109';
  });
  assert.match(stderr, /Byte mismatch: sends.json/);
});

// RFC 9180's own test vectors, as data: hpke.js's composition of
// node:crypto's primitives must give every intermediate value and the
// ciphertext. Appendix A.1.1 is the printed base-mode vector of
// DHKEM(X25519, HKDF-SHA256), HKDF-SHA256, AES-128-GCM; the second is the
// base-mode entry (mode 0, kem_id 32, kdf_id 1, aead_id 2) of the suite the
// key store uses, AES-256-GCM, from the JSON file Appendix A cites as
// [TestVectors] (cfrg/draft-irtf-cfrg-hpke at commit
// 5f503c564da00b0687b3de75f1dfbdfc4079ad31, test-vectors.json), which the
// RFC prints only for its other suites. Each with its first two
// encryptions (sequence numbers 0 and 1).
const RFC9180_VECTORS = [
  {
    source: 'RFC 9180, Appendix A.1.1 (Base Setup Information) and A.1.1.1 (Encryptions)',
    aead: 'aes-128-gcm', kem_id: 32, kdf_id: 1, aead_id: 1,
    info: '4f6465206f6e2061204772656369616e2055726e',
    ikmE: '7268600d403fce431561aef583ee1613527cff655c1343f29812e66706df3234',
    pkEm: '37fda3567bdbd628e88668c3c8d7e97d1d1253b6d4ea6d44c150f741f1bf4431',
    skEm: '52c4a758a802cd8b936eceea314432798d5baf2d7e9235dc084ab1b9cfa2f736',
    ikmR: '6db9df30aa07dd42ee5e8181afdb977e538f5e1fec8a06223f33f7013e525037',
    pkRm: '3948cfe0ad1ddb695d780e59077195da6c56506b027329794ab02bca80815c4d',
    skRm: '4612c550263fc8ad58375df3f557aac531d26850903e55a9f23f21d8534e8ac8',
    enc: '37fda3567bdbd628e88668c3c8d7e97d1d1253b6d4ea6d44c150f741f1bf4431',
    shared_secret: 'fe0e18c9f024ce43799ae393c7e8fe8fce9d218875e8227b0187c04e7d2ea1fc',
    key_schedule_context: '00725611c9d98c07c03f60095cd32d400d8347d45ed67097bbad50fc56da742d07cb6cffde367bb0565ba28bb02c90744a20f5ef37f30523526106f637abb05449',
    secret: '12fff91991e93b48de37e7daddb52981084bd8aa64289c3788471d9a9712f397',
    key: '4531685d41d65f03dc48f6b8302c05b0',
    base_nonce: '56d890e5accaaf011cff4b7d',
    exporter_secret: '45ff1c2e220db587171952c0592d5f5ebe103f1561a2614e38f2ffd47e99e3f8',
    encryptions: [
      { seq: 0, pt: '4265617574792069732074727574682c20747275746820626561757479', aad: '436f756e742d30', nonce: '56d890e5accaaf011cff4b7d',
        ct: 'f938558b5d72f1a23810b4be2ab4f84331acc02fc97babc53a52ae8218a355a96d8770ac83d07bea87e13c512a' },
      { seq: 1, pt: '4265617574792069732074727574682c20747275746820626561757479', aad: '436f756e742d31', nonce: '56d890e5accaaf011cff4b7c',
        ct: 'af2d7e9ac9ae7e270f46ba1f975be53c09f8d875bdc8535458c2494e8a6eab251c03d0c22a56b8ca42c2063b84' },
    ],
  },
  {
    source: 'RFC 9180, Appendix A, [TestVectors]: test-vectors.json at 5f503c564da00b0687b3de75f1dfbdfc4079ad31, mode 0, kem_id 32, kdf_id 1, aead_id 2',
    aead: 'aes-256-gcm', kem_id: 32, kdf_id: 1, aead_id: 2,
    info: '4f6465206f6e2061204772656369616e2055726e',
    ikmE: '2cd7c601cefb3d42a62b04b7a9041494c06c7843818e0ce28a8f704ae7ab20f9',
    pkEm: '6c93e09869df3402d7bf231bf540fadd35cd56be14f97178f0954db94b7fc256',
    skEm: '179d4b53b6365c45b600c4163b61d95cbc2f4d9e36f1695558dce265ab8bab11',
    ikmR: 'dac33b0e9db1b59dbbea58d59a14e7b5896e9bdf98fad6891e99d1686492b9ee',
    pkRm: '430f4b9859665145a6b1ba274024487bd66f03a2dd577d7753c68d7d7d00c00c',
    skRm: '497b4502664cfea5d5af0b39934dac72242a74f8480451e1aee7d6a53320333d',
    enc: '6c93e09869df3402d7bf231bf540fadd35cd56be14f97178f0954db94b7fc256',
    shared_secret: '3101c54c3a4f87439eaac080699ed9bbcc726ffe44e860c0424ccb7e3e2ead7b',
    key_schedule_context: '004ce5472ecdd5093ba0aecb8f871ff13f1fbc90ee76f0e18ace1a1b7e565bafa306f6ef962c9ee7cea40407b5d60f0f26990472faae3ac44c78366f1cac1ecde1',
    secret: '2058ac9b02c1f52c1aaf08bedbec9198219751a94ef67b7d5f0c8b6e2b54ebfb',
    key: 'f50b0609186798729ed0564b36ef2ef8044f1f9d05636874d1f46c819c7a669f',
    base_nonce: '151d9929e2449747889bc923',
    exporter_secret: '86017151bbff6a1940e8abae2ac9e0e7032e33df1eaaecc02ca6259b130d62df',
    encryptions: [
      { seq: 0, pt: '4265617574792069732074727574682c20747275746820626561757479', aad: '436f756e742d30', nonce: '151d9929e2449747889bc923',
        ct: 'e5d84cd531cfb583096e7cfa9641bd3079cf3a91cda813c52deb5f512be9931980a41de125a925cdad859d5b7a' },
      { seq: 1, pt: '4265617574792069732074727574682c20747275746820626561757479', aad: '436f756e742d31', nonce: '151d9929e2449747889bc922',
        ct: '2c43aff25343fdbff864506f0818b9d87df84ea01b1a2144d23b4d40c26bf655fdf197fe40297a8aebeed5cc2d' },
    ],
  },
];

test('hpke.js gives RFC 9180\'s own test vectors', () => {
  const hpke = require('./hpke');
  const hex = (text) => Buffer.from(text, 'hex');
  for (const v of RFC9180_VECTORS) {
    assert.deepEqual([v.kem_id, v.kdf_id, v.aead_id], [hpke.KEM_ID, hpke.KDF_ID, hpke.AEADS[v.aead].id], v.source);
    for (const e of v.encryptions) {
      const t = hpke.trace({ aead: v.aead, ikmR: hex(v.ikmR), ikmE: hex(v.ikmE), info: hex(v.info), aad: hex(e.aad), pt: hex(e.pt), seq: e.seq });
      const got = {
        skRm: t.skR, pkRm: t.pkR, skEm: t.skE, pkEm: t.pkE, enc: t.enc, shared_secret: t.sharedSecret,
        key_schedule_context: t.keyScheduleContext, secret: t.secret, key: t.key, base_nonce: t.baseNonce,
        exporter_secret: t.exporterSecret,
      };
      for (const [name, value] of Object.entries(got)) assert.equal(value.toString('hex'), v[name], `${v.source}: ${name}`);
      assert.equal(t.nonce.toString('hex'), e.nonce, `${v.source}: nonce ${e.seq}`);
      assert.equal(t.ct.toString('hex'), e.ct, `${v.source}: ct ${e.seq}`);
    }
    // Single-shot, as the key store seals and opens: sequence number 0.
    const [first] = v.encryptions;
    const sealed = hpke.sealBase({ aead: v.aead, pkR: hex(v.pkRm), ikmE: hex(v.ikmE), info: hex(v.info), aad: hex(first.aad), pt: hex(first.pt) });
    assert.equal(sealed.enc.toString('hex'), v.enc, v.source);
    assert.equal(sealed.ct.toString('hex'), first.ct, v.source);
    const opened = hpke.openBase({ aead: v.aead, enc: hex(v.enc), skR: hex(v.skRm), info: hex(v.info), aad: hex(first.aad), ct: hex(first.ct) });
    assert.equal(opened.toString('hex'), first.pt, v.source);
    // One changed byte of the ciphertext, or another aad, doesn't open.
    const damaged = hex(first.ct);
    damaged[0] ^= 1;
    assert.throws(() => hpke.openBase({ aead: v.aead, enc: hex(v.enc), skR: hex(v.skRm), info: hex(v.info), aad: hex(first.aad), ct: damaged }), v.source);
    assert.throws(() => hpke.openBase({ aead: v.aead, enc: hex(v.enc), skR: hex(v.skRm), info: hex(v.info), aad: hex(v.encryptions[1].aad), ct: hex(first.ct) }), v.source);
  }
});

test('check rejects a changed composed read', () => {
  const stderr = corruptedCheck('radicle-reads.json', (contents) => {
    const entry = contents.cases.find((item) => item.id === 'remotes-index-branches');
    entry.main.body = entry.main.body.replace('"0":', '"00":');
  });
  assert.match(stderr, /Byte mismatch: radicle-reads.json/);
});

test('check rejects a changed blob range', () => {
  const stderr = corruptedCheck('radicle-blob.json', (contents) => {
    const entry = contents.cases.find((item) => item.id === 'README.md GET bytes=-10');
    entry.expect.head.range.start -= 1;
  });
  assert.match(stderr, /Byte mismatch: radicle-blob.json/);
});

test('check rejects a changed progress envelope', () => {
  const stderr = corruptedCheck('radicle-network.json', (contents) => {
    const entry = contents.queue.find((item) => item.id === 'eight-failures-then-a-summary');
    entry.written[8] = entry.written[8].replace('"count\\":12', '"count\\":13');
  });
  assert.match(stderr, /Byte mismatch: radicle-network.json/);
});

test('check rejects a changed stats result', () => {
  const stderr = corruptedCheck('radicle-stats.json', (contents) => {
    const entry = contents.cases.find((item) => item.id === 'nat64-past-its-bounds');
    entry.result_text = entry.result_text.replace('"over_limit"]', '"over_limit","over_limit"]');
  });
  assert.match(stderr, /Byte mismatch: radicle-stats.json/);
});

test('check rejects a changed import answer', () => {
  const stderr = corruptedCheck('radicle-import.json', (contents) => {
    const entry = contents.imports.find((item) => item.id === 'error-outcome-unknown');
    entry.expect.error.message = 'the import timed out';
  });
  assert.match(stderr, /Byte mismatch: radicle-import.json/);
});

test('check takes the Radicle vectors from their own reference, at its pinned commit', () => {
  // The shared reference is at another commit: refused before anything is built.
  const result = spawnSync(process.execPath, checkArgs(path.join(SOURCE, 'generator/generate.js'), { radicle: REFERENCE }),
    { encoding: 'utf8', timeout: CHECK_TIMEOUT });
  assert.equal(result.status, 1, result.stdout + result.stderr);
  assert.match(result.stderr, /Use the pinned Radicle reference commit/);
  // And each Radicle file records it.
  const radicle = (name) => JSON.parse(fs.readFileSync(path.join(SOURCE, name), 'utf8')).meta.freedomBrowserCommit;
  const commit = spawnSync('git', ['rev-parse', 'HEAD'], { cwd: RADICLE_REFERENCE, encoding: 'utf8' }).stdout.trim();
  for (const name of ['radicle-reads.json', 'radicle-blob.json', 'radicle-network.json', 'radicle-stats.json', 'radicle-import.json']) {
    assert.equal(radicle(name), commit, name);
  }
  const stderr = corruptedCheck('radicle-network.json', (contents) => {
    contents.meta.freedomBrowserCommit = 'fb540328162839e68150fe2c5e517edb86734d1c';
  });
  assert.match(stderr, /Byte mismatch: radicle-network.json/);
});

test('check rejects a changed approvals decision', () => {
  const stderr = corruptedCheck('approvals.json', (contents) => {
    const pair = contents.pairs.find((item) => item.a === 'sign-typed-data/text' && item.b === 'sign-typed-data/text-spacing');
    pair.core = 'apart';
  });
  assert.match(stderr, /Byte mismatch: approvals.json/);
});

test('check rejects a changed Ethereum dispatcher answer', () => {
  const stderr = corruptedCheck('eip1193.json', (contents) => {
    const scenario = contents.scenarios.find((item) => item.id === 'send-approved');
    scenario.requests[0].effects.find((item) => item.effect === 'send.sign').args.tx.gasLimit = '50000';
  });
  assert.match(stderr, /Byte mismatch: eip1193.json/);
});

test('check rejects a changed journal parse', () => {
  const stderr = corruptedCheck('journal.json', (contents) => {
    contents.parse.find((item) => item.name === 'whole-last-record-without-newline').unterminated = false;
  });
  assert.match(stderr, /Byte mismatch: journal.json/);
});

test('check rejects a changed journal run', () => {
  const stderr = corruptedCheck('journal.json', (contents) => {
    contents.journal.find((item) => item.name === 'torn-tail').steps[0].size += 1;
  });
  assert.match(stderr, /Byte mismatch: journal.json/);
});

test('check takes the approvals vectors from their own reference, at its pinned commit', () => {
  // The shared reference is at another commit: refused before anything is built.
  const result = spawnSync(process.execPath, checkArgs(path.join(SOURCE, 'generator/generate.js'), { approvals: REFERENCE }),
    { encoding: 'utf8', timeout: CHECK_TIMEOUT });
  assert.equal(result.status, 1, result.stdout + result.stderr);
  assert.match(result.stderr, /Use the pinned approvals reference commit/);
  // And the file records it.
  const commit = spawnSync('git', ['rev-parse', 'HEAD'], { cwd: APPROVALS_REFERENCE, encoding: 'utf8' }).stdout.trim();
  assert.equal(JSON.parse(fs.readFileSync(path.join(SOURCE, 'approvals.json'), 'utf8')).meta.freedomBrowserCommit, commit);
});

test('check rejects a changed vault-meta text', () => {
  const stderr = corruptedCheck('stores.json', (contents) => {
    const run = contents.vault_meta.runs.find((item) => item.id === 'remove');
    const step = run.steps.find((item) => item.op === 'deleteDerivedWallet' && item.args[0] === 2);
    step.text = step.text.replace('"activeWalletIndex": 0', '"activeWalletIndex": 2');
  });
  assert.match(stderr, /Byte mismatch: stores.json/);
});

test('check rejects a changed pending Safe transactions answer', () => {
  const stderr = corruptedCheck('stores.json', (contents) => {
    const run = contents.safe_pending.runs.find((item) => item.id === 'large-indices');
    const step = run.steps.find((item) => item.op === 'list');
    step.result = [...step.result].sort((a, b) => a - b);
  });
  assert.match(stderr, /Byte mismatch: stores.json/);
});

test('check takes the stores vectors from their own reference, at its pinned commit', () => {
  // The shared reference is at another commit: refused before anything is built.
  const result = spawnSync(process.execPath, checkArgs(path.join(SOURCE, 'generator/generate.js'), { stores: REFERENCE }),
    { encoding: 'utf8', timeout: CHECK_TIMEOUT });
  assert.equal(result.status, 1, result.stdout + result.stderr);
  assert.match(result.stderr, /Use the pinned stores reference commit/);
  // And the file records it.
  const commit = spawnSync('git', ['rev-parse', 'HEAD'], { cwd: STORES_REFERENCE, encoding: 'utf8' }).stdout.trim();
  assert.equal(JSON.parse(fs.readFileSync(path.join(SOURCE, 'stores.json'), 'utf8')).meta.freedomBrowserCommit, commit);
});

test('check rejects a changed SQLite schema row', () => {
  const stderr = corruptedCheck('sqlite.json', (contents) => {
    const row = contents.databases[0].sqlite_master.find((item) => item.name === 'idx_payments_kind');
    row.rootpage += 1;
  });
  assert.match(stderr, /Byte mismatch: sqlite.json/);
});

test('check rejects a changed seal verdict and a changed decoded password', () => {
  for (const corrupt of [
    // A null-digest seal opened beside a keystore (design 0013's T4).
    (contents) => {
      const record = contents.records.find((item) => item.id === 'sealed-none');
      record.unseal.ascii.linux = { password: record.unseal.none.linux.password };
    },
    // A line the reference keeps raw, decoded.
    (contents) => {
      const item = contents.config_password.cases.find((c) => c.text.includes('password: !!str tagged'));
      item.decoded = { kind: 'value', value: 'tagged' };
    },
  ]) {
    const stderr = corruptedCheck('bee-seal.json', corrupt);
    assert.match(stderr, /Byte mismatch: bee-seal.json/);
  }
});

test('check rejects a changed Colibri step text', () => {
  const stderr = corruptedCheck('colibri.json', (contents) => {
    const step = contents.cases.find((item) => item.id === '1-balance').trace.findLast((event) => event.op === 'step');
    step.status = step.status.replace('"result": "0x', '"result": "0x0');
  });
  assert.match(stderr, /Byte mismatch: colibri.json/);
});

test('check rejects a changed Colibri adapter outcome and a changed design refusal', () => {
  for (const corrupt of [
    (contents) => { contents.cases.find((item) => item.id === '1-f9-cut-message').outcomes[0].error.code = 4900 + 1; },
    (contents) => { contents.cases.find((item) => item.id === '1-unbound-balance-safe').design.refused = 'Colibri cannot prove eth_getBalance at block "latest"'; },
  ]) {
    assert.match(corruptedCheck('colibri.json', corrupt), /Byte mismatch: colibri.json/);
  }
});

test('check rejects a damaged Colibri capture body', () => {
  const stderr = damagedCheck((copy) => {
    const sessions = JSON.parse(fs.readFileSync(path.join(copy, 'fixtures/colibri/sessions.json'), 'utf8'));
    const sha = sessions.sessions['1-zk'].exchanges[0].response.sha256;
    const file = path.join(copy, 'fixtures/colibri/bodies', `${sha}.bin`);
    const bytes = fs.readFileSync(file);
    bytes[bytes.length - 1] ^= 1;
    fs.writeFileSync(file, bytes);
  });
  assert.match(stderr, /Fixture body [0-9a-f]{64} is damaged/);
});

test('check rejects a Colibri capture no case reads', () => {
  const stderr = corruptedCheck('fixtures/colibri/sessions.json', (contents) => {
    const [first] = contents.sessions['100-std'].exchanges;
    contents.sessions['100-std'].exchanges.push({ ...first, url: `${first.url}/unread` });
  });
  assert.match(stderr, /Session 100-std holds a capture no case reads/);
});

test('check rejects a Colibri request outside the fetch contract, and a variant no case reaches', () => {
  const contract = (edit) => damagedCheck((copy) => {
    const file = path.join(copy, 'generator/colibri-contract.js');
    fs.writeFileSync(file, edit(fs.readFileSync(file, 'utf8')));
  });
  assert.match(contract((source) => source.replace("'tx_cache?max_blocks=256'", "'tx_cache?max_blocks=255'")),
    /matches no variant its operation allows/);
  assert.match(contract((source) => source.replace("'checkpoint_proof', 'checkpoint_root',", "'checkpoint_proof', 'checkpoint_root', 'tx_pending',")),
    /No case reaches the fetch-contract variant tx_pending/);
});

test('check takes the Colibri vectors from their own reference, at its pinned commit', () => {
  // The shared reference is at another commit: refused before anything is built.
  const result = spawnSync(process.execPath, checkArgs(path.join(SOURCE, 'generator/generate.js'), { colibri: REFERENCE }),
    { encoding: 'utf8', timeout: CHECK_TIMEOUT });
  assert.equal(result.status, 1, result.stdout + result.stderr);
  assert.match(result.stderr, /Use the pinned colibri reference commit/);
  // And the file records it.
  const commit = spawnSync('git', ['rev-parse', 'HEAD'], { cwd: COLIBRI_REFERENCE, encoding: 'utf8' }).stdout.trim();
  assert.equal(JSON.parse(fs.readFileSync(path.join(SOURCE, 'colibri.json'), 'utf8')).meta.freedomBrowserCommit, commit);
});

// Each damaged copy changes one thing the Safe vectors pin.
const SAFE_DAMAGES = [
  ['a changed Safe address', (contents) => {
    contents.addresses.find((item) => item.id === 'ABC-salt-1').address = contents.safes.S2.address;
  }],
  ['a changed SafeTx hash', (contents) => {
    contents.safeTxs.find((item) => item.id === 'value-max').safeTxHash = '0x' + '00'.repeat(32);
  }],
  ['a changed execTransaction call', (contents) => {
    const send = contents.executions.find((item) => item.id === 'S3-CBA').send;
    send.data = send.data.slice(0, -2) + '01';
  }],
  ['a changed joined SafeMessage signature', (contents) => {
    const message = contents.messages.find((item) => item.id === 'S3-typed-mail');
    message.signature = '0x' + message.signature.slice(132) + message.signature.slice(2, 132);
  }],
  ['a changed Safe deviation mark', (contents) => {
    delete contents.ownerSignatures.find((item) => item.deviation === 'owner-signatures').deviation;
  }],
];
for (const [what, corrupt] of SAFE_DAMAGES) {
  test(`check rejects ${what}`, () => {
    const stderr = corruptedCheck('safe.json', corrupt);
    assert.match(stderr, /Byte mismatch: safe\.json/);
  });
}

test('the Safe vectors come from the swarm reference, at protocol-kit 8.0.11 and safe-deployments 1.37.66', () => {
  const commit = spawnSync('git', ['rev-parse', 'HEAD'], { cwd: SWARM_REFERENCE, encoding: 'utf8' }).stdout.trim();
  const { meta } = JSON.parse(fs.readFileSync(path.join(SOURCE, 'safe.json'), 'utf8'));
  assert.equal(meta.freedomBrowserCommit, commit);
  assert.equal(meta.packages['@safe-global/protocol-kit'], '8.0.11');
  assert.equal(meta.packages['@safe-global/safe-deployments'], '1.37.66');
  assert.equal(meta.packages.ethers, '6.17.0');
});

test('the Safe vectors refuse any protocol-kit, safe-deployments or ethers but the pinned ones', () => {
  const { loadPackages } = require('./safe');
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'freedom-core-safe-versions-'));
  try {
    const install = (name, version) => {
      const dir = path.join(root, 'node_modules', ...name.split('/'));
      fs.mkdirSync(dir, { recursive: true });
      fs.writeFileSync(path.join(dir, 'package.json'), JSON.stringify({ name, version, main: 'index.js' }));
      fs.writeFileSync(path.join(dir, 'index.js'), 'module.exports = {};\n');
    };
    fs.writeFileSync(path.join(root, 'package.json'), '{"name":"versions"}');
    install('@safe-global/protocol-kit', '8.0.7');
    install('@safe-global/safe-deployments', '1.37.66');
    install('ethers', '6.17.0');
    assert.throws(() => loadPackages(root), /has @safe-global\/protocol-kit 8\.0\.7$/);
    install('@safe-global/protocol-kit', '8.0.11');
    install('@safe-global/safe-deployments', '1.37.65');
    assert.throws(() => loadPackages(root), /has @safe-global\/safe-deployments 1\.37\.65$/);
    install('@safe-global/safe-deployments', '1.37.66');
    install('ethers', '6.16.0');
    assert.throws(() => loadPackages(root), /has ethers 6\.16\.0$/);
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
  }
});

// Each damaged copy changes one thing, so each check the swarm vectors
// advertise fails on its own.
const SWARM_DAMAGES = [
  ['swarm.json', 'a changed window.swarm outcome', (contents) => {
    contents.methods.find((item) => item.id === 'publish-data-string').steps[0].result.reference = 'ab'.repeat(32);
  }],
  ['swarm.json', 'a changed window.swarm request', (contents) => {
    contents.methods.find((item) => item.id === 'read-chunk-found').steps[0].requests[1].path = `/chunks/${'cd'.repeat(32)}`;
  }],
  ['swarm.json', 'a changed window.swarm approval path', (contents) => {
    const step = contents.methods.find((item) => item.id === 'publish-data-rule-custody-before-upload').steps[0];
    step.events.find((event) => event.effect).effect.custody = [false];
  }],
  ['swarm.json', 'a changed window.swarm store', (contents) => {
    contents.stores.find((item) => item.kind === 'feeds').files['swarm-feeds.json'] += ' ';
  }],
  ['swarm.json', 'a changed window.swarm tree', (contents) => {
    contents.trees[0].root = '00'.repeat(32);
  }],
  ['swarm.json', 'a changed window.swarm deviation mark', (contents) => {
    delete contents.methods.find((item) => item.deviation === 'feed-entry-bound').deviation;
  }],
  ['swarm.json', 'a changed answer of main\'s own Swarm method', (contents) => {
    contents.shell.find((item) => item.id === 'publish-data-default').steps[0].answer.result_typed.object[1][1].number = '102';
  }],
  ['swarm.json', 'a changed deviation core of main\'s own Swarm method', (contents) => {
    contents.shell.find((item) => item.id === 'identities-references-collation').core.answers[0].result_typed.array.reverse();
  }],
  ['swarm.json', 'a changed window.swarm package digest', (contents) => {
    contents.meta.files['@ethersphere/bee-js@13.2.0/dist/cjs/api/pss.js'] = '00'.repeat(32);
  }],
  ['swarm-grammar.json', 'a changed swarm grammar row', (contents) => {
    contents.rows.readChunk.calls[0].count = [1, 2];
  }],
  ['swarm-grammar.json', 'a changed swarm forbidden alternative', (contents) => {
    contents.forbidden[0].rule = 'order';
  }],
];
for (const [file, what, corrupt] of SWARM_DAMAGES) {
  test(`check rejects ${what}`, () => {
    const stderr = corruptedCheck(file, corrupt);
    assert.match(stderr, new RegExp(`Byte mismatch: ${file.replace('.', '\\.')}`));
  });
}

test('check refuses a recorded request outside its grammar row', () => {
  // The grammar narrowed in the copy: readChunk's chunk must be upper case,
  // which no request the reference makes is.
  const stderr = damagedCheck((copy) => {
    const file = path.join(copy, 'generator/swarm-grammar.js');
    const source = fs.readFileSync(file, 'utf8');
    const narrowed = source.replace("chunkAt(ctx, r, lower(params.reference));", "chunkAt(ctx, r, String(params.reference).toUpperCase());");
    assert.notEqual(narrowed, source, 'the readChunk binding moved');
    fs.writeFileSync(file, narrowed);
  });
  assert.match(stderr, /GrammarError: read-chunk-found step 0 \(readChunk\): GET \/chunks\/[0-9a-f]{64}: another address than the row binds/);
});

test('check takes the Safe phone owners from their own reference, at its pinned commit', () => {
  // The shared reference is at another commit: refused before anything is built.
  const result = spawnSync(process.execPath, checkArgs(path.join(SOURCE, 'generator/generate.js'), { safePhone: REFERENCE }),
    { encoding: 'utf8', timeout: CHECK_TIMEOUT });
  assert.equal(result.status, 1, result.stdout + result.stderr);
  assert.match(result.stderr, /Use the pinned safe phone reference commit/);
  // And safe.json records it beside the Safe reference's, with the packages.
  const commit = spawnSync('git', ['rev-parse', 'HEAD'], { cwd: SAFE_PHONE_REFERENCE, encoding: 'utf8' }).stdout.trim();
  const safe = JSON.parse(fs.readFileSync(path.join(SOURCE, 'safe.json'), 'utf8'));
  assert.equal(safe.phoneOwners.meta.freedomBrowserCommit, commit);
  assert.notEqual(safe.meta.freedomBrowserCommit, commit);
  assert.deepEqual(safe.phoneOwners.meta.packages, safe.meta.packages);
});

test('check takes the window.swarm vectors from their own reference, at its pinned commit', () => {
  // The shared reference is at another commit: refused before anything is built.
  const result = spawnSync(process.execPath, checkArgs(path.join(SOURCE, 'generator/generate.js'), { swarm: REFERENCE }),
    { encoding: 'utf8', timeout: CHECK_TIMEOUT });
  assert.equal(result.status, 1, result.stdout + result.stderr);
  assert.match(result.stderr, /Use the pinned swarm reference commit/);
  // And the files record it, with the packages the vectors rest on.
  const commit = spawnSync('git', ['rev-parse', 'HEAD'], { cwd: SWARM_REFERENCE, encoding: 'utf8' }).stdout.trim();
  for (const file of ['swarm.json', 'swarm-grammar.json']) {
    const { meta } = JSON.parse(fs.readFileSync(path.join(SOURCE, file), 'utf8'));
    assert.equal(meta.freedomBrowserCommit, commit);
    assert.equal(meta.packages['@ethersphere/bee-js'], '13.2.0');
    assert.equal(meta.packages['@ethersphere/core-sdk'], '0.2.2');
  }
});

/**
 * check, over the swarm reference cloned at its commit, its install the
 * shared one but for one package, copied, and changed by `change(dir)` with
 * its version left as it is.
 */
function swarmCheckWithChangedPackage(name, change) {
  const commit = spawnSync('git', ['rev-parse', 'HEAD'], { cwd: SWARM_REFERENCE, encoding: 'utf8' }).stdout.trim();
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'freedom-core-swarm-install-'));
  try {
    const checkout = path.join(root, 'swarm-reference');
    const git = (args, cwd) => {
      const out = spawnSync('git', args, { cwd, encoding: 'utf8' });
      assert.equal(out.status, 0, out.stderr);
    };
    git(['clone', '--quiet', '--shared', '--no-checkout', SWARM_REFERENCE, checkout], root);
    git(['-c', 'advice.detachedHead=false', 'checkout', '--quiet', '--detach', commit], checkout);
    const installed = fs.realpathSync(path.join(SWARM_REFERENCE, 'node_modules'));
    const modules = path.join(checkout, 'node_modules');
    const [scope, base] = name.startsWith('@') ? name.split('/') : [null, name];
    fs.mkdirSync(path.join(modules, ...(scope ? [scope] : [])), { recursive: true });
    for (const entry of fs.readdirSync(installed)) {
      if (entry !== scope && entry !== base) fs.symlinkSync(path.join(installed, entry), path.join(modules, entry));
    }
    if (scope) {
      for (const entry of fs.readdirSync(path.join(installed, scope))) {
        if (entry !== base) fs.symlinkSync(path.join(installed, scope, entry), path.join(modules, scope, entry));
      }
    }
    const dir = path.join(modules, name);
    fs.cpSync(path.join(installed, name), dir, { recursive: true, dereference: true });
    const version = JSON.parse(fs.readFileSync(path.join(dir, 'package.json'), 'utf8')).version;
    change(dir);
    assert.equal(JSON.parse(fs.readFileSync(path.join(dir, 'package.json'), 'utf8')).version, version);
    return spawnSync(process.execPath, checkArgs(path.join(SOURCE, 'generator/generate.js'), { swarm: checkout }),
      { encoding: 'utf8', timeout: CHECK_TIMEOUT });
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
  }
}

test('check rejects a changed bee-js file the swarm vectors load, at the same version', () => {
  // dist/cjs/api/pss.js, which the hand-picked digest list left out. The
  // change keeps the behaviour, so only the digest sees it.
  const { meta } = JSON.parse(fs.readFileSync(path.join(SOURCE, 'swarm.json'), 'utf8'));
  assert.ok(meta.files['@ethersphere/bee-js@13.2.0/dist/cjs/api/pss.js'], 'pss.js is among the files the vectors load');
  const result = swarmCheckWithChangedPackage('@ethersphere/bee-js', (dir) => {
    assert.equal(JSON.parse(fs.readFileSync(path.join(dir, 'package.json'), 'utf8')).version, '13.2.0');
    fs.appendFileSync(path.join(dir, 'dist', 'cjs', 'api', 'pss.js'), '\n// The same code, one comment longer.\n');
  });
  assert.equal(result.error, undefined, result.error?.message);
  assert.equal(result.status, 1, result.stdout + result.stderr);
  assert.match(result.stderr, /Byte mismatch: swarm\.json/);
});

test('check rejects a changed better-sqlite3 addon the swarm vectors load, at the same version', () => {
  // The prebuild this machine loads for the publish-history cases, one byte
  // longer at its end, which the loader ignores: only the digest sees it.
  // Every platform's prebuild is in meta.files, so the list is the same on
  // any machine.
  const { meta } = JSON.parse(fs.readFileSync(path.join(SOURCE, 'swarm.json'), 'utf8'));
  const addons = Object.keys(meta.files).filter((key) => /^better-sqlite3@[^/]+\/prebuilds\/.+\.node$/.test(key));
  assert.ok(addons.length >= 8, `every shipped prebuild is digested: ${addons.join(', ')}`);
  const result = swarmCheckWithChangedPackage('better-sqlite3', (dir) => {
    const loaded = require(path.join(dir, 'lib', 'binding.js')).getPrebuildPath();
    assert.ok(loaded, 'this machine loads a prebuild');
    fs.appendFileSync(loaded, Buffer.from([0]));
  });
  assert.equal(result.error, undefined, result.error?.message);
  assert.equal(result.status, 1, result.stdout + result.stderr);
  assert.match(result.stderr, /Byte mismatch: swarm\.json/);
});

test('the swarm vectors refuse any bee-js or core-sdk but 13.2.0 and 0.2.2', () => {
  const { loadPackages } = require('./swarm');
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'freedom-core-swarm-versions-'));
  try {
    const install = (name, version, deps = {}) => {
      const dir = path.join(root, 'node_modules', ...name.split('/'));
      fs.mkdirSync(dir, { recursive: true });
      fs.writeFileSync(path.join(dir, 'package.json'), JSON.stringify({ name, version, main: 'index.js', dependencies: deps }));
      fs.writeFileSync(path.join(dir, 'index.js'), 'module.exports = {};\n');
    };
    fs.writeFileSync(path.join(root, 'package.json'), '{"name":"versions"}');
    install('cafe-utility', '34.0.0');
    install('@ethersphere/core-sdk', '0.2.2');
    install('@ethersphere/bee-js', '13.1.0');
    assert.throws(() => loadPackages(root), /bee-js 13.2.0 and core-sdk 0.2.2's; .* has bee-js 13.1.0 and core-sdk 0.2.2/);
    install('@ethersphere/bee-js', '13.2.0');
    install('@ethersphere/core-sdk', '0.2.3');
    assert.throws(() => loadPackages(root), /has bee-js 13.2.0 and core-sdk 0.2.3/);
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
  }
});

// Design 0016's Ledger vectors (LDG-1), built right after keys.json, so
// these checks stop early.
const LEDGER_DAMAGES = [
  ['ledger.json', 'a changed Ledger APDU', (contents) => {
    const step = contents.cases.find((item) => item.id === 'typed-mail').exchanges[5];
    step.apdu = step.apdu.slice(0, -2) + (step.apdu.endsWith('00') ? '01' : '00');
  }],
  ['ledger.json', 'a changed Ledger device answer', (contents) => {
    contents.cases.find((item) => item.id === 'discovery-live-0-1').exchanges[0].answer = '6985';
  }],
  ['ledger.json', 'a changed Ledger result', (contents) => {
    contents.cases.find((item) => item.id === 'answer-tx-type0-high-s').result = { status: 'error', code: 'LEDGER_BAD_SIGNATURE' };
  }],
  ['ledger.json', 'a changed Ledger deviation mark', (contents) => {
    delete contents.cases.find((item) => item.id === 'value-string-encoding-256').deviation;
  }],
  ['ledger.json', 'a changed Ledger record check', (contents) => {
    contents.cases.find((item) => item.id === 'discovery-records-mixed').result.mismatched.pop();
  }],
  ['ledger.json', 'a changed Ledger record to check', (contents) => {
    contents.cases.find((item) => item.id === 'discovery-records-mixed').records[0].addressCheck = 'matched';
  }],
  ['ledger.json', 'a changed Ledger package version', (contents) => {
    contents.meta.packages['@ledgerhq/hw-app-eth'] = '7.10.0';
  }],
  ['ledger-grammar.json', 'a changed honest Ledger stream', (contents) => {
    contents.honest.find((item) => item.case === 'msg-live-126').apdus.pop();
  }],
  ['ledger-grammar.json', 'a changed honest Ledger record check', (contents) => {
    contents.honest.find((item) => item.case === 'discovery-records-25').apdus.push(contents.honest.find((item) => item.case === 'discovery-records-25').apdus[2]);
  }],
  ['ledger-grammar.json', 'a changed Ledger forbidden APDU\'s rule', (contents) => {
    contents.forbidden.find((item) => item.rule === 'path').rule = 'payload';
  }],
  ['ledger-grammar.json', 'a changed Ledger x402 rebuild case', (contents) => {
    contents.x402_changes.find((item) => item.change === 'domain.chainId').typed_data.domain.chainId = 8453;
  }],
  // Design 0025's Ledger sends (DSK-4): a recorded stream and signature, an
  // exchange's rule, an APDU before the exchange.
  ['ledger-grammar.json', 'a changed Ledger send stream', (contents) => {
    contents.sends.honest.find((item) => item.case === 'send-start-pieces').apdus.pop();
  }],
  ['ledger-grammar.json', 'a changed Ledger send\'s recorded signature', (contents) => {
    const { result } = contents.sends.honest.find((item) => item.case === 'send-replace-type2').reference;
    result.raw = result.raw.slice(0, -2) + (result.raw.endsWith('00') ? '01' : '00');
  }],
  ['ledger-grammar.json', 'a changed Ledger send exchange\'s rule', (contents) => {
    contents.sends.refused.find((item) => item.rule === 'count').rule = 'payload';
  }],
  ['ledger-grammar.json', 'a Ledger send APDU admitted before its exchange', (contents) => {
    contents.sends.forbidden.find((item) => item.state === 'unprepared').rule = 'order';
  }],
];
for (const [file, what, corrupt] of LEDGER_DAMAGES) {
  test(`check rejects ${what}`, () => {
    const stderr = corruptedCheck(file, corrupt);
    assert.match(stderr, new RegExp(`Byte mismatch: ${file.replace('.', '\\.')}`));
  });
}

test('check refuses a recorded Ledger APDU outside its grammar row', () => {
  // The grammar narrowed in the copy: a message's first piece one byte
  // shorter, which no stream the reference sends is.
  const stderr = damagedCheck((copy) => {
    const file = path.join(copy, 'generator/ledger-grammar.js');
    const source = fs.readFileSync(file, 'utf8');
    const narrowed = source.replace('const first = 150 - 1 - 4 * p[0] - 4;', 'const first = 150 - 1 - 4 * p[0] - 5;');
    assert.notEqual(narrowed, source, 'the message row moved');
    fs.writeFileSync(file, narrowed);
  });
  assert.match(stderr, /AssertionError.*msg-live-125: APDU 1 isn't the grammar's \(sign\.message\)/);
});

test('check refuses a Ledger send exchange whose rule the design\'s text doesn\'t give', () => {
  // The exchange's rules changed in the copy: a second exchange no longer
  // count, so the listed refusal disagrees with the written rules.
  const stderr = damagedCheck((copy) => {
    const file = path.join(copy, 'generator/ledger-sends.js');
    const source = fs.readFileSync(file, 'utf8');
    const changed = source.replace("if (state.exchanged) return 'count';", "if (state.exchanged) return 'payload';");
    assert.notEqual(changed, source, 'the count rule moved');
    fs.writeFileSync(file, changed);
  });
  assert.match(stderr, /AssertionError.*send-start-type2: a second exchange, after the first was admitted/);
});

test('check refuses a Ledger record check past the grammar\'s bound', () => {
  // The grammar narrowed in the copy: discovery checks 19 records, so the
  // 20-record case's stream differs from the core's by check-bound.
  const stderr = damagedCheck((copy) => {
    const file = path.join(copy, 'generator/ledger-grammar.js');
    const source = fs.readFileSync(file, 'utf8');
    const narrowed = source.replace('const MAX_CHECKS = 20;', 'const MAX_CHECKS = 19;');
    assert.notEqual(narrowed, source, 'the check\'s bound moved');
    fs.writeFileSync(file, narrowed);
  });
  assert.match(stderr, /Byte mismatch: ledger\.json/);
});

test('check takes the Ledger vectors from the swarm reference, at its pinned commit', () => {
  const commit = spawnSync('git', ['rev-parse', 'HEAD'], { cwd: SWARM_REFERENCE, encoding: 'utf8' }).stdout.trim();
  for (const file of ['ledger.json', 'ledger-grammar.json']) {
    const { meta } = JSON.parse(fs.readFileSync(path.join(SOURCE, file), 'utf8'));
    assert.equal(meta.freedomBrowserCommit, commit);
    assert.equal(meta.packages['@ledgerhq/hw-app-eth'], '7.11.1');
    assert.equal(meta.packages['hw-transport-node-hid-noevents/@ledgerhq/hw-transport'], '6.35.5');
    assert.equal(meta.packages['@x402/evm'], '2.29.0');
  }
});

test('the Ledger vectors refuse any package version but design 0016\'s', () => {
  const { loadPackages, PACKAGES } = require('./ledger');
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'freedom-core-ledger-versions-'));
  try {
    const install = (at, name, version) => {
      const dir = path.join(at, 'node_modules', ...name.split('/'));
      fs.mkdirSync(dir, { recursive: true });
      fs.writeFileSync(path.join(dir, 'package.json'), JSON.stringify({ name, version, main: 'index.js' }));
      fs.writeFileSync(path.join(dir, 'index.js'), 'module.exports = {};\n');
    };
    fs.writeFileSync(path.join(root, 'package.json'), '{"name":"versions"}');
    const noevents = path.join(root, 'node_modules', '@ledgerhq', 'hw-transport-node-hid-noevents');
    const all = (overrides = {}) => {
      for (const [name, version] of Object.entries(PACKAGES)) {
        if (name.includes('/@')) continue;
        install(root, name, overrides[name] ?? version);
      }
      install(noevents, '@ledgerhq/hw-transport', overrides.nested ?? '6.35.5');
    };
    all({ '@ledgerhq/hw-app-eth': '7.10.0' });
    assert.throws(() => loadPackages(root), /@ledgerhq\/hw-app-eth 7\.11\.1's; .* has 7\.10\.0/);
    all({ nested: '6.36.0' });
    assert.throws(() => loadPackages(root), /hw-transport-node-hid-noevents\/@ledgerhq\/hw-transport 6\.35\.5's; .* has 6\.36\.0/);
    all({ '@x402/evm': '2.28.0' });
    assert.throws(() => loadPackages(root), /@x402\/evm 2\.29\.0's; .* has 2\.28\.0/);
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
  }
});
