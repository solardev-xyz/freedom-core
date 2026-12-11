'use strict';

// Wallet accounts at a path the user chose (freedom-browser #1095), from the
// wallet reference (wallet-reference.js):
// - `paths`: what its src/main/identity/derivation.js's `deriveWalletAtPath`
//   answers for a path as typed, for a seed with and without a passphrase:
//   the key there, or why no account may use it.
// - `previews`: `previewImport`'s answers, from src/main/identity-manager.js.
// - `runs`: that module's operations over a real vault and `vault-meta.json`
//   in a fresh directory, in order, each with its result or error, and the
//   file's text after it when it changed. The module runs whole: Electron,
//   the profile's directories and the stores an account's removal touches
//   are stubbed, and nothing else. A key is given by its address and, for
//   the export, whole. The accounts are the public `abandon` test mnemonic's.

const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { loadWithInternals } = require('./naming');
const { MNEMONICS, capture, main } = require('./wallet-reference');

const WORDS = MNEMONICS['abandon-12'];
const PASSWORD = 'testpass1';
const PASSPHRASE = ' Secret ';
const BEE = "m/44'/60'/0'/0/1";
const THIRD = "m/44'/60'/0'/0/2";

const PATHS = [
  // Canonical, Ledger's form, spaces around, leading zeros.
  "m/44'/60'/0'/0/0", "44'/60'/0'/0/2", " ﻿m/44'/60'/0'/2\n", "m/044'/0060'/00'/0/0000000007", '0', 'm/0',
  "m/0/1/2/3/4/5/6/7/8/2147483647'",
  // The Swarm node's wallet, and its neighbours.
  BEE, "44'/060'/0'/0/01", " m/44'/60'/00'/0/1 ", "m/44'/60'/0'/0/1'", "m/44'/60'/0'/0/1/0", "m/44'/60'/1'/0/1", "m/44'/60'/0'/0",
  // Freedom's own keys, and what only looks like them.
  "m/44'/73404'/0'/0'/0'", "m/44'/73405'/0'/0'/0'", "m/44'/73406'/0'/0/0", "m/44'/73406'", "m/44'/73407'/1'/2'/3'", "m/044'/073406'/0",
  "44'/73404'/9", "m/49'/73404'/0'", "m/44'/73406/0", "m/44/73406'/0", "m/44'/734060'/0'", "m/44'", "m/44'/73408'",
  // Malformed.
  '', ' ', 'm', 'm/', '/0', 'M/0', 'm//0', 'm/0/', 'm/m/0', "m/0''", "m/'", "m/'0", 'm/-1', 'm/+1', 'm/0h', 'm/0H', 'm/1.5', 'm/1e3', 'm/ 1', 'm/0x1',
  'm/١', 'm/１', 'm/2147483648', "m/2147483648'", 'm/4294967296', 'm/00000000001', 'm/99999999999999999999', 'm/0/1/2/3/4/5/6/7/8/9/10',
  '\u0085m/0', "m\\44'", "m/44’/60’/0’/0/0", 'm/0\n/1',
];

const quiet = () => {};

/** identity-manager.js over `directory`, as a fresh start loads it. */
function identityManager({ checkout }, directory) {
  return loadWithInternals(checkout, 'src/main/identity-manager.js', [], {
    electron: { ipcMain: { handle: quiet, on: quiet } },
    './profile-paths': {
      getIdentityDataDir: () => directory,
      getAntDataDir: () => '/ant',
      getIpfsDataDir: () => '/ipfs',
      getRadicleDataDir: () => '/radicle',
      prepareRadicleDataDir: async () => {},
    },
    './profile-resolver': { getActiveProfile: () => ({ id: 'default' }) },
    './swarm/feed-store': { getEthereumWalletIdentityReferences: () => [] },
    './wallet/dapp-permissions': { revokePermissionsForWalletIndex: quiet },
  });
}

function buildPaths({ derivation: d }) {
  return ['', PASSPHRASE].flatMap((passphrase) => PATHS.map((input) => ({
    passphrase,
    input,
    ...capture(() => d.deriveWalletAtPath({ mnemonic: WORDS, passphrase }, input)),
  })));
}

const PREVIEWS = [
  {}, { passphrase: '' }, { passphrase: PASSPHRASE }, { path: "44'/060'/0'/0/2" }, { passphrase: PASSPHRASE, path: THIRD },
  { path: "m/44'/60'/0'/0/0" }, { path: null }, { path: '' }, { path: BEE }, { path: "m/44'/73404'/0'" },
];

async function attempt(fn) {
  try {
    return { result: JSON.parse(JSON.stringify((await fn()) ?? null)) };
  } catch (error) {
    return { error: error.message };
  }
}

async function buildPreviews(manager) {
  const previews = [];
  for (const [mnemonic, options] of [...PREVIEWS.map((options) => [WORDS, options]), ['not a phrase', { path: 'm/x' }]]) {
    previews.push({ mnemonic, options, ...(await attempt(() => manager.previewImport(mnemonic, options))) });
  }
  return previews;
}

const at = (seed, p) => seed.deriveEthereumKey(WORDS, p).address;

function runsOf(d) {
  const address = (index) => d.deriveUserWallet(WORDS, index).address;
  const created = {
    userKnowsPassword: true,
    createdAt: '2026-12-11T10:00:00.000Z',
    addresses: { userWallet: address(0), beeWallet: at(d, BEE) },
  };
  const mainWallet = { index: 0, name: 'Main Wallet', address: address(0) };
  const listed = (wallets, extra = {}) => JSON.stringify({ ...created, derivedWallets: wallets, activeWalletIndex: 0, ...extra }, null, 2);
  const HW = 1000000;
  const signAll = (indices) => indices.flatMap((index) => [['getUserWalletKey', index], ['exportPrivateKeyForAccount', index]]);
  return [
    {
      id: 'added',
      start: JSON.stringify(created, null, 2),
      steps: [
        ['previewWalletAtPath', " 44'/60'/0'/0/2 "],
        ['addWalletAtPath', ' MetaMask 3 ', "44'/060'/0'/0/2"],
        ['previewWalletAtPath', THIRD],
        ['addWalletAtPath', 'Again', THIRD],
        ['addWalletAtPath', '', "m/44'/60'/0'/2"],
        ['addWalletAtPath', null, "m/44'/60'/0'/0/3"],
        ['addWalletAtPath', 'Second', "m/44'/60'/1'/0/0"],
        ['getDerivedWallets'],
        // Past the account already there by its path.
        ['createDerivedWallet', 'Next'],
        ['setActiveWalletIndex', HW],
        ...signAll([0, 2, HW, HW + 1, HW + 3]),
        ['exportPrivateKeyForAccount', HW + 9],
        ['renameDerivedWallet', HW, 'Old'],
        ['deleteDerivedWallet', HW],
        ['getActiveWalletIndex'],
        ['getUserWalletKey', HW],
        ['exportPrivateKeyForAccount', HW],
        // Its index is never handed out again.
        ['addWalletAtPath', 'Back', THIRD],
        ['lockVault'],
        ['getDerivedWallets'],
        ['addWalletAtPath', 'x', 'm/0'],
        ['previewWalletAtPath', 'm/0'],
        ['getUserWalletKey', HW + 1],
      ],
    },
    {
      id: 'refused',
      start: listed([mainWallet]),
      steps: [BEE, "m/044'/60'/0'/0/01", "m/44'/73404'/0'/0'/0'", "m/44'/73405'", "m/044'/073406'/0'/0/0", "m/44'/73407'/1'/2'/3'", "m/44'/60'/x", '', 7, null,
        "m/44'/60'/0'/0/0"].flatMap((p) => [['previewWalletAtPath', p], ['addWalletAtPath', 'x', p]]),
    },
    {
      // Device accounts, and one of Freedom's own accounts whose address the
      // file doesn't hold, as before addresses were stored.
      id: 'among-others',
      start: listed([
        mainWallet,
        { index: 2, name: 'Third' },
        { index: HW, name: 'Ledger', address: at(d, THIRD), type: 'ledger', path: "44'/60'/0'/0/2", addressCheck: 'matched' },
        { index: HW + 4, name: 'Phone', address: address(9), type: 'remote' },
      ]),
      steps: [
        ['getDerivedWallets'],
        ['addWalletAtPath', 'x', "m/44'/60'/2'/0/0"],
        ['addWalletAtPath', 'x', THIRD],
        ['addWalletAtPath', 'x', "m/44'/60'/9'/0/0"],
        ['addWalletAtPath', 'x', "m/44'/60'/8'/0/0"],
        ...signAll([2, HW, HW + 4, HW + 5]),
        ['getDerivedWallets'],
      ],
    },
    {
      // The file is outside the encrypted vault: whatever it says, no key of
      // Freedom's own signs or is exported.
      id: 'edited',
      start: listed([
        mainWallet,
        { index: 3, name: 'Low path', path: "m/44'/60'/0'/0/5" },
        { index: 4, name: 'Low node', address: address(4), path: BEE },
        { index: HW, name: 'Path', address: address(1), type: 'mnemonic', path: "044'/060'/0'/0/2" },
        { index: HW + 1, name: 'Node', address: address(1), type: 'mnemonic', path: BEE },
        { index: HW + 2, name: 'Node, spelt', address: address(1), type: 'mnemonic', path: " 44'/060'/0'/0/01" },
        { index: HW + 3, name: 'Publisher', address: address(1), type: 'mnemonic', path: "m/44'/73406'/0'/0/0" },
        { index: HW + 4, name: 'Site', type: 'mnemonic', path: "m/44'/73407'/1'/2'/3'" },
        { index: HW + 5, name: 'Nonsense', address: address(1), type: 'mnemonic', path: 'nonsense' },
        { index: HW + 6, name: 'Number', address: address(1), type: 'mnemonic', path: 7 },
        { index: HW + 7, name: 'Empty', address: address(1), type: 'mnemonic', path: '' },
        { index: HW + 8, name: 'None', address: address(1), type: 'mnemonic' },
        { index: HW + 9, name: 'Phone', address: address(1), type: 'remote', path: THIRD },
        { index: HW + 10, name: 'No type', address: address(1), path: "m/44'/60'/0'/0/6" },
      ], { nextHardwareWalletIndex: HW + 11 }),
      steps: [
        ['getDerivedWallets'],
        ...signAll([0, 3, 4, ...Array.from({ length: 11 }, (_, i) => HW + i)]),
        ['lockVault'],
        ['getDerivedWallets'],
      ],
    },
    {
      id: 'passphrase',
      passphrase: PASSPHRASE,
      start: listed([{ index: 0, name: 'Main Wallet' }]),
      steps: [['addWalletAtPath', '', THIRD], ['getDerivedWallets'], ...signAll([0, HW])],
    },
    { id: 'no-file', start: null, steps: [['previewWalletAtPath', 'm/0'], ['addWalletAtPath', '', 'm/0']] },
  ];
}

async function buildRun(reference, directory, run) {
  const file = path.join(directory, 'vault-meta.json');
  const manager = identityManager(reference, directory);
  await reference.vault.importVault(directory, PASSWORD, WORDS, false, run.passphrase ?? '');
  if (run.start !== null) fs.writeFileSync(file, run.start);
  await manager.unlockVault(PASSWORD);
  const read = () => (fs.existsSync(file) ? fs.readFileSync(file, 'utf8') : null);
  let text = read();
  assert.equal(text, run.start, 'the unlock migrates nothing');
  const steps = [];
  for (const [op, ...args] of run.steps) {
    const answer = await attempt(() => manager[op](...args));
    // The key itself only where it's exported.
    if (op === 'getUserWalletKey' && answer.result) answer.result = answer.result.address;
    const after = read();
    steps.push({ op, args, ...answer, ...(after === text ? {} : { text: after }) });
    text = after;
  }
  return { id: run.id, passphrase: run.passphrase ?? '', start: run.start, steps };
}

async function build(reference) {
  const { log, warn } = console;
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'freedom-core-wallet-paths-'));
  console.log = quiet;
  console.warn = quiet;
  try {
    const runs = [];
    for (const run of runsOf(reference.derivation)) {
      const directory = path.join(root, run.id);
      fs.mkdirSync(directory);
      runs.push(await buildRun(reference, directory, run));
    }
    return {
      meta: reference.meta,
      mnemonic: WORDS,
      paths: buildPaths(reference),
      previews: await buildPreviews(identityManager(reference, root)),
      runs,
    };
  } finally {
    console.log = log;
    console.warn = warn;
    fs.rmSync(root, { recursive: true, force: true });
  }
}

module.exports = { PASSWORD, attempt, identityManager, quiet };

if (require.main === module) main('wallet-paths.json', build);
