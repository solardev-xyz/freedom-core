'use strict';

// Importing an account list file (freedom-browser #1037), from the wallet
// reference (wallet-reference.js): its src/main/wallet/account-list.js and
// src/main/identity-manager.js.
// - `lists`: what `parseAccountList` takes from a file's `accounts`, or its
//   refusal. Both as JSON text, since names there hold lone surrogates.
// - `runs`: lists imported over a real vault and `vault-meta.json` in a fresh
//   directory, each step with its result or error, and the file's text after
//   it when it changed. A `preview` or `import` step's `accounts` are the
//   file's; the Safes among them are checked first, as account-list.js's
//   `previewImport` checks them. The modules run whole: Electron, the
//   profile's directories and the stores an account's removal touches are
//   stubbed, and nothing else. The accounts are the public `abandon` test
//   mnemonic's.

const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { loadWithInternals } = require('./naming');
const { PASSWORD, attempt, identityManager, quiet } = require('./wallet-paths');
const { MNEMONICS, main } = require('./wallet-reference');

const WORDS = MNEMONICS['abandon-12'];
const HW = 1000000;
const SAFE_CHAIN = 100;
const LEDGER = '0x209693Bc6afc0C5328bA36FaF03C514EF312287C';
const PHONE = '0xBcd4042DE499D14e55001CcbB24a551F3b954096';
const STRANGER = '0x23618e81E3f5cdF7f54C3d65f7FBc0aBf5B21E8f';

/** account-list.js, its identity-manager the one a run uses. */
function accountList({ checkout }, manager) {
  return loadWithInternals(checkout, 'src/main/wallet/account-list.js', [], {
    electron: { app: {}, dialog: {} },
    '../identity-manager': manager,
  });
}

const listed = (accounts) => JSON.stringify({ format: 'freedom-account-list', version: 1, accounts });

function parsed(module, accounts) {
  try {
    return { result: JSON.stringify(module.parseAccountList(listed(accounts))) };
  } catch (error) {
    return { error: error.message, code: error.code };
  }
}

const own = (index) => `m/44'/60'/${index}'/0/0`;
const phrase = (name, address, at) => ({ type: 'mnemonic', name, address, path: at });
const ledger = (name, address = LEDGER) => ({ type: 'ledger', name, address });
const phone = (name, address = PHONE) => ({ type: 'remote', name, address });
const safe = (name, address, owners, threshold = 1, saltNonce = '42') => ({ type: 'safe', name, address, owners, threshold, saltNonce });

function listsOf(address) {
  const [a, b, c, d] = [0, 1, 2, 3].map(address);
  const named = (name) => [ledger(name)];
  const at = (p) => [phrase('x', a, p)];
  const of = (text) => [{ ...ledger('x'), address: text }];
  const joint = (...args) => [safe('Joint', d, ...args)];
  return [
    // A whole list, with members no version wrote.
    [phrase('Main Wallet', a, own(0)), { ...ledger('Ledger 1'), path: "44'/60'/0'/0/0", more: [1] }, phone('Phone 1'), safe('Joint', d, [a, b])],
    // Not a list of accounts.
    [], {}, null, 'x', [null], [[]], ['x'], [1], [{}], [ledger('x'), null],
    // The type.
    ...[undefined, null, '', 'MNEMONIC', 'watch', 1, ['ledger']].map((type) => [{ ...ledger('x'), type }]),
    // The name: trimmed, 32 code points at most, and never empty.
    ...[' Trading ', '\u0085x', '﻿x ', 'a'.repeat(32), 'a'.repeat(33), `${'a'.repeat(31)} b`, '😀'.repeat(40), `${'é'.repeat(31)}😀z`, '\ud800', '\udc00x\ud800', 'a\u0000b',
      '', '  ', undefined, null, 7, ['x']].map(named),
    // The address, as ethers reads one.
    ...[a, a.toLowerCase(), a.slice(2), a.slice(2).toLowerCase(), a.toUpperCase(), `0x${a.slice(2).toUpperCase()}`, a.replace('E', 'e'), ` ${a}`, a.slice(0, -1), `${a}0`,
      'XE7338O073KYGTWWZN0F2WZ0R8PX5ZPPZS', 'xe7338O073KYGTWWZN0F2WZ0R8PX5ZPPZS', '', 'vitalik.eth', undefined, null, 1, [a]].map(of),
    // The path: canonical, whoever's key is there; or malformed.
    ...["m/44'/60'/0'/0/0", "44'/060'/0'/0/01", ' m/44\'/60\'/0\'/2\n', "m/44'/60'/0'/0/1", "m/44'/73406'/0'/0/0", 'm/0', '0', '', 'm', 'x', "m/44'/60'/x", 'm/2147483648', '\ud800', undefined, null, 0, ['m/0']].map(at),
    // A Safe: its owners, threshold and salt.
    joint([a.toLowerCase(), b]), joint([a, b, c], 2), joint([a, b], 2), joint([a, b, c], 1), joint([a, b, c], 3), joint([a, b], '1'), joint([a, b], null), joint([a, b], true), [{ ...joint([a, b])[0], threshold: undefined }],
    joint([a]), joint([], 1), joint([a, a]), joint([a, a.toLowerCase()]), joint([a, b, a], 2), joint([a, 'x']), joint([a, null]), joint([0, 1]), joint({ 0: a, 1: b, length: 2 }), joint(undefined), joint(a),
    joint([a, b, c, LEDGER], 2),
    ...['0', '00042', '9'.repeat(78), '9'.repeat(79), '', ' 1', '1 ', '1\n', '-1', '1e3', '0x1', '１', 42, null, undefined].map((salt) => [{ ...joint([a, b])[0], saltNonce: salt }]),
    // An address twice, a Safe's owner that is a Safe, and an owner that is
    // only the Safe itself.
    [phrase('x', a, own(0)), ledger('y', a.toLowerCase())],
    [safe('x', c, [a, b]), safe('y', d, [a, c])],
    [safe('x', d, [a, d])],
    [safe('x', d, [a, c]), phrase('y', c, own(2))],
  ].map((accounts) => JSON.parse(JSON.stringify(accounts)));
}

async function runsOf(address, at, predict) {
  const created = {
    userKnowsPassword: true,
    createdAt: '2026-12-11T10:00:00.000Z',
    addresses: { userWallet: address(0), beeWallet: at("m/44'/60'/0'/0/1") },
  };
  const file = (wallets, extra = {}) => JSON.stringify({ ...created, derivedWallets: wallets, activeWalletIndex: 0, ...extra }, null, 2);
  const mainWallet = { index: 0, name: 'Main Wallet', address: address(0) };
  const second = { index: 1, name: 'Wallet 2', address: address(1) };
  const device = { index: HW, name: 'Ledger 1', address: LEDGER, type: 'ledger', path: "44'/60'/0'/0/0" };
  // After a reinstall: the seed is back, and one Ledger was added again.
  const back = (extra = [], more = {}) => file([mainWallet, second, device, ...extra], { activeWalletIndex: 1, nextHardwareWalletIndex: HW + 1, ...more });
  const third = "m/44'/60'/0'/0/2";
  const node = "m/44'/60'/0'/0/1";
  const both = (accounts) => [['preview', accounts], ['import', accounts]];
  const safeOf = async (name, owners, threshold = 1, saltNonce = '42') =>
    safe(name, await predict({ owners, threshold, saltNonce }), owners, threshold, saltNonce);
  const trading = phrase('Trading', address(4), own(4));
  const everything = [
    phrase('Main Wallet', address(0), own(0)),
    phrase(' Savings ', address(1).toLowerCase(), own(1)),
    ledger('Cold storage'),
    trading,
    phrase('From MetaMask', at(third), ` 44'/060'/0'/0/2`),
    phrase('Old account', STRANGER, own(7)),
    ledger('Nano X', address(9)),
    phone('Pixel'),
  ];
  const family = await safeOf('Family Safe', [address(0), address(4)]);
  const team = await safeOf('Team Safe', [address(0), PHONE, STRANGER], 2);
  const nodeSafe = await safeOf('Node Safe', [address(0), at(node)]);
  const mixed = await safeOf('Mixed Safe', [address(4), at(node)]);
  const joint = { index: HW + 1, name: 'Joint', address: family.address, type: 'safe', owners: [0, 1, HW], threshold: 2, saltNonce: '7', deployed: { 100: { verified: true } } };
  const top = phrase('Top', address(HW - 1), own(HW - 1));
  return [
    {
      id: 'reinstalled',
      start: back(),
      steps: [...both(everything), ...both(everything), ['getDerivedWallets'],
        ['createDerivedWallet', 'Next'], ['addWalletAtPath', '', "m/44'/60'/0'/0/3"]],
    },
    {
      id: 'renamed',
      start: back(),
      steps: [...both([ledger('Wallet 2'), phrase('Ledger 1', address(1), own(1))]), ['import', [{ type: 'remote', name: 'Not a phone', address: LEDGER }]],
        ['import', [phrase('Not a Ledger', LEDGER, 'm/0'), safe('Not a Safe', address(1), [STRANGER, PHONE])]]],
    },
    {
      id: 'locked',
      start: back(),
      steps: [['lockVault'], ...both([ledger('Cold storage'), trading, phrase('Old account', STRANGER, own(7)), phrase('Node', at(node), node), family]),
        ['getDerivedWallets']],
    },
    {
      // A Ledger on a mnemonic account's index, as before the hardware range.
      id: 'index-taken',
      start: back([{ index: 3, name: 'Old Ledger', address: PHONE, type: 'ledger' }]),
      steps: both([phrase('Fourth', address(3), own(3)), phrase('Far', address(HW + 5), own(HW + 5)), phrase('Hardened', at("m/44'/60'/8'/0/0'"), "m/44'/60'/8'/0/0'")]),
    },
    {
      id: 'reserved',
      start: back(),
      steps: both([phrase('Node', at(node), node), phrase('Publisher', at("m/44'/73404'/0'"), "m/44'/73404'/0'"), phrase('Site', STRANGER, "44'/73407'/1'")]),
    },
    {
      // The index just below the hardware range; the next account goes to the
      // first free one.
      id: 'top',
      start: back(),
      steps: [['import', [top]], ['createDerivedWallet', 'Next'], ['createDerivedWallet', ''], ['import', [phrase('Fifth', address(5), own(5))]], ['createDerivedWallet', 'Past'],
        ['getUserWalletKey', 2], ['deleteDerivedWallet', HW - 1], ['createDerivedWallet', 'Last']],
    },
    {
      id: 'no-list',
      start: JSON.stringify(created, null, 2),
      steps: [...both([phrase('Main Wallet', address(0), own(0))]), ['import', [phrase('Mine', address(0), own(0)), phrase('Second', address(1), own(1))]]],
    },
    { id: 'no-file', start: null, steps: both([ledger('x')]) },
    {
      id: 'safes',
      start: back(),
      steps: [
        // The Safe comes first in the file, its second owner after it.
        ...both([family, trading]),
        ['import', [await safeOf('Two of three', [LEDGER, address(1), address(0)], 2, '00042')]],
        ['import', [{ ...(await safeOf('x', [address(0), address(1)])), name: 'Mismatch', saltNonce: '43' }]],
        ['import', [{ ...team, name: 'Mismatch', owners: [address(1), address(0), LEDGER] }]],
        // A salt past a uint256, and an owner no Safe takes.
        ['import', [safe('Unchecked', STRANGER, [address(0), address(1)], 1, '9'.repeat(78))]],
        ['preview', [safe('Zero', STRANGER, [address(0), `0x${'0'.repeat(40)}`])]],
        ['getDerivedWallets'],
        ['deleteDerivedWallet', 4],
        ['lockVault'],
        // Only an address check: the vault needn't be unlocked.
        ['import', [await safeOf('While locked', [address(0), address(1)], 1, '7')]],
      ],
    },
    {
      id: 'safe-owners',
      start: back(),
      steps: [...both([team, phone('Pixel')]), ...both([nodeSafe, phrase('Node', at(node), node)]), ['lockVault'],
        ['preview', [family, trading]],
        ['preview', [nodeSafe, phrase('Node', at(node), node)]],
        ['preview', [mixed, phrase('Node', at(node), node), trading]],
        ['preview', [family]]],
    },
    {
      id: 'safe-listed',
      start: back([joint]),
      steps: [...both([safe('Family Safe', family.address, [address(0), address(1)])]), ['import', [await safeOf('Nested', [address(0), family.address])]], ['getDerivedWallets']],
    },
    {
      // Owners whose record holds no address, as before addresses were stored.
      id: 'safe-unstored-owner',
      start: back([{ index: 3, name: 'Legacy' }]),
      steps: [...both([await safeOf('Family Safe', [address(0), address(3)])]), ['lockVault'], ['getDerivedWallets']],
    },
  ];
}

async function buildRun(reference, directory, run) {
  const file = path.join(directory, 'vault-meta.json');
  const manager = identityManager(reference, directory);
  const lists = accountList(reference, manager);
  await reference.vault.importVault(directory, PASSWORD, WORDS, false, '');
  if (run.start !== null) fs.writeFileSync(file, run.start);
  await manager.unlockVault(PASSWORD);
  const read = () => (fs.existsSync(file) ? fs.readFileSync(file, 'utf8') : null);
  let text = read();
  assert.equal(text, run.start, 'the unlock migrates nothing');
  const take = async (accounts, apply) => {
    const parsed = lists.parseAccountList(listed(accounts));
    const safeChecks = new Map();
    await lists.checkSafeAddresses(parsed.filter(({ type }) => type === 'safe'), safeChecks);
    return manager[apply ? 'applyAccountListImport' : 'previewAccountListImport'](parsed, { safeChecks });
  };
  const operations = { preview: (accounts) => take(accounts, false), import: (accounts) => take(accounts, true) };
  const steps = [];
  for (const [op, ...args] of run.steps) {
    const answer = await attempt(() => (operations[op] ?? manager[op])(...args));
    if (op === 'getUserWalletKey' && answer.result) answer.result = answer.result.address;
    const after = read();
    steps.push({ op, args, ...answer, ...(after === text ? {} : { text: after }) });
    text = after;
  }
  return { id: run.id, start: run.start, steps };
}

async function build(reference) {
  const { log, warn } = console;
  const { derivation } = reference;
  const address = (index) => derivation.deriveUserWallet(WORDS, index).address;
  const at = (p) => derivation.deriveEthereumKey(WORDS, p).address;
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'freedom-core-account-list-'));
  console.log = quiet;
  console.warn = quiet;
  try {
    // First, as it stubs Electron for the modules loaded after it.
    const module = accountList(reference, identityManager(reference, root));
    const { predictSafeAddress } = reference.referenceRequire('./src/main/wallet/safe/safe-executor.js');
    const predict = (params) => predictSafeAddress({ ...params, chainId: SAFE_CHAIN });
    const lists = listsOf(address).map((accounts) => ({ accounts: JSON.stringify(accounts), ...parsed(module, accounts) }));
    const runs = [];
    for (const run of await runsOf(address, at, predict)) {
      const directory = path.join(root, run.id);
      fs.mkdirSync(directory);
      runs.push(await buildRun(reference, directory, run));
    }
    return { meta: reference.meta, mnemonic: WORDS, lists, runs };
  } finally {
    console.log = log;
    console.warn = warn;
    fs.rmSync(root, { recursive: true, force: true });
  }
}

main('account-list.json', build);
