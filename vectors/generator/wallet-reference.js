'use strict';

// The wallet vectors' own reference: freedom-browser's main, whose wallets
// have BIP-39 passphrases (#1107) and accounts at a path the user chose
// (#1095), which the other files' references predate.
// Like the Radicle reference (generate.js), it moves on its own, when what
// the vectors record changes there.
//
// Its generators run by themselves, apart from generate.js:
//   node vectors/generator/wallet-seed.js <generate|check> --freedom-browser <checkout>
// The checkout is clean, at WALLET_REFERENCE_COMMIT, with its lockfile's
// packages installed or linked: the versions and integrity of those read here
// are the main reference's.

const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { execFileSync } = require('node:child_process');
const { createRequire } = require('node:module');

const WALLET_REFERENCE_COMMIT = '893566f6cdee14fcec8c959ac768ccb50d8176d3';
const OUTPUT = path.resolve(__dirname, '..');
const PACKAGES = ['ethers', '@scure/bip39', '@scure/base', 'micro-key-producer', '@metamask/browser-passworder'];

const MNEMONICS = {
  'abandon-12': [...Array(11).fill('abandon'), 'about'].join(' '),
  'abandon-24': [...Array(23).fill('abandon'), 'art'].join(' '),
  'legal-12': 'legal winner thank year wave sausage worth useful legal winner thank yellow',
};

function packageVersion(referenceRequire, name) {
  // Package exports can hide package.json; ethers also has a nested package.json.
  let directory = path.dirname(referenceRequire.resolve(name));
  while (true) {
    const filename = path.join(directory, 'package.json');
    if (fs.existsSync(filename)) {
      const pkg = JSON.parse(fs.readFileSync(filename, 'utf8'));
      if (pkg.name === name && pkg.version) return pkg.version;
    }
    const parent = path.dirname(directory);
    assert.notEqual(parent, directory, `Cannot locate installed package.json for ${name}`);
    directory = parent;
  }
}

function loadWalletReference(checkout, generator) {
  const git = (...args) => execFileSync('git', args, { cwd: checkout, encoding: 'utf8' }).trim();
  const commit = git('rev-parse', 'HEAD');
  assert.equal(commit, WALLET_REFERENCE_COMMIT, 'Use the pinned wallet reference commit');
  assert.equal(git('status', '--porcelain', '--untracked-files=all'), '',
    'The wallet reference checkout must be clean (node_modules is ignored)');
  const referenceRequire = createRequire(path.join(checkout, 'package.json'));
  return {
    checkout,
    referenceRequire,
    meta: {
      freedomBrowserCommit: commit,
      packages: Object.fromEntries(PACKAGES.map((name) => [name, packageVersion(referenceRequire, name)])),
      nodeVersion: process.version,
      generator,
    },
    derivation: referenceRequire('./src/main/identity/derivation.js'),
    vault: referenceRequire('./src/main/identity/vault.js'),
    passworder: referenceRequire('@metamask/browser-passworder'),
  };
}

/** `fn`'s value, or the message it throws. */
function capture(fn) {
  try {
    return { value: fn() };
  } catch (error) {
    return { error: error.message };
  }
}

/** Builds `filename` with `build(reference, existing)`, `existing` the file
 * as committed (or null), and writes it or checks it against that. */
async function run(filename, build) {
  const [mode, flag, checkout, ...rest] = process.argv.slice(2);
  const generator = `vectors/generator/${path.basename(process.argv[1])}`;
  assert.ok(['generate', 'check'].includes(mode) && flag === '--freedom-browser' && checkout && rest.length === 0,
    `Usage: node ${generator} <generate|check> --freedom-browser <checkout>`);
  const destination = path.join(OUTPUT, filename);
  const committed = fs.existsSync(destination) ? fs.readFileSync(destination, 'utf8') : null;
  assert.ok(mode === 'generate' || committed, `Missing: ${filename}`);
  const reference = loadWalletReference(path.resolve(checkout), generator);
  const built = await build(reference, committed && JSON.parse(committed));
  reference.vault.lockVault();
  const text = JSON.stringify(built, null, 2) + '\n';
  if (mode === 'check') {
    const [a, b] = [committed.split('\n'), text.split('\n')];
    const line = a.findIndex((value, index) => value !== b[index]);
    assert.ok(committed === text, `Byte mismatch: ${filename}, line ${line + 1}:\n- ${a[line]}\n+ ${b[line]}`);
  } else {
    fs.writeFileSync(destination, text);
  }
  console.log(`${mode}: ${filename}`);
}

function main(filename, build) {
  run(filename, build).catch((error) => {
    console.error(error.stack || error);
    process.exitCode = 1;
  });
}

module.exports = { MNEMONICS, capture, main };
