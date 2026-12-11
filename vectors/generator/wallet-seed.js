'use strict';

// BIP-39 passphrases (freedom-browser #1107), from the wallet reference's own
// src/main/identity/derivation.js and vault.js (wallet-reference.js):
// - `seeds`: a mnemonic with a passphrase, its seed, and the keys of each
//   kind `deriveAllKeys`, `deriveUserWallet` and `derivePublisherKey` give.
// - `refused`: passphrases the reference refuses, as UTF-16 code units in
//   hex: none is text UTF-8 or JSON can hold.
// - `vaults`: vault files the reference's `importVault` wrote (random, so
//   kept as they are once made), and what its `unlockVault` and
//   `verifyPassword` answer for each, and for each with the password or the
//   version changed.
// - `contents`: vaults sealed with passworder around a given plaintext, at
//   the version given, for what the version has to say about it.
//
// `deviation: "passphrase-not-text"` marks contents no reference writer
// makes, a passphrase that isn't a string UTF-8 can hold: the reference's
// unlock passes them and every derivation then throws, where the core
// refuses the vault (`core`).

const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { MNEMONICS, capture, main } = require('./wallet-reference');

const UNICODE_PASSWORD = 'Café-🔐-password';
const PASSPHRASES = {
  none: '',
  trezor: 'TREZOR',
  spaces: ' Secret ',
  trimmed: 'Secret',
  lowercase: 'secret',
  sentence: 'correct horse battery staple',
  'accent-composed': 'café',
  'accent-decomposed': 'café',
  // NFKD neither joins a leading mark to the salt's prefix, nor keeps two
  // marks' order.
  'leading-mark': '́x',
  'marks-in-order': 'q̣̇',
  'marks-out-of-order': 'q̣̇',
  compatibility: 'ﬁＡ①㎥',
  hangul: '한글',
  emoji: '🔐',
  controls: 'a\u0000b\t\n\u007f',
  json: '"\\/ </script>',
  long: 'long passphrase '.repeat(20),
};
const SEEDS = [
  ...Object.keys(PASSPHRASES).map((passphrase) => ['abandon-12', passphrase]),
  ...['trezor', 'spaces', 'accent-composed'].flatMap((passphrase) => [['abandon-24', passphrase], ['legal-12', passphrase]]),
];
const INDICES = [0, 1, 2147483647];
const REFUSED = {
  'lone-high': 'x\ud800',
  'lone-low': '\udc00x',
  'reversed-pair': '\udc00\ud800',
};
const VAULTS = [
  { id: 'none', mnemonicId: 'abandon-12', passphrase: '', password: 'testpass1' },
  { id: 'spaces', mnemonicId: 'abandon-12', passphrase: PASSPHRASES.spaces, password: 'testpass1' },
  { id: 'words-24', mnemonicId: 'abandon-24', passphrase: PASSPHRASES.sentence, password: UNICODE_PASSWORD },
  { id: 'escapes', mnemonicId: 'legal-12', passphrase: 'café 🔐 "\\/\n\u0000 ', password: 'testpass1' },
];

const hex = (bytes) => Buffer.from(bytes).toString('hex');
const units = (text) => Array.from({ length: text.length }, (_, i) => text.charCodeAt(i).toString(16).padStart(4, '0')).join('');

function buildSeeds(d) {
  const edKey = (key) => ({ path: key.path, privateKey: hex(key.privateKey), publicKey: hex(key.publicKey) });
  return SEEDS.map(([mnemonicId, passphraseId]) => {
    const passphrase = PASSPHRASES[passphraseId];
    const secret = { mnemonic: MNEMONICS[mnemonicId], passphrase };
    const all = d.deriveAllKeys(secret);
    return {
      id: `${mnemonicId}/${passphraseId}`,
      mnemonic: secret.mnemonic,
      passphrase,
      seed: hex(d.getSeed(secret)),
      userWallets: INDICES.map((index) => d.deriveUserWallet(secret, index)),
      beeWallet: all.beeWallet,
      publisherKeys: INDICES.map((index) => d.derivePublisherKey(secret, index)),
      radicleKey: edKey(all.radicleKey),
      ipfsKey: edKey(all.ipfsKey),
    };
  });
}

function buildRefused(d) {
  return Object.entries(REFUSED).map(([id, passphrase]) => {
    const secret = { mnemonic: MNEMONICS['abandon-12'], passphrase };
    const { error } = capture(() => d.getSeed(secret));
    assert.ok(error, `${id} is refused`);
    return { id, utf16: units(passphrase), error };
  });
}

/** What the reference answers for this vault file and password. */
async function outcomes({ vault, derivation: d }, directory, fileContents, password) {
  fs.writeFileSync(vault.getVaultPath(directory), fileContents, { mode: 0o600 });
  vault.lockVault();
  let unlock;
  try {
    await vault.unlockVault(directory, password, 0);
    const { mnemonic, passphrase } = vault.getSeedSecret();
    const text = typeof passphrase === 'string' && passphrase.isWellFormed();
    unlock = { mnemonic, passphrase: text ? passphrase : null, wallet: capture(() => d.deriveUserWallet({ mnemonic, passphrase }, 0).address) };
  } catch (error) {
    unlock = { error: error.message };
  }
  vault.lockVault();
  let verify;
  try {
    await vault.verifyPassword(directory, password);
    verify = {};
  } catch (error) {
    verify = { error: error.message };
  }
  return { unlock, verify };
}

async function buildVaults(reference, directory, existing) {
  const { vault } = reference;
  const vaults = [];
  for (const [index, config] of VAULTS.entries()) {
    const mnemonic = MNEMONICS[config.mnemonicId];
    let fileContents = existing?.vaults[index].fileContents;
    if (!fileContents) {
      const own = path.join(directory, config.id);
      await vault.importVault(own, config.password, mnemonic, false, config.passphrase);
      fileContents = fs.readFileSync(vault.getVaultPath(own), 'utf8');
    }
    const outer = JSON.parse(fileContents);
    assert.equal(fileContents, JSON.stringify(outer, null, 2), 'Vault file bytes/format');
    assert.deepEqual(Object.keys(outer), ['version', 'encrypted', 'createdAt']);
    assert.equal(outer.version, config.passphrase ? 2 : 1);
    const payload = JSON.parse(outer.encrypted);
    assert.deepEqual(payload.keyMetadata, { algorithm: 'PBKDF2', params: { iterations: 900000 } });
    const at = (version) => JSON.stringify({ ...outer, version }, null, 2);
    const edits = [['as-written', fileContents, config.password], ['wrong-password', fileContents, `${config.password}-wrong`]];
    for (const version of [1, 2, 3, '2', undefined]) {
      if (version !== outer.version) edits.push([`version-${JSON.stringify(version)}`, at(version), config.password]);
    }
    const cases = [];
    for (const [id, contents, password] of edits) {
      const answer = await outcomes(reference, directory, contents, password);
      cases.push({ id, password, ...(contents === fileContents ? {} : { fileContents: contents }), ...answer });
    }
    assert.deepEqual([cases[0].unlock.mnemonic, cases[0].unlock.passphrase, cases[0].verify], [mnemonic, config.passphrase, {}]);
    vaults.push({ id: config.id, mnemonic, passphrase: config.passphrase, fileContents, payload: { iv: payload.iv, salt: payload.salt }, cases });
  }
  return vaults;
}

const CONTENTS = [
  ['v1-empty', 1, { passphrase: '' }], ['v1-null', 1, { passphrase: null }], ['v1-passphrase', 1, { passphrase: 'x' }],
  ['v2-passphrase', 2, { passphrase: 'x', other: 1 }], ['v2-empty', 2, { passphrase: '' }], ['v2-null', 2, { passphrase: null }], ['v2-none', 2, {}],
  // The version is checked before the words are.
  ['v1-bad-words-passphrase', 1, { mnemonic: 'zoo', passphrase: 'x' }], ['v2-bad-words', 2, { mnemonic: 'zoo', passphrase: 'x' }],
  ['v2-bad-words-none', 2, { mnemonic: 'zoo' }], ['v1-not-an-object', 1, 5], ['v2-not-an-object', 2, 5],
  ['v1-number', 1, { passphrase: 5 }], ['v2-number', 2, { passphrase: 5 }], ['v2-lone-surrogate', 2, { passphrase: '\ud800x' }],
];

async function buildContents(reference, directory, existing) {
  const password = 'testpass1';
  const parameters = { algorithm: 'PBKDF2', params: { iterations: 1000 } };
  const built = [];
  for (const [index, [id, version, fields]] of CONTENTS.entries()) {
    const plaintext = typeof fields === 'object' ? { mnemonic: MNEMONICS['abandon-12'], ...fields } : fields;
    const fileContents = existing?.contents[index].fileContents ?? JSON.stringify({
      version,
      encrypted: await reference.passworder.encrypt(password, plaintext, undefined, undefined, parameters),
      createdAt: '2026-12-11T10:00:00.000Z',
    }, null, 2);
    assert.deepEqual(await reference.passworder.decrypt(password, JSON.parse(fileContents).encrypted), plaintext);
    const answer = await outcomes(reference, directory, fileContents, password);
    // Unlocked, and then no key can be derived.
    const unusable = answer.unlock.wallet?.error !== undefined;
    built.push({ id, password, fileContents, ...answer,
      ...(unusable ? { deviation: 'passphrase-not-text', core: { error: `Vault version ${version} does not match its contents` } } : {}) });
  }
  assert.deepEqual(built.filter((item) => item.deviation).map((item) => item.id), ['v1-number', 'v2-lone-surrogate']);
  return built;
}

async function build(reference, existing) {
  const directory = fs.mkdtempSync(path.join(os.tmpdir(), 'freedom-core-wallet-seed-'));
  try {
    return {
      meta: reference.meta,
      seeds: buildSeeds(reference.derivation),
      refused: buildRefused(reference.derivation),
      vaults: await buildVaults(reference, directory, existing),
      contents: await buildContents(reference, directory, existing),
    };
  } finally {
    fs.rmSync(directory, { recursive: true, force: true });
  }
}

main('wallet-seed.json', build);
