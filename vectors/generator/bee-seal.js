'use strict';

// Design 0013's 5.4c (PRF-7f): Bee's keystore password as freedom-browser#946
// keeps it, which the core reads as migration input (PRF-7h's
// `nodes.adopt_bee_password`): a seal record main opened, checked against
// keys/swarm.key, and a config.yaml `password:` line the core decodes itself,
// as Ant's serde_yaml would. From the stores reference's own
// src/main/swarm/ant-keystore-password.js and ant-config-password.js, and
// ant-config-password.js's fixture of serde_yaml verdicts
// (src/main/swarm/__fixtures__/ant-config-password.serde-yaml.json). All
// three are byte for byte integration/rust-core's at 25801e8c2; `meta.files`
// holds each one's git blob id, so a later head can be compared with
// `git rev-parse <commit>:<path>`.
//
// How the reference runs: ant-keystore-password.js is loaded once, whole,
// through naming.js's harness, with `require('electron')` answered by a stub
// whose `safeStorage` is each run's (below). private-files.js, Node's fs and
// crypto are the real ones, over a fresh owner-only data directory per run,
// so readSeal reads the seal file's bytes as main reads them. readSeal isn't
// exported: the harness appends `module.exports.__internals = { readSeal }`
// to the source, which it otherwise leaves as it is, and every record's
// verdict is also taken end to end, through unsealPassword. process.platform
// is set for each run (linux, darwin, win32), as the reference's own tests
// set it: on Linux only a keyring's ciphertext (`v11`, `v12`) is opened, on
// the others any. ant-config-password.js requires nothing.
//
// What the reference decides, and the generator records:
// - `keystores`: fixtures/bee-keystores.json's two keystores, as
//   keys/swarm.key holds them, each with keystoreDigestOf's SHA-256 and the
//   password that opens it;
// - `seals`: the records sealPassword writes (`encodeSeal`) for a keystore
//   and for none, under each prefix, and where it writes none;
// - `records`: seal files (main's records, and variants of them, valid and
//   not), each with readSeal's reading, the keystores it binds to, and
//   unsealPassword's verdict with no keystore and with each keystore, on
//   each platform;
// - `runs`: unsealPassword in the worlds a record doesn't make: no seal, no
//   safeStorage, no keyring, a rotated keychain key, a keystore replaced
//   while the keychain answers;
// - `config_password`: readConfigPassword over every case of the fixture,
//   beside the fixture's serde_yaml verdict, and over texts of the
//   generator's own (`extra`) for branches the fixture doesn't reach.
//
// What the design adds: a record nested deeper than fc-json reads (512
// levels) is not a seal for the core (`deviation: json-depth`, `core`), where
// the reference parses it.

const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const Module = require('node:module');
const { loadWithInternals } = require('./naming');

const KEYSTORE_MODULE = 'src/main/swarm/ant-keystore-password.js';
const CONFIG_MODULE = 'src/main/swarm/ant-config-password.js';
const FIXTURE = 'src/main/swarm/__fixtures__/ant-config-password.serde-yaml.json';
const SEALED_FILE = 'keystore-password.sealed';
const PLATFORMS = ['linux', 'darwin', 'win32'];
// The binding check's own refusal; on darwin and win32 nothing comes before
// it but the parse, so a record binds to a world wherever this isn't the
// darwin verdict.
const OTHER_KEYSTORE = 'the seal belongs to another keystore';
const NOT_A_SEAL = 'not a seal record';
// What ant-manager.js mints for a node with no keystore (32 random bytes in
// hex), fixed here.
const MINTED = '0123456789abcdef'.repeat(4);
// fc-json's MAX_DEPTH (design 0003).
const CORE_MAX_DEPTH = 512;

const SAFE_STORAGE = 'Electron\'s safeStorage stands in as the reference\'s own tests stub it (ant-keystore-password.test.js, `fakeSafeStorage`): `isAsyncEncryptionAvailable()` answers true (false in a run with `storage.available: false`; a run with `storage.missing` has no safeStorage at all); `encryptStringAsync(text)` gives the ASCII bytes of a prefix (`v11` unless the run says another) followed by the UTF-8 bytes of `text` in lowercase hex; `decryptStringAsync(bytes)` opens bytes of the form `v1[012](hex pairs)*` to `{ result: the UTF-8 text of the pairs, shouldReEncrypt }` (true only in a `rotated` run) and throws `Error while decrypting the ciphertext` for any other, as a seal under another key does. The prefix is the one part Chromium\'s OSCrypt ciphertext the reference reads (`v10`: Linux\'s fixed fallback key, and the keyed one on macOS and Windows; `v11`: the Secret Service\'s or KWallet\'s; `v12`: the Secret Portal\'s); the rest is opaque to it, and the core never opens a ciphertext: main does, and sends the password.';

const FORMATS = {
  keystores: '`fixtures/bee-keystores.json`\'s keystores by `id`: `text`, keys/swarm.key\'s bytes as UTF-8, `sha256`, `keystoreDigestOf` over a data directory holding it (the SHA-256 of those bytes, lowercase hex), and the `password` that opens it. A world `none` has no keys/swarm.key.',
  seals: 'What `sealPassword(dataDir, password)` writes under keys/: `keystore` (an id, or null for none), the `password` sealed, the safeStorage `prefix` and the `platform`; `sealed`, its answer, and `record`, the text of keys/keystore-password.sealed after it (null where it wrote none).',
  records: 'A seal file: `text`, as main reads it (`buffer.toString(\'utf-8\')`), or, where the bytes aren\'t UTF-8, its bytes in `hex` too, which Node decodes with U+FFFD for each invalid sequence; `from`, the seal its members come from. `read_seal`: readSeal\'s reading of the bytes, `ciphertext` (the base64 decoded, in hex) and `keystore_sha256` (lowercase hex, or null for a seal made with no keystore), or its `error`. `binds`: the worlds (`none` or a keystore id) whose keys/swarm.key the record\'s digest names: those where unsealPassword gets past its check that the seal belongs to the keystore. `unseal`: unsealPassword(dataDir) over the file, in each world, on each platform: `password` (the string it answers, or null), or `refused`, the message of the cause of its KeystorePasswordUnavailableError (code ANT_KEYSTORE_PASSWORD_UNAVAILABLE, message "Swarm key needs re-injecting: unlock your vault"; null for none). Where the core reads it otherwise, `deviation` names the row and `core` is its reading (null: not a seal).',
  runs: 'unsealPassword(dataDir) in worlds a seal file alone doesn\'t make: `keystore` (an id, or null), `seal` (a record\'s id, or null for no file), `storage` (the stub\'s changes: `missing`, no safeStorage; `available: false`; `rotated`, the keychain asks for the password again, sealed under `reseal_prefix`; `on_decrypt`, keys/swarm.key replaced by another keystore, or removed (null), when the keychain is first asked). On each platform: the `verdict` (as `records`), how many times the keychain was asked to open a ciphertext (`decrypts`), and the seal file\'s text after it (`record_after`, null when gone).',
  config_password: 'readConfigPassword(text): `none` (no password key, or a null one), `value` (the decoded password) or `raw` (a line it doesn\'t decode, which main keeps exactly as it is for Ant to read; `line` is that line). `cases`: every case of the fixture, in its order, with its own members (`text`; `serdeYaml`, what Ant v0.5.77\'s BeeConfig makes of the text through serde_yaml: `value`, `none` or `error`; `written`, where the text is what Freedom writes for that password) and the reference\'s `decoded`. `extra`: texts of the generator\'s own, for branches the fixture doesn\'t reach, with `decoded` alone (no serde_yaml verdict).',
};

const hex = (bytes) => Buffer.from(bytes).toString('hex');
/** A file's git blob id, as `git rev-parse <commit>:<path>` prints it. */
const blobId = (bytes) => crypto.createHash('sha1').update(`blob ${bytes.length}\0`).update(bytes).digest('hex');

/** The stub safeStorage of a run (SAFE_STORAGE above). */
function safeStorageStub(storage, world) {
  return {
    isAsyncEncryptionAvailable: async () => storage.available !== false,
    encryptStringAsync: async (text) =>
      Buffer.from(`${world.prefix}${Buffer.from(text, 'utf8').toString('hex')}`, 'latin1'),
    decryptStringAsync: async (bytes) => {
      world.decrypts += 1;
      if (world.decrypts === 1 && storage.on_decrypt !== undefined) world.onDecrypt();
      const text = Buffer.from(bytes).toString('latin1');
      if (!/^v1[012](?:[0-9a-f]{2})*$/.test(text)) throw new Error('Error while decrypting the ciphertext');
      return { result: Buffer.from(text.slice(3), 'hex').toString('utf8'), shouldReEncrypt: storage.rotated === true };
    },
  };
}

/** Runs `fn` with process.platform set to `platform`, console.warn silenced. */
async function onPlatform(platform, fn) {
  const descriptor = Object.getOwnPropertyDescriptor(process, 'platform');
  const warn = console.warn;
  Object.defineProperty(process, 'platform', { ...descriptor, value: platform });
  console.warn = () => {};
  try {
    return await fn();
  } finally {
    Object.defineProperty(process, 'platform', descriptor);
    console.warn = warn;
  }
}

function verdictOf(error) {
  if (error?.name === 'KeystorePasswordUnavailableError') {
    assert.equal(error.code, 'ANT_KEYSTORE_PASSWORD_UNAVAILABLE');
    assert.equal(error.message, 'Swarm key needs re-injecting: unlock your vault');
    return { refused: error.cause ? String(error.cause.message) : null };
  }
  // Nothing else is expected: kept, so a change shows.
  return { threw: { name: String(error?.name), message: String(error?.message ?? error) } };
}

function harness(checkout, keystores) {
  // The stub the loaded module's lazy `require('electron')` reaches.
  const electron = { safeStorage: undefined };
  const mod = loadWithInternals(checkout, KEYSTORE_MODULE, ['readSeal'], { electron });
  const scratch = fs.mkdtempSync(path.join(os.tmpdir(), 'freedom-bee-seal-'));
  let next = 0;

  /** A fresh data directory with keys/, swarm.key and the seal file as given. */
  function dataDir(keystore, sealBytes) {
    const dir = path.join(scratch, String(next++));
    fs.mkdirSync(path.join(dir, 'keys'), { recursive: true, mode: 0o700 });
    fs.chmodSync(dir, 0o700);
    if (keystore !== null) fs.writeFileSync(path.join(dir, 'keys', 'swarm.key'), keystores.get(keystore).text, { mode: 0o600 });
    if (sealBytes !== null) fs.writeFileSync(path.join(dir, 'keys', SEALED_FILE), sealBytes, { mode: 0o600 });
    return dir;
  }

  const sealText = (dir) => {
    const file = path.join(dir, 'keys', SEALED_FILE);
    return fs.existsSync(file) ? fs.readFileSync(file).toString('utf8') : null;
  };

  /** unsealPassword over a fresh directory: its verdict, the keychain's opens, the seal after. */
  async function unseal({ keystore, sealBytes, platform, storage = {} }) {
    const dir = dataDir(keystore, sealBytes);
    const world = {
      prefix: storage.reseal_prefix ?? 'v11',
      decrypts: 0,
      onDecrypt: () => {
        const target = path.join(dir, 'keys', 'swarm.key');
        if (storage.on_decrypt === null) fs.rmSync(target);
        else fs.writeFileSync(target, keystores.get(storage.on_decrypt).text, { mode: 0o600 });
      },
    };
    electron.safeStorage = storage.missing ? undefined : safeStorageStub(storage, world);
    const verdict = await onPlatform(platform, async () => {
      try {
        return { password: await mod.unsealPassword(dir) };
      } catch (error) {
        return verdictOf(error);
      }
    });
    electron.safeStorage = undefined;
    return { verdict, decrypts: world.decrypts, recordAfter: sealText(dir) };
  }

  /** sealPassword over a fresh directory: its answer and the record it wrote. */
  async function seal({ keystore, password, prefix, platform }) {
    const dir = dataDir(keystore, null);
    const world = { prefix, decrypts: 0 };
    electron.safeStorage = safeStorageStub({}, world);
    const sealed = await onPlatform(platform, () => mod.sealPassword(dir, password));
    electron.safeStorage = undefined;
    return { sealed, record: sealText(dir) };
  }

  /** readSeal over the bytes, through a keys/ handle that holds only them. */
  function readSeal(bytes) {
    try {
      const record = mod.__internals.readSeal({ read: () => Buffer.from(bytes) }, SEALED_FILE);
      return { ciphertext: hex(record.ciphertext), keystore_sha256: record.keystoreSha256 };
    } catch (error) {
      return { error: String(error.message) };
    }
  }

  /** keystoreDigestOf over a data directory holding the keystore. */
  const digestOf = (keystore) => mod.keystoreDigestOf(dataDir(keystore, null));

  return { unseal, seal, readSeal, digestOf, close: () => fs.rmSync(scratch, { recursive: true, force: true }) };
}

/** The seal records sealPassword writes. */
function sealCases(keystores) {
  const password = (id) => keystores.get(id).password;
  return [
    { id: 'sealed-ascii', keystore: 'ascii', password: password('ascii'), prefix: 'v11', platform: 'linux' },
    { id: 'sealed-unicode-nfc', keystore: 'unicode-nfc', password: password('unicode-nfc'), prefix: 'v11', platform: 'linux' },
    // A node with no keystore: the password ant-manager.js mints, sealed
    // with a null digest (design 0013's T4).
    { id: 'sealed-none', keystore: null, password: MINTED, prefix: 'v11', platform: 'linux' },
    { id: 'sealed-v12', keystore: 'ascii', password: password('ascii'), prefix: 'v12', platform: 'linux' },
    { id: 'sealed-v10-darwin', keystore: 'ascii', password: password('ascii'), prefix: 'v10', platform: 'darwin' },
    { id: 'sealed-v10-win32', keystore: 'unicode-nfc', password: password('unicode-nfc'), prefix: 'v10', platform: 'win32' },
    // Linux's fixed fallback key: no keyring, so nothing is sealed.
    { id: 'unsealed-v10-linux', keystore: 'ascii', password: password('ascii'), prefix: 'v10', platform: 'linux' },
  ];
}

/** Seal files: main's records and variants of their members, valid and not. */
function recordCases(seals) {
  const record = (id) => JSON.parse(seals.get(id).record);
  const { ciphertext: C, keystoreSha256: D } = record('sealed-ascii');
  const v11Empty = Buffer.from('v11', 'latin1').toString('base64');
  const v11Bad = Buffer.from('v11zz', 'latin1').toString('base64');
  const upper = D.toUpperCase();
  const letter = D.search(/[a-f]/);
  const oneUpper = `${D.slice(0, letter)}${D[letter].toUpperCase()}${D.slice(letter + 1)}`;
  const escapedDigest = D.replace(/[a-f]/g, (c) => `\\u00${c.charCodeAt(0).toString(16)}`);
  const deep = (depth) => '['.repeat(depth) + ']'.repeat(depth);
  const text = (t, from = 'sealed-ascii') => ({ text: t, from });
  const members = (m, from = 'sealed-ascii') => text(JSON.stringify(m), from);
  return [
    // As main writes them.
    { id: 'sealed-ascii', ...text(seals.get('sealed-ascii').record) },
    { id: 'sealed-unicode-nfc', ...text(seals.get('sealed-unicode-nfc').record, 'sealed-unicode-nfc') },
    { id: 'sealed-none', ...text(seals.get('sealed-none').record, 'sealed-none') },
    { id: 'sealed-v12', ...text(seals.get('sealed-v12').record, 'sealed-v12') },
    { id: 'sealed-v10-darwin', ...text(seals.get('sealed-v10-darwin').record, 'sealed-v10-darwin') },
    // The same members in other forms JSON.parse reads alike.
    { id: 'pretty', ...text(JSON.stringify(record('sealed-ascii'), null, 2)) },
    { id: 'trailing-newline', ...text(`${seals.get('sealed-ascii').record}\n`) },
    { id: 'surrounding-whitespace', ...text(` \t\r\n${seals.get('sealed-ascii').record}\r\n \t`) },
    { id: 'reordered', ...text(`{"keystoreSha256":"${D}","ciphertext":"${C}","version":2}`) },
    { id: 'extra-member', ...text(`{"version":2,"ciphertext":"${C}","keystoreSha256":"${D}","note":{"a":[1,null]}}`) },
    { id: 'duplicate-version-last-2', ...text(`{"version":1,"ciphertext":"${C}","keystoreSha256":"${D}","version":2}`) },
    { id: 'duplicate-digest-last-valid', ...text(`{"version":2,"ciphertext":"${C}","keystoreSha256":"${upper}","keystoreSha256":"${D}"}`) },
    { id: 'version-2.0', ...text(`{"version":2.0,"ciphertext":"${C}","keystoreSha256":"${D}"}`) },
    { id: 'version-2e0', ...text(`{"version":2e0,"ciphertext":"${C}","keystoreSha256":"${D}"}`) },
    { id: 'version-20E-1', ...text(`{"version":20E-1,"ciphertext":"${C}","keystoreSha256":"${D}"}`) },
    { id: 'version-2.0000000000000001', ...text(`{"version":2.0000000000000001,"ciphertext":"${C}","keystoreSha256":"${D}"}`) },
    { id: 'version-1.9999999999999999', ...text(`{"version":1.9999999999999999,"ciphertext":"${C}","keystoreSha256":"${D}"}`) },
    { id: 'escaped-key', ...text(`{"\\u0076ersion":2,"ciphertext":"${C}","keystore\\u0053ha256":"${D}"}`) },
    { id: 'escaped-digest', ...text(`{"version":2,"ciphertext":"${C}","keystoreSha256":"${escapedDigest}"}`) },
    { id: 'null-digest-spaced', ...text(`{ "version" : 2 , "ciphertext" : "${record('sealed-none').ciphertext}" , "keystoreSha256" : null }`, 'sealed-none') },
    // A string ciphertext, whatever it holds: readSeal decodes base64
    // leniently, and only the keychain (or Linux's prefix check) refuses it.
    { id: 'ciphertext-empty', ...members({ version: 2, ciphertext: '', keystoreSha256: D }) },
    { id: 'ciphertext-empty-password', ...members({ version: 2, ciphertext: v11Empty, keystoreSha256: D }) },
    { id: 'ciphertext-undecryptable', ...members({ version: 2, ciphertext: v11Bad, keystoreSha256: D }) },
    { id: 'ciphertext-not-base64', ...members({ version: 2, ciphertext: '!!!', keystoreSha256: D }) },
    { id: 'ciphertext-unpadded', ...members({ version: 2, ciphertext: C.replace(/=+$/, ''), keystoreSha256: D }) },
    { id: 'ciphertext-lone-surrogate', ...text(`{"version":2,"ciphertext":"\\ud800","keystoreSha256":"${D}"}`) },
    {
      id: 'ciphertext-invalid-utf8',
      from: 'sealed-ascii',
      bytes: Buffer.concat([
        Buffer.from(`{"version":2,"ciphertext":"${C}`, 'latin1'),
        Buffer.from([0xff, 0xc3, 0x28, 0xe2, 0x82, 0xf0, 0x9f, 0x92]),
        Buffer.from(`","keystoreSha256":"${D}"}`, 'latin1'),
      ]),
    },
    // Not a seal record.
    { id: 'empty', ...text('') },
    { id: 'whitespace', ...text(' \n') },
    { id: 'not-json', ...text('not a seal') },
    // The record before #946 bound it to a keystore: the base64 ciphertext alone.
    { id: 'bare-base64', ...text(C) },
    { id: 'byte-order-mark', from: 'sealed-ascii', bytes: Buffer.concat([Buffer.from([0xef, 0xbb, 0xbf]), Buffer.from(seals.get('sealed-ascii').record, 'latin1')]) },
    { id: 'truncated', ...text(seals.get('sealed-ascii').record.slice(0, -1)) },
    { id: 'trailing-text', ...text(`${seals.get('sealed-ascii').record}x`) },
    { id: 'two-records', ...text(`${seals.get('sealed-ascii').record}${seals.get('sealed-ascii').record}`) },
    { id: 'invalid-utf8-between-tokens', from: 'sealed-ascii', bytes: Buffer.concat([Buffer.from('{"version":2,', 'latin1'), Buffer.from([0xff]), Buffer.from(`"ciphertext":"${C}","keystoreSha256":"${D}"}`, 'latin1')]) },
    { id: 'json-null', ...text('null') },
    { id: 'json-number-2', ...text('2') },
    { id: 'json-string', ...text(JSON.stringify(seals.get('sealed-ascii').record)) },
    { id: 'json-true', ...text('true') },
    { id: 'json-array', ...text(`[${seals.get('sealed-ascii').record}]`) },
    { id: 'version-missing', ...members({ ciphertext: C, keystoreSha256: D }) },
    { id: 'version-1', ...members({ version: 1, ciphertext: C, keystoreSha256: D }) },
    { id: 'version-3', ...members({ version: 3, ciphertext: C, keystoreSha256: D }) },
    { id: 'version-string', ...members({ version: '2', ciphertext: C, keystoreSha256: D }) },
    { id: 'version-null', ...members({ version: null, ciphertext: C, keystoreSha256: D }) },
    { id: 'version-true', ...members({ version: true, ciphertext: C, keystoreSha256: D }) },
    { id: 'version-2.5', ...members({ version: 2.5, ciphertext: C, keystoreSha256: D }) },
    { id: 'version-negative', ...members({ version: -2, ciphertext: C, keystoreSha256: D }) },
    { id: 'version-array', ...members({ version: [2], ciphertext: C, keystoreSha256: D }) },
    { id: 'duplicate-version-last-1', ...text(`{"version":2,"ciphertext":"${C}","keystoreSha256":"${D}","version":1}`) },
    { id: 'version-in-prototype', ...text(`{"__proto__":{"version":2},"ciphertext":"${C}","keystoreSha256":"${D}"}`) },
    { id: 'ciphertext-missing', ...members({ version: 2, keystoreSha256: D }) },
    { id: 'ciphertext-number', ...members({ version: 2, ciphertext: 7, keystoreSha256: D }) },
    { id: 'ciphertext-null', ...members({ version: 2, ciphertext: null, keystoreSha256: D }) },
    { id: 'ciphertext-array', ...members({ version: 2, ciphertext: [C], keystoreSha256: D }) },
    { id: 'ciphertext-object', ...members({ version: 2, ciphertext: { base64: C }, keystoreSha256: D }) },
    { id: 'digest-missing', ...members({ version: 2, ciphertext: C }) },
    { id: 'digest-uppercase', ...members({ version: 2, ciphertext: C, keystoreSha256: upper }) },
    { id: 'digest-one-uppercase', ...members({ version: 2, ciphertext: C, keystoreSha256: oneUpper }) },
    { id: 'digest-63', ...members({ version: 2, ciphertext: C, keystoreSha256: D.slice(1) }) },
    { id: 'digest-65', ...members({ version: 2, ciphertext: C, keystoreSha256: `${D}0` }) },
    { id: 'digest-0x', ...members({ version: 2, ciphertext: C, keystoreSha256: `0x${D}` }) },
    { id: 'digest-trailing-newline', ...members({ version: 2, ciphertext: C, keystoreSha256: `${D}\n` }) },
    { id: 'digest-leading-space', ...members({ version: 2, ciphertext: C, keystoreSha256: ` ${D.slice(1)}` }) },
    { id: 'digest-non-hex', ...members({ version: 2, ciphertext: C, keystoreSha256: `${D.slice(1)}g` }) },
    { id: 'digest-empty', ...members({ version: 2, ciphertext: C, keystoreSha256: '' }) },
    { id: 'digest-number', ...members({ version: 2, ciphertext: C, keystoreSha256: 0 }) },
    { id: 'digest-false', ...members({ version: 2, ciphertext: C, keystoreSha256: false }) },
    { id: 'digest-array', ...members({ version: 2, ciphertext: C, keystoreSha256: [D] }) },
    { id: 'digest-string-null', ...members({ version: 2, ciphertext: C, keystoreSha256: 'null' }) },
    { id: 'digest-base64', ...members({ version: 2, ciphertext: C, keystoreSha256: Buffer.from(D, 'hex').toString('base64') }) },
    // Deeper than fc-json reads: the reference parses it, the core doesn't.
    {
      id: 'deep-extra-member',
      ...text(`{"version":2,"ciphertext":"${C}","keystoreSha256":"${D}","deep":${deep(CORE_MAX_DEPTH + 1)}}`),
      deviation: 'json-depth',
      core: null,
    },
  ];
}

/** unsealPassword in the worlds a record alone doesn't make. */
const RUN_CASES = [
  { id: 'no-seal', keystore: 'ascii', seal: null },
  { id: 'no-seal-no-keystore', keystore: null, seal: null },
  { id: 'no-safe-storage', keystore: 'ascii', seal: 'sealed-ascii', storage: { missing: true } },
  // safeStorage is asked for before the record is read.
  { id: 'no-safe-storage-not-a-seal', keystore: 'ascii', seal: 'not-json', storage: { missing: true } },
  { id: 'no-keyring', keystore: 'ascii', seal: 'sealed-ascii', storage: { available: false } },
  { id: 'no-keyring-no-keystore', keystore: null, seal: 'sealed-none', storage: { available: false } },
  { id: 'rotated', keystore: 'ascii', seal: 'sealed-ascii', storage: { rotated: true, reseal_prefix: 'v12' } },
  { id: 'rotated-no-keystore', keystore: null, seal: 'sealed-none', storage: { rotated: true, reseal_prefix: 'v12' } },
  { id: 'keystore-replaced-while-opening', keystore: 'ascii', seal: 'sealed-ascii', storage: { on_decrypt: 'unicode-nfc' } },
  { id: 'keystore-removed-while-opening', keystore: 'ascii', seal: 'sealed-ascii', storage: { on_decrypt: null } },
  // A keystore antd made while a null-digest seal was being opened.
  { id: 'keystore-appears-while-opening', keystore: null, seal: 'sealed-none', storage: { on_decrypt: 'ascii' } },
];

const line = (text) => `api-addr: 127.0.0.1:1633\n${text}\ndata-dir: /x\n`;
const BS = '\\';

/** readConfigPassword's own texts, for branches the fixture doesn't reach. */
const EXTRA_CASES = [
  ['empty-text', ''],
  ['crlf', 'api-addr: 127.0.0.1:1633\r\npassword: crlf-value\r\ndata-dir: /x\r\n'],
  ['crlf-quoted', 'password: "quoted" # c\r\ndata-dir: /x\r\n'],
  ['crlf-continued', 'password: first\r\n  second\r\n'],
  ['lone-cr-in-value', 'password: a\rb\n'],
  ['lone-cr-mapping', 'password: a\rb: c\n'],
  ['cr-only-file', 'api-addr: 127.0.0.1:1633\rpassword: cr\rdata-dir: /x\r'],
  // A lone \r at the end of the text: /\r?\n/ takes a \r only with its \n,
  // so it stays in the line; a file ending in CRLF for contrast.
  ['eof-lone-cr', 'password: value\r'],
  ['eof-lone-cr-null', 'password: null\r'],
  ['eof-lone-cr-empty', 'password:\r'],
  ['eof-lone-cr-quoted', 'password: "quoted"\r'],
  ['eof-lone-cr-after-lines', 'api-addr: 127.0.0.1:1633\npassword: value\r'],
  ['eof-crlf', 'password: value\r\n'],
  ['eof-crlf-null', 'password: null\r\n'],
  ['no-final-newline', 'password: last'],
  ['last-line', 'api-addr: 127.0.0.1:1633\npassword: last\n'],
  ['tab-after-colon', line('password:\tvalue')],
  ['tab-before-colon', line('password\t: value')],
  ['no-space-after-colon', line('password:x')],
  ['no-space-quoted', line('password:"x"')],
  ['indented-key', line('  password: indented')],
  ['longer-key', line('passwords: other')],
  ['single-quoted-key-only', line("'password': only")],
  ['quoted-key-then-plain', 'password: one\n"password": two\n'],
  ['next-line-comment', 'password: v\n  # a comment\n'],
  ['next-line-blank-indented', 'password: v\n   \n'],
  ['next-line-tab', 'password: v\n\tmore\n'],
  ['next-line-nbsp', 'password: v\n \u00a0x\n'],
  ['next-line-bom', 'password: v\n \ufeffx\n'],
  ['next-line-nel', 'password: v\n \u0085x\n'],
  ['next-line-ideographic-space', 'password: v\n \u3000x\n'],
  ['next-line-unindented', 'password: v\nnext: key\n'],
  ['nel-in-line', line('password: a\u0085b')],
  ['ps-in-line', line('password: a\u2029b')],
  ['plain-dash', line('password: -')],
  ['plain-dash-space', line('password: - x')],
  ['plain-question', line('password: ?')],
  ['plain-colon', line('password: :')],
  ['plain-colon-tab', line('password: :\tx')],
  ['plain-trailing-colon', line('password: x:')],
  ['plain-colon-inside', line('password: a:b')],
  ['plain-colon-tab-inside', line('password: a:\tb')],
  ['plain-comment-tab', line('password: a\t#b')],
  ['plain-empty-comment', line('password: a #')],
  ['plain-hash-then-comment', line('password: a#b c #d')],
  ['plain-percent', line('password: %x')],
  ['plain-at', line('password: @x')],
  ['plain-backtick', line('password: `x')],
  ['plain-comma', line('password: ,x')],
  ['plain-bang', line('password: !x')],
  ['plain-tilde-word', line('password: ~x')],
  ['plain-null-comment', line('password: null # c')],
  ['plain-tilde-comment', line('password: ~ # c')],
  ['plain-mixed-null', line('password: NuLL')],
  ['plain-nbsp-end', line('password: x\u00a0')],
  ['plain-nbsp-start', line('password: \u00a0x')],
  ['plain-astral', line('password: \ud83d\udd10key')],
  ['double-astral', line('password: "\ud83d\udd10"')],
  ['double-uppercase-hex', line(`password: "${BS}u00E9${BS}x4A"`)],
  ['double-max-code-point', line(`password: "${BS}U0010FFFF"`)],
  ['double-past-max', line(`password: "${BS}U00110000"`)],
  ['double-surrogate-pair', line(`password: "${BS}uD83D${BS}uDE00"`)],
  ['double-short-hex', line(`password: "${BS}x4"`)],
  ['double-non-hex', line(`password: "${BS}x4g"`)],
  ['double-escaped-tab', line(`password: "a${BS}\tb"`)],
  ['double-escaped-space', line(`password: "a${BS} b"`)],
  ['double-backslash-at-end', line(`password: "abc${BS}`)],
  ['double-escaped-quote-at-end', line(`password: "abc${BS}"`)],
  ['double-trailer-cr', 'password: "x" #c\rd\n'],
  ['double-trailer-tab', line('password: "x"\t')],
  ['single-doubled-only', line("password: ''''")],
  ['single-doubled-at-end', line("password: 'a''")],
  ['single-trailer-text', line("password: 'a' b")],
  ['single-trailer-comment', line("password: 'a'\t#c")],
];

/** keys/swarm.key's keystores, from fixtures/bee-keystores.json. */
function keystoresOf(beeKeystores) {
  const map = new Map();
  for (const fixture of beeKeystores.fixtures) {
    map.set(fixture.id, { id: fixture.id, text: fixture.keystore, password: fixture.password });
  }
  assert.deepEqual([...map.keys()], ['ascii', 'unicode-nfc']);
  return map;
}

async function buildBeeSeal(checkout, meta, beeKeystores) {
  const files = Object.fromEntries([KEYSTORE_MODULE, CONFIG_MODULE, FIXTURE]
    .map((rel) => [rel, blobId(fs.readFileSync(path.join(checkout, rel)))]));
  const keystores = keystoresOf(beeKeystores);
  // The harness's require hook only lasts while these vectors are built.
  const load = Module._load;
  const h = harness(checkout, keystores);
  try {
    for (const keystore of keystores.values()) {
      keystore.sha256 = h.digestOf(keystore.id);
      assert.equal(keystore.sha256, crypto.createHash('sha256').update(keystore.text, 'utf8').digest('hex'));
    }
    assert.equal(h.digestOf(null), null);
    const worlds = ['none', ...keystores.keys()];
    const keystoreOf = (world) => (world === 'none' ? null : world);

    const seals = new Map();
    for (const c of sealCases(keystores)) {
      const { sealed, record } = await h.seal(c);
      assert.equal(sealed, c.id !== 'unsealed-v10-linux', `sealPassword: ${c.id}`);
      seals.set(c.id, { ...c, sealed, record });
    }

    const records = [];
    const bytesOf = new Map();
    for (const c of recordCases(seals)) {
      const bytes = c.bytes ?? Buffer.from(c.text, 'utf8');
      bytesOf.set(c.id, bytes);
      const entry = { id: c.id, text: bytes.toString('utf8') };
      if (c.bytes) entry.hex = hex(bytes);
      else assert.equal(Buffer.from(entry.text, 'utf8').compare(bytes), 0);
      entry.from = c.from;
      entry.read_seal = h.readSeal(bytes);
      entry.unseal = {};
      for (const world of worlds) {
        entry.unseal[world] = {};
        for (const platform of PLATFORMS) {
          const { verdict } = await h.unseal({ keystore: keystoreOf(world), sealBytes: bytes, platform });
          entry.unseal[world][platform] = verdict;
        }
      }
      // Where readSeal refuses, every run refuses with its error; where it
      // reads a record, the record binds to the world its digest names.
      if (entry.read_seal.error !== undefined) {
        assert.equal(entry.read_seal.error, NOT_A_SEAL);
        for (const world of worlds) for (const platform of PLATFORMS) {
          assert.deepEqual(entry.unseal[world][platform], { refused: NOT_A_SEAL }, `${c.id}: ${world} ${platform}`);
        }
        entry.binds = [];
      } else {
        entry.binds = worlds.filter((world) => entry.unseal[world].darwin.refused !== OTHER_KEYSTORE);
        const named = worlds.filter((world) =>
          entry.read_seal.keystore_sha256 === (world === 'none' ? null : keystores.get(world).sha256));
        assert.deepEqual(entry.binds, named, `${c.id}: binds`);
        assert.equal(entry.binds.length, 1, `${c.id}: one world`);
      }
      if (c.deviation) {
        entry.deviation = c.deviation;
        entry.core = c.core;
      }
      records.push(entry);
    }

    const runs = [];
    for (const c of RUN_CASES) {
      const entry = { id: c.id, keystore: c.keystore, seal: c.seal, storage: c.storage ?? {}, results: {} };
      for (const platform of PLATFORMS) {
        const sealBytes = c.seal === null ? null : bytesOf.get(c.seal);
        const { verdict, decrypts, recordAfter } = await h.unseal({ keystore: c.keystore, sealBytes, platform, storage: c.storage });
        entry.results[platform] = { verdict, decrypts, record_after: recordAfter };
      }
      runs.push(entry);
    }

    const { readConfigPassword } = require(path.join(checkout, CONFIG_MODULE));
    const fixture = JSON.parse(fs.readFileSync(path.join(checkout, FIXTURE), 'utf8'));
    // The plan's count (design 0013's PRF-7f row); a fixture that moves
    // changes this file, and the core's replay with it.
    assert.equal(fixture.cases.length, 86);
    const decoded = (text) => {
      const result = readConfigPassword(text);
      assert.ok(['none', 'value', 'raw'].includes(result.kind));
      return result;
    };
    const ids = new Set();
    const extra = EXTRA_CASES.map(([id, text]) => {
      assert.ok(!ids.has(id), id);
      ids.add(id);
      return { id, text, decoded: decoded(text) };
    });

    return {
      meta: { ...meta, files },
      description: 'Design 0013\'s 5.4c (PRF-7f): #946\'s seal records and config.yaml\'s `password:` line, which the core reads as migration input, from the stores reference\'s own ant-keystore-password.js (readSeal, sealPassword, unsealPassword, keystoreDigestOf) and ant-config-password.js (readConfigPassword) with its serde_yaml fixture.',
      safe_storage: SAFE_STORAGE,
      formats: FORMATS,
      keystores: [...keystores.values()].map(({ id, text, sha256, password }) => ({ id, text, sha256, password })),
      seals: [...seals.values()],
      records,
      runs,
      config_password: {
        fixture: { path: FIXTURE, about: fixture.about, serdeYaml: fixture.serdeYaml, unsafeLibyaml: fixture.unsafeLibyaml },
        cases: fixture.cases.map((c) => ({ ...c, decoded: decoded(c.text) })),
        extra,
      },
    };
  } finally {
    h.close();
    Module._load = load;
  }
}

module.exports = { buildBeeSeal };
