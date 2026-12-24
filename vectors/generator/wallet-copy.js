'use strict';

// The text of a wallet's backup copy on a phone (design 0019, "The backup
// copy"; PHW-4). No reference implementation exists: no build of the desktop
// browser makes one, and the iPhone app's own copies before it are three
// items of another form. So every case and every outcome here is the
// design's, written out by hand below as plain rows; nothing is computed by
// a model of the rules. fc-vault's tests replay them
// (crates/fc-vault/tests/wallet_copy.rs).
//
// The generator lays the rows out: it writes each copy as JSON.stringify
// gives it, and takes each address from the reference's installed ethers,
// checked against its derivation.js where there is no passphrase.
//
// The formats are in the file's `formats` member.

const assert = require('node:assert/strict');

const MAX_BYTES = 4096;
const PATH = "m/44'/60'/0'/0/0";
const ID = '00112233445566778899aabbccddeeff';
const OTHER_ID = 'ffeeddccbbaa99887766554433221100';
const MADE_AT = 1766540000000;
const OUTCOMES = ['version', 'form', 'mismatch'];

const FORMATS = {
  max_bytes: 'The longest text of a copy, in bytes of UTF-8.',
  written: 'Copies as they are made: `copy` holds the members, in the order they are written; `outcome` is `{ text }`, the exact text, or `{ refused: "too_large" }`.',
  read: 'Texts as they are read: `kept_under` is the id of the item the text was found in, `text` the text, or `hex` its bytes where they are no UTF-8. `outcome` is `{ mnemonic, passphrase, address, made_at_ms }`, or `{ unreadable }` with the reason the list gives: `version` (a version this code does not know, whatever else is in the text), `form` (not a copy of version 1, or no valid phrase in it), `mismatch` (the address is not the phrase\'s, or the id is not the item\'s).',
};

function buildWalletCopy(meta, { ethers, derivation }, mnemonicFor) {
  const addressOf = (mnemonic, passphrase) => {
    const { address } = ethers.HDNodeWallet.fromPhrase(mnemonic, passphrase, PATH);
    if (!passphrase) assert.equal(address, derivation.deriveUserWallet(mnemonic, 0).address);
    return address;
  };
  const copy = (mnemonicId, passphrase = '', members = {}) => {
    const mnemonic = mnemonicFor(mnemonicId);
    return { version: 1, id: ID, address: addressOf(mnemonic, passphrase), made_at_ms: MADE_AT, mnemonic, passphrase, ...members };
  };
  const plain = copy('abandon-12');
  const size = (value) => Buffer.byteLength(JSON.stringify(value));
  // A passphrase that makes the text `bytes` long.
  const filled = (bytes) => {
    const passphrase = 'x'.repeat(bytes - size(plain));
    const made = copy('abandon-12', passphrase);
    assert.equal(size(made), bytes);
    return made;
  };

  const written = [
    ['no passphrase', plain],
    ['24 words', copy('abandon-24')],
    ['a passphrase', copy('legal-12', 'TREZOR')],
    ['a passphrase of spaces', copy('legal-12', '  ')],
    // Kept as it was typed: the seed normalizes it, the text doesn't.
    ['a composed accent', copy('abandon-12', 'Caf\u00e9')],
    ['a decomposed accent', copy('abandon-12', 'Cafe\u0301')],
    ['a passphrase of what JSON escapes, and doesn\'t', copy('zoo-12', '"\\/\b\f\n\r\t\u0001\u001f\u007f\u2028\u{1f510}')],
    ['made at the start of 1970', copy('abandon-12', '', { made_at_ms: 0 })],
    ['made at the latest time', copy('abandon-12', '', { made_at_ms: Number.MAX_SAFE_INTEGER })],
    ['as long as a copy may be', filled(MAX_BYTES)],
    ['one byte longer', filled(MAX_BYTES + 1), { refused: 'too_large' }],
    // Each is 6 bytes once it is escaped.
    ['short, and too long once escaped', copy('abandon-12', '\u0001'.repeat(700)), { refused: 'too_large' }],
  ].map(([id, value, outcome]) => {
    const { version, ...members } = value;
    assert.equal(version, 1);
    const text = JSON.stringify(value);
    assert.equal(Buffer.byteLength(text) > MAX_BYTES, outcome !== undefined, id);
    return { id, copy: members, outcome: outcome ?? { text } };
  });

  const text = (value) => ({ text: JSON.stringify(value) });
  // `value` as written, with one piece of its text replaced.
  const edited = (value, from, to) => {
    const whole = JSON.stringify(value);
    assert.equal(whole.split(from).length, 2, from);
    return { text: whole.replace(from, () => to) };
  };
  const without = (name) => {
    const { [name]: _, ...rest } = plain;
    return text(rest);
  };
  const passphrased = copy('abandon-12', 'TREZOR');
  const reads = (value) => {
    const { mnemonic, passphrase, address, made_at_ms } = value;
    return { mnemonic, passphrase, address, made_at_ms };
  };
  const read = [
    ['as written', text(plain), reads(plain)],
    ['with a passphrase', text(passphrased), reads(passphrased)],
    ['in another order', text(Object.fromEntries(Object.entries(plain).reverse())), reads(plain)],
    ['with space around its members', { text: ` ${JSON.stringify(plain, null, 2)}\n` }, reads(plain)],
    ['with letters escaped', edited(passphrased, '"TREZOR"', '"\\u0054REZ\\u004fR"'), reads(passphrased)],
    ['as long as a copy may be', text(filled(MAX_BYTES)), reads(filled(MAX_BYTES))],

    ['a newer version of the same form', text({ ...plain, version: 2 }), 'version'],
    ['a newer version of another form', text({ version: 2, sealed: 'AAAA' }), 'version'],
    ['version 0', text({ ...plain, version: 0 }), 'version'],
    ['version 1.5', text({ ...plain, version: 1.5 }), 'version'],

    ['no version', without('version'), 'form'],
    ['the version as text', text({ ...plain, version: '1' }), 'form'],
    ['two versions', edited(plain, '{"version":1', '{"version":2,"version":1'), 'form'],
    ['empty', { text: '' }, 'form'],
    ['no JSON', { text: plain.mnemonic }, 'form'],
    ['cut short', { text: JSON.stringify(plain).slice(0, -1) }, 'form'],
    ['more after it', { text: `${JSON.stringify(plain)}{}` }, 'form'],
    ['in an array', text([plain]), 'form'],
    ['not UTF-8', { hex: Buffer.concat([Buffer.from(JSON.stringify(plain).slice(0, -2)), Buffer.from([0xff, 0x22, 0x7d])]).toString('hex') }, 'form'],
    ['one byte longer than a copy may be', text(filled(MAX_BYTES + 1)), 'form'],
    ['no id', without('id'), 'form'],
    ['no address', without('address'), 'form'],
    ['no time', without('made_at_ms'), 'form'],
    ['no phrase', without('mnemonic'), 'form'],
    // Without it nobody knows whether the wallet has one.
    ['no passphrase', without('passphrase'), 'form'],
    ['null for no passphrase', text({ ...plain, passphrase: null }), 'form'],
    ['a member more', text({ ...plain, name: 'Main Wallet' }), 'form'],
    ['a member twice', edited(plain, '"passphrase":""', '"passphrase":"TREZOR","passphrase":""'), 'form'],
    ['a time before 1970', text({ ...plain, made_at_ms: -1 }), 'form'],
    ['a time that is no whole number', text({ ...plain, made_at_ms: 0.5 }), 'form'],
    ['a time past the latest', edited(plain, String(MADE_AT), '9007199254740992'), 'form'],
    ['a time as text', text({ ...plain, made_at_ms: String(MADE_AT) }), 'form'],
    ['words with a wrong checksum', text({ ...plain, mnemonic: Array(12).fill('abandon').join(' ') }), 'form'],
    ['eleven words', text({ ...plain, mnemonic: Array(11).fill('abandon').join(' ') }), 'form'],
    ['a word of no list', text({ ...plain, mnemonic: plain.mnemonic.replace('about', 'freedom') }), 'form'],
    ['half a character in the passphrase', edited(plain, '"passphrase":""', '"passphrase":"\\ud83d"'), 'form'],

    ['another item\'s id', text({ ...plain, id: OTHER_ID }), 'mismatch'],
    ['the id in capitals', text({ ...plain, id: ID.toUpperCase() }), 'mismatch'],
    ['another wallet\'s address', text({ ...plain, address: copy('legal-12').address }), 'mismatch'],
    ['the address in small letters', text({ ...plain, address: plain.address.toLowerCase() }), 'mismatch'],
    // The words alone are another wallet.
    ['a passphrase that got lost', text({ ...passphrased, passphrase: '' }), 'mismatch'],
    ['another wallet\'s words', text({ ...plain, mnemonic: mnemonicFor('legal-12') }), 'mismatch'],
  ].map(([id, source, outcome]) => {
    if (typeof outcome === 'string') assert.ok(OUTCOMES.includes(outcome), id);
    return { id, kept_under: ID, ...source, outcome: typeof outcome === 'string' ? { unreadable: outcome } : outcome };
  });
  for (const rows of [written, read]) assert.equal(new Set(rows.map(({ id }) => id)).size, rows.length);
  for (const outcome of OUTCOMES) assert.ok(read.some((row) => row.outcome.unreadable === outcome));

  return {
    meta,
    source: 'design 0019 (The backup copy; What it is, The list): every case and outcome is the design\'s, written by hand in vectors/generator/wallet-copy.js; no reference implementation exists. Addresses are the reference\'s installed ethers\'.',
    formats: FORMATS,
    max_bytes: MAX_BYTES,
    written,
    read,
  };
}

module.exports = { buildWalletCopy };
