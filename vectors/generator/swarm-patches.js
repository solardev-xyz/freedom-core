'use strict';

// Reference patches for the window.swarm vectors (design 0015, Vectors): what
// freedom-browser's main changed in the swarm reference's modules after the
// pinned commit, applied to their source in memory as swarm-world.js loads
// them, so the vectors record main's behaviour without moving the pin. Each
// patch is main's own diff, a file of swarm-patches/ that says which, and
// what in it is written by hand, where integration's code is its own. A
// module main added is a diff from /dev/null: its source alone, which
// swarm-world.js loads where the pin has no file. The order here is main's
// merge order, the one they apply in, so each hunk's context is the source
// as main's earlier patches left it. Every case runs over all of them, and
// vectors/swarm.json's and swarm-grammar.json's `meta.patches` names them.

const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');

const PATCHES = [
  '992-chain-bridge-redaction.diff',
  '1056-empty-feed-write.diff',
  '1181-signed-soc.diff',
  '1187-open-act.diff',
  '1257-batch-sizes.diff',
  '1160-swarm-manifest-name.diff',
  '1153-site-encryption-key.diff',
  '1170-latest-feed-entry.diff',
  '1162-pss-history.diff',
  '1164-site-publisher-keys.diff',
  '1416-storage-extension.diff',
  '1444-stored-bytes.diff',
  '1445-storage-view.diff',
];

const DIR = 'swarm-patches';

const read = (name, dir = DIR) => fs.readFileSync(path.join(__dirname, dir, name), 'utf8');

/** A unified diff's hunks: `[{ file, created, from, to }]`, each side's whole lines. */
function hunksOf(text, name) {
  const lines = text.split('\n');
  const out = [];
  let file = null;
  let created = false;
  for (let i = 0; i < lines.length; i++) {
    if (lines[i].startsWith('--- a/') && lines[i + 1] === `+++ b/${lines[i].slice('--- a/'.length)}`) {
      file = lines[i].slice('--- a/'.length);
      created = false;
      i += 1;
      continue;
    }
    if (lines[i] === '--- /dev/null' && lines[i + 1]?.startsWith('+++ b/')) {
      file = lines[i + 1].slice('+++ b/'.length);
      created = true;
      i += 1;
      continue;
    }
    const head = /^@@ -\d+(?:,(\d+))? \+\d+(?:,(\d+))? @@/.exec(lines[i]);
    if (!head) continue;
    assert.ok(file, `${name}: a hunk before its file`);
    let [before, after] = [Number(head[1] ?? 1), Number(head[2] ?? 1)];
    const hunk = { file, created, from: '', to: '' };
    while (before > 0 || after > 0) {
      i += 1;
      // An empty line is a blank context line, its space stripped as an
      // editor strips trailing whitespace.
      const [kind, line] = lines[i] === '' ? [' ', '\n'] : [lines[i]?.[0], `${lines[i]?.slice(1)}\n`];
      assert.ok([' ', '-', '+'].includes(kind), `${name}: a hunk cut short: ${lines[i]}`);
      if (kind !== '+') {
        hunk.from += line;
        before -= 1;
      }
      if (kind !== '-') {
        hunk.to += line;
        after -= 1;
      }
    }
    assert.ok(before === 0 && after === 0, `${name}: a hunk past its length`);
    out.push(hunk);
  }
  assert.ok(out.length, `${name}: no hunk`);
  return out;
}

/**
 * The patched modules of `checkout`, by path in it: each one's source with
 * every patch's hunks applied in order. A hunk's old lines must occur
 * exactly once, or generation fails. `names` and `dir` are another
 * reference's patches (approval-stores.js's), in their own folder.
 */
function patchedSources(checkout, names = PATCHES, dir = DIR) {
  const out = new Map();
  for (const name of names) {
    for (const { file, created, from, to } of hunksOf(read(name, dir), name)) {
      // A new module starts empty, and the pin must not have it.
      assert.ok(!created || !fs.existsSync(path.join(checkout, file)), `${name}: ${file} exists at the pin`);
      const source = out.get(file) ?? (created ? '\n' : `\n${fs.readFileSync(path.join(checkout, file), 'utf8')}`);
      const parts = source.split(`\n${from}`);
      assert.equal(parts.length, 2, `${name}: ${parts.length - 1} matches in ${file} for\n${from}`);
      out.set(file, parts.join(`\n${to}`));
    }
  }
  return new Map([...out].map(([file, source]) => [file, source.slice(1)]));
}

/** The patches that ran, by name, with each file's SHA-256: `meta.patches`. */
function patchesMeta(names = PATCHES, dir = DIR) {
  return Object.fromEntries(names.map((name) => [name, crypto.createHash('sha256').update(read(name, dir)).digest('hex')]));
}

module.exports = { patchedSources, patchesMeta };
