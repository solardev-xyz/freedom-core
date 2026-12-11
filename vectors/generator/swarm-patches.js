'use strict';

// Reference patches for the window.swarm vectors (design 0015, Vectors): what
// freedom-browser's main changed in the swarm reference's modules after the
// pinned commit, applied to their source in memory as swarm-world.js loads
// them, so the vectors record main's behaviour without moving the pin. Each
// patch is main's own diff, a file of swarm-patches/ that says which, and
// what in it is written by hand, where integration's code is its own. The
// order here is the one they apply in. Every case runs over all of them, and
// vectors/swarm.json's and swarm-grammar.json's `meta.patches` names them.

const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');

const PATCHES = ['1056-empty-feed-write.diff', '1170-latest-feed-entry.diff', '1162-pss-history.diff', '1181-signed-soc.diff'];

const read = (name) => fs.readFileSync(path.join(__dirname, 'swarm-patches', name), 'utf8');

/** A unified diff's hunks: `[{ file, from, to }]`, each side's whole lines. */
function hunksOf(text, name) {
  const lines = text.split('\n');
  const out = [];
  let file = null;
  for (let i = 0; i < lines.length; i++) {
    if (lines[i].startsWith('--- a/') && lines[i + 1] === `+++ b/${lines[i].slice('--- a/'.length)}`) {
      file = lines[i].slice('--- a/'.length);
      i += 1;
      continue;
    }
    const head = /^@@ -\d+(?:,(\d+))? \+\d+(?:,(\d+))? @@/.exec(lines[i]);
    if (!head) continue;
    assert.ok(file, `${name}: a hunk before its file`);
    let [before, after] = [Number(head[1] ?? 1), Number(head[2] ?? 1)];
    const hunk = { file, from: '', to: '' };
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
 * exactly once, or generation fails.
 */
function patchedSources(checkout) {
  const out = new Map();
  for (const name of PATCHES) {
    for (const { file, from, to } of hunksOf(read(name), name)) {
      const source = out.get(file) ?? `\n${fs.readFileSync(path.join(checkout, file), 'utf8')}`;
      const parts = source.split(`\n${from}`);
      assert.equal(parts.length, 2, `${name}: ${parts.length - 1} matches in ${file} for\n${from}`);
      out.set(file, parts.join(`\n${to}`));
    }
  }
  return new Map([...out].map(([file, source]) => [file, source.slice(1)]));
}

/** The patches that ran, by name, with each file's SHA-256: `meta.patches`. */
function patchesMeta() {
  return Object.fromEntries(PATCHES.map((name) => [name, crypto.createHash('sha256').update(read(name)).digest('hex')]));
}

module.exports = { patchedSources, patchesMeta };
