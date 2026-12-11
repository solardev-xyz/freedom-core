'use strict';

// A site's own publisher keys (freedom-browser #1155), for keys.json: the
// recipe is main's, from src/main/identity/derivation.js at #1164
// (5aecbcfe), which the pinned reference doesn't have, over the reference's
// own deriveEthereumKey. It is the Swarm provider SWIP's
// (ethersphere/SWIPs#94), and can never change: freedom-core #319 gives
// two of these addresses, which the generation checks.

const assert = require('node:assert/strict');
const { createHash } = require('node:crypto');

// --- main's code ------------------------------------------------------------

const PATHS = { SWARM_PUBLISHER: "m/44'/73406'" };
const SITE_PUBLISHER_KEY_DOMAIN = 'swarm-provider/publisher-key/v1\n';

function siteHardenedIndexes(domain, site) {
  if (typeof site !== 'string' || site.length === 0) {
    throw new Error('Site must be a non-empty string');
  }
  const digest = createHash('sha256').update(domain + site, 'utf8').digest();
  return [0, 4, 8].map((offset) => `${digest.readUInt32BE(offset) & 0x7fffffff}'`).join('/');
}

function sitePublisherKeyPath(site, index) {
  if (!Number.isInteger(index) || index < 0 || index > 0x7fffffff) {
    throw new Error('Site key index must be an integer from 0 to 2^31 - 1');
  }
  return `${PATHS.SWARM_PUBLISHER}/${siteHardenedIndexes(SITE_PUBLISHER_KEY_DOMAIN, site)}/${index}'`;
}

// ----------------------------------------------------------------------------

// Permission keys: the names the other vectors use, and one that isn't
// ASCII.
const SITES = ['myapp.eth', 'https://app.example', 'https://other.example', `bzz://${'ab'.repeat(32)}`, 'møøse.eth'];
const INDEXES = [0, 1, 2147483647];

function sitePublisherKeys(derivation, mnemonic) {
  return SITES.flatMap((site) => INDEXES.map((index) => ({
    ...derivation.deriveEthereumKey(mnemonic, sitePublisherKeyPath(site, index)),
    site,
    index,
  })));
}

function checkSiteKeys(derivation) {
  const phrase = `${'abandon '.repeat(11)}about`;
  const [first, second] = sitePublisherKeys(derivation, phrase);
  assert.equal(first.address, '0x503f3954CD2F37dc3d30C870BB0bfCAcEbe280e1', 'STOP: site key sanity check failed');
  assert.equal(second.address, '0x2aF0A2C773114575eDd623248B01dc3392faB4F1', 'STOP: site key sanity check failed');
}

module.exports = { sitePublisherKeys, checkSiteKeys };
