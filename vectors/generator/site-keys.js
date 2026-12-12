'use strict';

// A site's own publisher keys (freedom-browser #1155) and encryption key
// (#991), for keys.json: the recipe is main's, from
// src/main/identity/derivation.js at #1164 (5aecbcfe), which the pinned
// reference doesn't have, over the reference's own deriveEthereumKey and
// ethers. It is the Swarm provider SWIP's (ethersphere/SWIPs#94), and can
// never change: freedom-core #319 gives some of these keys, which the
// generation checks.

const assert = require('node:assert/strict');
const { createHash } = require('node:crypto');

// --- main's code ------------------------------------------------------------

const PATHS = { SWARM_PUBLISHER: "m/44'/73406'", SWARM_ENCRYPTION: "m/44'/73407'" };
const SITE_ENCRYPTION_KEY_DOMAIN = 'swarm-provider/encryption-key/v1\n';
const SITE_PUBLISHER_KEY_DOMAIN = 'swarm-provider/publisher-key/v1\n';

function siteHardenedIndexes(domain, site) {
  if (typeof site !== 'string' || site.length === 0) {
    throw new Error('Site must be a non-empty string');
  }
  const digest = createHash('sha256').update(domain + site, 'utf8').digest();
  return [0, 4, 8].map((offset) => `${digest.readUInt32BE(offset) & 0x7fffffff}'`).join('/');
}

function siteEncryptionKeyPath(site) {
  return `${PATHS.SWARM_ENCRYPTION}/${siteHardenedIndexes(SITE_ENCRYPTION_KEY_DOMAIN, site)}`;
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

// The keys a site shares a secret with, as a page may give them: the
// generator (private key 1), compressed and whole, private key 2's, and
// the site's own.
const G = '0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798';
const G_WHOLE = '0479be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798483ada7726a3c4655da4fbfc0e1108a8fd17b448a68554199c47d08ffb10d4b8';
const TWO = '02c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5';

/** Each site's encryption key, and what it shares with each of those keys (main's `point.slice(4, 68)`, swarm-provider-ipc.js). */
function siteEncryptionKeys(derivation, { SigningKey }, mnemonic) {
  return SITES.map((site) => {
    const { privateKey, publicKey, path } = derivation.deriveEthereumKey(mnemonic, siteEncryptionKeyPath(site));
    const key = new SigningKey(privateKey);
    const shared = [G, G_WHOLE, TWO, publicKey.slice(2)].map((public_) => ({
      public: public_, secret: key.computeSharedSecret(`0x${public_}`).slice(4, 68),
    }));
    return { privateKey, publicKey, path, site, shared };
  });
}

function checkSiteKeys(derivation, ethers) {
  const phrase = `${'abandon '.repeat(11)}about`;
  const [first, second] = sitePublisherKeys(derivation, phrase);
  assert.equal(first.address, '0x503f3954CD2F37dc3d30C870BB0bfCAcEbe280e1', 'STOP: site key sanity check failed');
  assert.equal(second.address, '0x2aF0A2C773114575eDd623248B01dc3392faB4F1', 'STOP: site key sanity check failed');
  const [encryption] = siteEncryptionKeys(derivation, ethers, phrase);
  assert.equal(encryption.publicKey, '0x035d600fe9b13fb91f71e00fb423c133ab67e809999712b67149bc86287d271d7e', 'STOP: site key sanity check failed');
  assert.deepEqual(encryption.shared.slice(0, 3).map(({ secret }) => secret), [
    '5d600fe9b13fb91f71e00fb423c133ab67e809999712b67149bc86287d271d7e',
    '5d600fe9b13fb91f71e00fb423c133ab67e809999712b67149bc86287d271d7e',
    'ba6f305451ef361d0627ff26e3fb27703da0a4bb668143d8eb0c246baba3de29',
  ], 'STOP: site key sanity check failed');
}

module.exports = { sitePublisherKeys, siteEncryptionKeys, checkSiteKeys };
