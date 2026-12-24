'use strict';

// The permission key of a page's address (designs 0011, "Keys", and 0012).
// `key` is main's `getPermissionKey` (src/shared/origin-utils.js), run on
// `url`. `page` is what the page itself gets: the same, but for the
// differences design 0011 names ("Three changes from today's keys") and the
// phone's `tez://` form, each written here by hand.
const assert = require('node:assert/strict');
const path = require('node:path');

const ADDRESS = '0xabcdef0123456789abcdef0123456789abcdef01';
const MIXED = '0xABCDEF0123456789abcdef0123456789ABCDEF01';

/** A page's key is main's. */
const SAME = [
  ['https', 'https://app.example.com/x?y#z'],
  ['https-port', 'https://app.example.com:8443/x'],
  ['https-default-port', 'https://app.example.com:443/'],
  ['https-upper', 'HTTPS://App.Example.COM/X'],
  ['https-user', 'https://user:pass@app.example.com/'],
  ['https-idn', 'https://\u00ebxample.com/'],
  ['https-trailing-dot', 'https://app.example.com./x'],
  ['https-a-name-as-host', 'https://name.eth/x'],
  ['https-spaces-around', '  https://app.example.com/ '],
  ['http', 'http://app.example.com/x'],
  ['http-default-port', 'http://app.example.com:80/'],
  ['http-ipv6', 'http://[::1]:8080/'],
  ['http-ipv4-short', 'http://127.1:3000/'],
  ['ens', 'ens://MyApp.eth/#/path'],
  ['ens-query', 'ens://myapp.eth?x=1'],
  ['ens-subname', 'ens://a.b.eth/'],
  ['ens-emoji', 'ens://\u{1f98a}.eth/x'],
  ['ens-upper-unicode', 'ens://\u00c4PFEL.eth/'],
  // Lowercased as a whole: no final sigma before the dot.
  ['ens-sigma', 'ens://\u039f\u0394\u03a5\u03a3\u03a3\u0395\u03a5\u03a3.eth/'],
  ['ens-dns-name', 'ens://example.com/x'],
  ['bzz', 'bzz://abc123/page'],
  ['bzz-scheme-upper', 'BZZ://ABC/page'],
  ['bzz-name', 'bzz://MyApp.eth/page'],
  ['bzz-name-box', 'bzz://myapp.box/'],
  ['bzz-name-wei', 'bzz://myapp.wei/'],
  ['bzz-name-gwei', 'bzz://myapp.gwei/'],
  ['bzz-query', 'bzz://abc123?x=1'],
  ['ipfs', 'ipfs://QmABC/docs'],
  ['ipfs-fragment', 'ipfs://QmABC#frag'],
  ['ipfs-name', 'ipfs://name.eth/docs'],
  ['ipns', 'ipns://k51abc/guide'],
  ['ipns-dns', 'ipns://docs.ipfs.tech/guide'],
  ['ipns-tezos', 'ipns://Name.TEZ/x'],
  ['ipns-tezos-empty-label', 'ipns://a..tez/x'],
  ['ipfs-port', 'ipfs://name.eth:8080/'],
  ['rad', 'rad://z123/tree'],
  ['rad-no-name-rule', 'rad://name.eth/tree'],
  ['web3-mainnet', `web3://${MIXED}.eip155-1/swap`],
  ['web3-friendly', `web3://${ADDRESS}/swap`],
  ['web3-chain', `web3://${ADDRESS}:100/swap`],
  ['web3-chain-zeros', `web3://${ADDRESS}:007`],
  ['web3-upper', `WEB3://0X${ADDRESS.slice(2)}.EIP155-5`],
];

/** A page has another key than main's `getPermissionKey` gives its address, or none. */
const OTHER = [
  // Opaque, or no address at all: no key.
  ['about', 'about:blank', null],
  ['data', 'data:text/html,hello', null],
  ['data-that-ends-in-a-name', 'data:,name.eth', null],
  ['view-source', 'view-source:https://app.example.com/', null],
  ['file', 'file:///index.html', null],
  ['own-page', 'freedom://settings', null],
  ['no-address', 'not an address', null],
  ['empty', '   ', null],
  ['https-no-host', 'https://', null],
  ['ens-no-name', 'ens:///x', null],
  ['bzz-no-slashes', 'bzz:abc123', null],
  ['web3-short', 'web3://0xabcdef/x', null],
  ['web3-chain-zero', `web3://${ADDRESS}:0/x`, null],
  ['web3-chain-not-a-number', `web3://${ADDRESS}:1a/x`, null],
  ['web3-chain-too-large', `web3://${ADDRESS}:9007199254740992/x`, null],
  // A page has a scheme. Without one it is what somebody typed.
  ['bare-name', 'MyApp.ETH#/swap', null],
  // A page isn't shown under these.
  ['blob', 'blob:https://app.example.com/0f3', null],
  ['ftp', 'ftp://app.example.com/x', null],
  // How a phone shows a Tezos website.
  ['tez', 'tez://Name.tez/x', 'name.tez'],
  ['tez-subname', 'tez://a.name.tez?x', 'a.name.tez'],
  ['tez-other-name', 'tez://name.eth/', null],
  ['tez-empty-label', 'tez://a..tez/', null],
];

function buildOriginKeys(checkout, meta) {
  const { getPermissionKey } = require(path.join(checkout, 'src/shared/origin-utils.js'));
  const ids = new Set();
  const cases = [...SAME, ...OTHER].map(([id, url, page]) => {
    assert.ok(!ids.has(id), id);
    ids.add(id);
    const key = getPermissionKey(url);
    if (page === undefined) {
      assert.ok(key, id);
      return { id, url, key, page: key };
    }
    if (key !== null) assert.notEqual(page, key, id);
    return { id, url, key, page };
  });
  // Main has a key for every text but an empty one.
  assert.deepEqual(cases.filter(({ key }) => key === null).map(({ id }) => id), ['empty']);
  return {
    meta,
    source: 'src/shared/origin-utils.js getPermissionKey (`key`), and designs 0011 and 0012 for the page itself (`page`)',
    cases,
  };
}

module.exports = { buildOriginKeys };
