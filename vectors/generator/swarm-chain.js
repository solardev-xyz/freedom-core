'use strict';

// The world's Gnosis PostageStamp contract, as main's chain-data router
// answers storage-service.js's reads of it (#1416): `request(100, 'eth_call',
// [{ to, data }, 'latest'])` gives `{ result, verified }` or throws the
// router's error. A case's `chain`:
// - `batches`: `{ [batchId hex]: { owner, depth, bucketDepth, immutable,
//   normalisedBalance, lastUpdated, remaining } }`, numbers as decimal
//   strings; a batch the contract doesn't hold reads as all zeros;
// - `lastPrice`: the price, a decimal string (default 0);
// - `unverified`: the functions whose read a single source answered;
// - `raw`: a function's scripted return data, hex as the router gives it;
// - `throws`: a function's read failing, with the router's text.
// The ABI is ethers' own, from the reference's install: the world encodes
// what a node would answer, and nothing the vectors pin is computed here.

const assert = require('node:assert/strict');

const POSTAGE_STAMP = '0x45a1502382541cd610cc9068e88727426b696293';

const ABI = [
  'function batches(bytes32) view returns (address owner, uint8 depth, uint8 bucketDepth, bool immutableFlag, uint256 normalisedBalance, uint256 lastUpdatedBlockNumber)',
  'function remainingBalance(bytes32) view returns (uint256)',
  'function lastPrice() view returns (uint64)',
];

/** The world's `chainRequest(chainId, method, params)`, recording each read in `events`. */
function chainWorld(ethers, spec = {}, events) {
  const iface = new ethers.Interface(ABI);
  const zero = '0x0000000000000000000000000000000000000000';
  return async (chainId, method, params) => {
    const [{ to, data }, block] = params;
    assert.equal(method, 'eth_call');
    assert.equal(block, 'latest');
    const call = iface.parseTransaction({ data });
    const name = call.name;
    const read = { chain_id: chainId, method, to, data, function: name };
    events.push({ chain: read });
    assert.equal(to.toLowerCase(), POSTAGE_STAMP, 'a read of another contract');
    if (spec.throws?.[name] !== undefined) {
      read.error = spec.throws[name];
      throw new Error(spec.throws[name]);
    }
    let result = spec.raw?.[name];
    if (result === undefined) {
      const id = name === 'lastPrice' ? null : call.args[0].slice(2);
      const batch = id === null ? null : spec.batches?.[id];
      if (name === 'batches') {
        result = iface.encodeFunctionResult('batches', batch
          ? [batch.owner, batch.depth, batch.bucketDepth, batch.immutable, batch.normalisedBalance ?? '0', batch.lastUpdated ?? '0']
          : [zero, 0, 0, false, 0, 0]);
      } else if (name === 'remainingBalance') {
        result = iface.encodeFunctionResult('remainingBalance', [batch?.remaining ?? '0']);
      } else {
        result = iface.encodeFunctionResult('lastPrice', [spec.lastPrice ?? '0']);
      }
    }
    const verified = !(spec.unverified || []).includes(name);
    read.result = result;
    read.verified = verified;
    return { result, verified };
  };
}

module.exports = { chainWorld, POSTAGE_STAMP };
