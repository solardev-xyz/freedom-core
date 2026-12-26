'use strict';

const assert = require('node:assert/strict');
const { buildTransactionDecoding } = require('./tx-decode');

// Signing vectors (design 0002): the reference's own ethers and bee-js produce
// every expected output from keys the reference's derivation produces. Inputs
// are written in the core's wire form; `toEthersTx` is the only translation.

const KEY_CASES = [
  { id: 'account-0', mnemonicId: 'abandon-12', key: { kind: 'account', index: 0 } },
  { id: 'account-max', mnemonicId: 'abandon-12', key: { kind: 'account', index: 2147483647 } },
  { id: 'legal-account-1', mnemonicId: 'legal-12', key: { kind: 'account', index: 1 } },
  { id: 'bee-wallet', mnemonicId: 'abandon-12', key: { kind: 'bee_wallet' } },
  { id: 'publisher-0', mnemonicId: 'abandon-12', key: { kind: 'publisher', origin_index: 0 } },
  { id: 'publisher-7', mnemonicId: 'legal-12', key: { kind: 'publisher', origin_index: 7 } },
];

const MAX_U256 = (2n ** 256n - 1n).toString();
const ADDRESS = '0x8ba1f109551bD432803012645Ac136ddd64DBA72';

const TRANSACTIONS = [
  { id: 'eip1559-transfer', tx: { type: 2, chain_id: '1', nonce: '0', gas_limit: '21000', to: ADDRESS, value: '1000000000000000000', data: '0x', max_fee_per_gas: '30000000000', max_priority_fee_per_gas: '1500000000' } },
  { id: 'eip1559-gnosis-erc20', tx: { type: 2, chain_id: '100', nonce: '42', gas_limit: '65000', to: '0xddafbb505ad214d7b80b1f830fccc89b60fb7a83', value: '0', data: '0xa9059cbb0000000000000000000000008ba1f109551bd432803012645ac136ddd64dba7200000000000000000000000000000000000000000000000000000000000f4240', max_fee_per_gas: '0x77359400', max_priority_fee_per_gas: '0x3b9aca00' } },
  { id: 'eip1559-sepolia-equal-fees', tx: { type: 2, chain_id: '11155111', nonce: '7', gas_limit: '21000', to: ADDRESS, value: '1', data: '0x', max_fee_per_gas: '1', max_priority_fee_per_gas: '1' } },
  { id: 'eip1559-big-chain-max-values', tx: { type: 2, chain_id: '4294967296', nonce: '9007199254740991', gas_limit: MAX_U256, to: ADDRESS, value: MAX_U256, data: '0x00', max_fee_per_gas: MAX_U256, max_priority_fee_per_gas: MAX_U256 } },
  { id: 'eip1559-create', tx: { type: 2, chain_id: '1', nonce: '3', gas_limit: '100000', to: null, value: '0', data: '0x6080604052348015600f57600080fd5b50603f80601d6000396000f3fe6080604052600080fdfea164736f6c6343000818000a', max_fee_per_gas: '2', max_priority_fee_per_gas: '0' } },
  { id: 'eip1559-long-data', tx: { type: 2, chain_id: '1', nonce: '1', gas_limit: '500000', to: ADDRESS, value: '0', data: '0x' + 'ab'.repeat(1000), max_fee_per_gas: '100', max_priority_fee_per_gas: '50' } },
  { id: 'legacy-mainnet', tx: { type: 0, chain_id: '1', nonce: '0', gas_limit: '21000', to: ADDRESS, value: '1000000000000000000', data: '0x', gas_price: '20000000000' } },
  { id: 'legacy-gnosis', tx: { type: 0, chain_id: '100', nonce: '255', gas_limit: '30000', to: ADDRESS, value: '0', data: '0x1234', gas_price: '1' } },
  { id: 'legacy-big-chain', tx: { type: 0, chain_id: '4294967296', nonce: '256', gas_limit: '21000', to: ADDRESS, value: '0', data: '0x', gas_price: '0' } },
  { id: 'legacy-create', tx: { type: 0, chain_id: '11155111', nonce: '0', gas_limit: '53000', to: null, value: '0', data: '0x00', gas_price: '1000000000' } },
  { id: 'legacy-chain-above-2-53', tx: { type: 0, chain_id: '9007199254740993', nonce: '1', gas_limit: '21000', to: ADDRESS, value: '0', data: '0x', gas_price: '1' } },
  { id: 'legacy-chain-above-2-64', tx: { type: 0, chain_id: '18446744073709551617', nonce: '1', gas_limit: '21000', to: ADDRESS, value: '0', data: '0x', gas_price: '1' } },
  { id: 'eip1559-chain-above-2-64', tx: { type: 2, chain_id: '18446744073709551617', nonce: '1', gas_limit: '21000', to: ADDRESS, value: '0', data: '0x', max_fee_per_gas: '2', max_priority_fee_per_gas: '1' } },
  // The largest legacy chain id whose v fits for both parities: 2^255 - 19.
  { id: 'legacy-chain-id-limit', tx: { type: 0, chain_id: ((2n ** 255n) - 19n).toString(), nonce: '0', gas_limit: '21000', to: ADDRESS, value: '0', data: '0x', gas_price: '1' } },
  // One above: v fits 256 bits only for parity 0 (then the transaction is
  // valid), so the core's bound refuses a value ethers can sign correctly
  // for some keys. Further above, ethers signs with a v wider than 256 bits,
  // which its own Transaction.from rejects. The core refuses both.
  { id: 'deviation-legacy-chain-parity-band', deviation: 'legacy-chain-id', tx: { type: 0, chain_id: ((2n ** 255n) - 18n).toString(), nonce: '0', gas_limit: '21000', to: ADDRESS, value: '0', data: '0x', gas_price: '1' } },
  { id: 'deviation-legacy-chain-2-255', deviation: 'legacy-chain-id', tx: { type: 0, chain_id: (2n ** 255n).toString(), nonce: '0', gas_limit: '21000', to: ADDRESS, value: '0', data: '0x', gas_price: '1' } },
  { id: 'eip1559-chain-max-u256', tx: { type: 2, chain_id: MAX_U256, nonce: '0', gas_limit: '21000', to: ADDRESS, value: '0', data: '0x', max_fee_per_gas: '2', max_priority_fee_per_gas: '1' } },
  // ethers rejects these; so does the core.
  { id: 'error-eip1559-chain-2-256', tx: { type: 2, chain_id: (2n ** 256n).toString(), nonce: '0', gas_limit: '21000', to: ADDRESS, value: '0', data: '0x', max_fee_per_gas: '2', max_priority_fee_per_gas: '1' } },
  { id: 'error-priority-above-max', tx: { type: 2, chain_id: '1', nonce: '0', gas_limit: '21000', to: ADDRESS, value: '0', data: '0x', max_fee_per_gas: '1', max_priority_fee_per_gas: '2' } },
  { id: 'error-unsafe-nonce', tx: { type: 2, chain_id: '1', nonce: '9007199254740992', gas_limit: '21000', to: ADDRESS, value: '0', data: '0x', max_fee_per_gas: '2', max_priority_fee_per_gas: '1' } },
];

const MESSAGES = [
  { id: 'empty', message: '' },
  { id: 'ascii', message: Buffer.from('Hello, Freedom!').toString('hex') },
  { id: 'utf8-multibyte', message: Buffer.from('Grüße 🔐 自由').toString('hex') },
  { id: 'binary-32', message: 'ff00'.repeat(16) },
  { id: 'siwe', message: Buffer.from('example.org wants you to sign in with your Ethereum account:\n0x9858EfFD232B4033E47d90003D41EC34EcaEda94\n\nURI: https://example.org\nVersion: 1\nChain ID: 1\nNonce: 32891756\nIssued At: 2026-01-01T00:00:00.000Z').toString('hex') },
  { id: 'long-1000', message: '61'.repeat(1000) },
];

// The storage sign-in (freedom-browser main's #1416, swarm_signIn): the
// ERC-4361 message main's storage service builds for a page's origin, which
// the core's vault signs with the Bee wallet alone (design 0002's amendment
// "The Bee wallet's storage sign-in"), as ethers' Wallet.signMessage over
// its UTF-8. Each message is laid out as main's storage-service.test.js
// lays out the SWIP's. `swip` is the SWIP storage extension's own test
// vector, which that test checks: Foundry's anvil key #0, a key Freedom
// never derives, so it is checked at fc-evm's level, and ethers' signature
// must be the SWIP's. The others are the `abandon` Bee wallet's.
const SWIP_KEY = '0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80';
const SWIP_SIGNATURE = '0xc89c8332bf0d94987fc1dc3490b18edac0ec4cf4ef96af01e29802fb3218d0ac' +
  '6b86ccc92ae384d493018698ce7f2d54bf158ab8c1adc6f2ff3d62c5704c065c1c';
const SIGN_IN_TAIL = ['Resources:', '- urn:swarm-provider:storage-owner'];
const signInHead = (first, address, uri, nonce, issuedAt) => [
  `${first} wants you to sign in with your Ethereum account:`, address, '',
  'Sign in with the key that owns your Swarm storage.', '',
  `URI: ${uri}`, 'Version: 1', 'Chain ID: 100', `Nonce: ${nonce}`, `Issued At: ${issuedAt}`,
];
const STORAGE_SIGN_INS = [
  { id: 'swip', privateKey: SWIP_KEY,
    lines: (a) => [...signInHead('storage.example', a, 'https://storage.example', '8f3a2c1d9e7b4a60', '2026-11-29T12:00:00Z'), ...SIGN_IN_TAIL] },
  { id: 'https/bee-wallet', keyId: 'bee-wallet',
    lines: (a) => [...signInHead('storage.example', a, 'https://storage.example', '8f3a2c1d9e7b4a60', '2026-11-29T12:00:00Z'), ...SIGN_IN_TAIL] },
  { id: 'https-port-expiry/bee-wallet', keyId: 'bee-wallet',
    lines: (a) => [...signInHead('app.storage.example:8443', a, 'https://app.storage.example:8443', 'ABCDefgh12345678', '2026-11-29T12:00:00Z'),
      'Expiration Time: 2026-11-29T13:05:00.5+01:00', ...SIGN_IN_TAIL] },
  { id: 'http-localhost-expiry/bee-wallet', keyId: 'bee-wallet',
    lines: (a) => [...signInHead('http://localhost:8787', a, 'http://localhost:8787', 'abcdefgh', '2026-11-29T12:00:00Z'),
      'Expiration Time: 2026-11-30T00:00:00Z', ...SIGN_IN_TAIL] },
  { id: 'http-ipv6-loopback/bee-wallet', keyId: 'bee-wallet',
    lines: (a) => [...signInHead('http://[::1]:3000', a, 'http://[::1]:3000', '0123456789abcdefABCDEF', '2026-12-31T23:59:59Z'), ...SIGN_IN_TAIL] },
];

const MAIL_TYPES = {
  Person: [{ name: 'name', type: 'string' }, { name: 'wallet', type: 'address' }],
  Mail: [{ name: 'from', type: 'Person' }, { name: 'to', type: 'Person' }, { name: 'contents', type: 'string' }],
};
const MAIL_DOMAIN = { name: 'Ether Mail', version: '1', chainId: 1, verifyingContract: '0xCcCCccccCCCCcCCCCCCcCcCccCcCCCcCcccccccC' };
const MAIL_MESSAGE = {
  from: { name: 'Cow', wallet: '0xCD2a3d9F938E13CD947Ec05AbC7FE734Df8DD826' },
  to: { name: 'Bob', wallet: '0xbBbBBBBbbBBBbbbBbbBbbbbBBbBbbbbBbBbbBBbB' },
  contents: 'Hello, Bob!',
};
const ONE = (type) => ({ M: [{ name: 'v', type }] });
const SAFE_TX_TYPES = {
  SafeTx: [
    { name: 'to', type: 'address' }, { name: 'value', type: 'uint256' }, { name: 'data', type: 'bytes' },
    { name: 'operation', type: 'uint8' }, { name: 'safeTxGas', type: 'uint256' }, { name: 'baseGas', type: 'uint256' },
    { name: 'gasPrice', type: 'uint256' }, { name: 'gasToken', type: 'address' }, { name: 'refundReceiver', type: 'address' },
    { name: 'nonce', type: 'uint256' },
  ],
};
const SAFE = '0x1234567890AbcdEF1234567890aBcdef12345678';

const PROTO = (types, message) =>
  JSON.parse(`{"domain":{"name":"P"},"types":${types},"message":${message}}`);
const PROTO_CASES = [
  { id: 'error-proto-type-name', proto: true, typed_data: PROTO('{"__proto__":[{"name":"v","type":"uint8"}]}', '{"v":1}') },
  { id: 'error-proto-type-name-referenced', proto: true, typed_data: PROTO('{"M":[{"name":"p","type":"__proto__"}],"__proto__":[{"name":"v","type":"uint8"}]}', '{"p":{"v":1}}') },
  { id: 'error-proto-field-uint', proto: true, typed_data: PROTO('{"M":[{"name":"__proto__","type":"uint256"}]}', '{"__proto__":1}') },
  { id: 'error-proto-field-string', proto: true, typed_data: PROTO('{"M":[{"name":"__proto__","type":"string"},{"name":"a","type":"uint8"}]}', '{"__proto__":"x","a":1}') },
  { id: 'deviation-proto-field-struct', deviation: 'proto-name', proto: true, typed_data: PROTO('{"M":[{"name":"__proto__","type":"S"}],"S":[{"name":"v","type":"uint8"}]}', '{"__proto__":{"v":1}}') },
  { id: 'deviation-proto-field-array', deviation: 'proto-name', proto: true, typed_data: PROTO('{"M":[{"name":"__proto__","type":"uint8[]"}]}', '{"__proto__":[1,2]}') },
  { id: 'deviation-proto-field-struct-array', deviation: 'proto-name', proto: true, typed_data: PROTO('{"M":[{"name":"__proto__","type":"S[]"}],"S":[{"name":"v","type":"uint8"}]}', '{"__proto__":[{"v":1}]}') },
  // Nested, and a bool: signTypedData signs the field as false (missing),
  // while TypedDataEncoder.hash hashes it as true.
  { id: 'deviation-proto-field-nested-bool', deviation: 'proto-name', proto: true, typed_data: PROTO('{"M":[{"name":"s","type":"S"}],"S":[{"name":"__proto__","type":"bool"}]}', '{"s":{"__proto__":true}}') },
];

const TYPED_DATA = [
  { id: 'mail', typed_data: { domain: MAIL_DOMAIN, types: MAIL_TYPES, message: MAIL_MESSAGE } },
  { id: 'mail-extra-field-ignored', typed_data: { domain: MAIL_DOMAIN, types: MAIL_TYPES, message: { ...MAIL_MESSAGE, unused: 'x' } } },
  // An undeclared field inside a nested struct: ignored too, and not shown.
  { id: 'mail-nested-extra-field-ignored', typed_data: { domain: MAIL_DOMAIN, types: MAIL_TYPES, message: { ...MAIL_MESSAGE, from: { ...MAIL_MESSAGE.from, nested: 'y' }, zeta: 1, alpha: [] } } },
  { id: 'domain-chain-only', typed_data: { domain: { chainId: 100 }, types: ONE('uint256'), message: { v: '1' } } },
  { id: 'domain-hex-chain-and-salt', typed_data: { domain: { name: 'S', chainId: '0x64', salt: '0x' + '11'.repeat(32) }, types: ONE('uint8'), message: { v: 5 } } },
  { id: 'domain-empty', typed_data: { domain: {}, types: ONE('bool'), message: { v: false } } },
  // The view's chainId is ethers' hex quantity at every size (#88): 0 and 1
  // are above, and these are the largest safe integer and 2^53.
  { id: 'domain-chain-max-safe', typed_data: { domain: { chainId: 9007199254740991 }, types: ONE('uint8'), message: { v: 1 } } },
  { id: 'domain-chain-2-53', typed_data: { domain: { chainId: '9007199254740992' }, types: ONE('uint8'), message: { v: 1 } } },
  { id: 'error-domain-chain-unsafe-number', typed_data: { domain: { chainId: 9007199254740992 }, types: ONE('uint8'), message: { v: 1 } } },
  { id: 'uint-boundaries', typed_data: { domain: { name: 'U' }, types: { M: [{ name: 'a', type: 'uint8' }, { name: 'b', type: 'uint256' }, { name: 'c', type: 'uint64' }, { name: 'd', type: 'uint16' }] }, message: { a: 255, b: MAX_U256, c: '0xffffffffffffffff', d: '0' } } },
  { id: 'int-boundaries', typed_data: { domain: { name: 'I' }, types: { M: [{ name: 'a', type: 'int8' }, { name: 'b', type: 'int8' }, { name: 'c', type: 'int256' }, { name: 'd', type: 'int256' }] }, message: { a: -128, b: 127, c: '-' + (2n ** 255n).toString(), d: ((2n ** 255n) - 1n).toString() } } },
  { id: 'safe-integer-numbers', typed_data: { domain: { name: 'N' }, types: { M: [{ name: 'a', type: 'uint256' }, { name: 'b', type: 'int64' }] }, message: { a: 9007199254740991, b: -9007199254740991 } } },
  { id: 'bytes-kinds', typed_data: { domain: { name: 'B' }, types: { M: [{ name: 'a', type: 'bytes' }, { name: 'b', type: 'bytes1' }, { name: 'c', type: 'bytes32' }, { name: 'd', type: 'bytes' }] }, message: { a: '0xdeadbeef', b: '0x01', c: '0x' + 'ab'.repeat(32), d: '0x' } } },
  { id: 'addresses-lower-and-checksum', typed_data: { domain: { name: 'A' }, types: { M: [{ name: 'a', type: 'address' }, { name: 'b', type: 'address' }] }, message: { a: ADDRESS.toLowerCase(), b: ADDRESS } } },
  { id: 'strings-unicode', typed_data: { domain: { name: 'Grüße 🔐' }, types: ONE('string'), message: { v: 'zwölf Boxkämpfer 自由 🔐' } } },
  { id: 'arrays', typed_data: { domain: { name: 'Arr' }, types: { Item: [{ name: 'id', type: 'uint32' }, { name: 'tags', type: 'string[]' }], M: [{ name: 'items', type: 'Item[]' }, { name: 'fixed', type: 'uint8[3]' }, { name: 'nested', type: 'uint256[][]' }, { name: 'none', type: 'address[]' }] }, message: { items: [{ id: 1, tags: ['a', 'b'] }, { id: 2, tags: [] }], fixed: [1, 2, 3], nested: [['1'], [], ['2', '3']], none: [] } } },
  { id: 'bool-values', typed_data: { domain: { name: 'Bool' }, types: { M: [{ name: 'a', type: 'bool' }, { name: 'b', type: 'bool' }] }, message: { a: true, b: false } } },
  { id: 'safe-tx', typed_data: { domain: { chainId: 100, verifyingContract: SAFE }, types: SAFE_TX_TYPES, message: { to: ADDRESS, value: '1234567890123456789', data: '0x', operation: 0, safeTxGas: '0', baseGas: '0', gasPrice: '0', gasToken: '0x0000000000000000000000000000000000000000', refundReceiver: '0x0000000000000000000000000000000000000000', nonce: '3' } } },
  { id: 'safe-message', typed_data: { domain: { chainId: 100, verifyingContract: SAFE }, types: { SafeMessage: [{ name: 'message', type: 'bytes' }] }, message: { message: '0x' + '5e'.repeat(32) } } },
  { id: 'eip3009-transfer-with-authorization', typed_data: { domain: { name: 'USD Coin', version: '2', chainId: 8453, verifyingContract: '0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913' }, types: { TransferWithAuthorization: [{ name: 'from', type: 'address' }, { name: 'to', type: 'address' }, { name: 'value', type: 'uint256' }, { name: 'validAfter', type: 'uint256' }, { name: 'validBefore', type: 'uint256' }, { name: 'nonce', type: 'bytes32' }] }, message: { from: '0x9858EfFD232B4033E47d90003D41EC34EcaEda94', to: ADDRESS, value: '10000', validAfter: '1767225000', validBefore: '1767225600', nonce: '0x' + '42'.repeat(32) } } },
  { id: 'permit2-witness-transfer', typed_data: { domain: { name: 'Permit2', chainId: 8453, verifyingContract: '0x000000000022D473030F116dDEE9F6B43aC78BA3' }, types: { PermitWitnessTransferFrom: [{ name: 'permitted', type: 'TokenPermissions' }, { name: 'spender', type: 'address' }, { name: 'nonce', type: 'uint256' }, { name: 'deadline', type: 'uint256' }, { name: 'witness', type: 'Witness' }], TokenPermissions: [{ name: 'token', type: 'address' }, { name: 'amount', type: 'uint256' }], Witness: [{ name: 'to', type: 'address' }, { name: 'validAfter', type: 'uint256' }] }, message: { permitted: { token: '0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913', amount: '10000' }, spender: '0x4020615294c913F045dc10f0a5cdEbd86c280001', nonce: '123456789012345678901234567890', deadline: '1767225600', witness: { to: ADDRESS, validAfter: '1767225000' } } } },
  ...[8, 16, 24, 32, 40, 48, 56, 64, 72, 80, 88, 96, 104, 112, 120, 128, 136, 144, 152, 160, 168, 176, 184, 192, 200, 208, 216, 224, 232, 240, 248, 256].flatMap((bits) => {
    const umax = ((1n << BigInt(bits)) - 1n).toString();
    const imax = ((1n << BigInt(bits - 1)) - 1n).toString();
    const imin = '-' + (1n << BigInt(bits - 1)).toString();
    const types = { M: [{ name: 'u', type: `uint${bits}` }, { name: 'i', type: `int${bits}` }, { name: 'j', type: `int${bits}` }] };
    return [
      { id: `bounds-${bits}`, typed_data: { domain: { name: 'W' }, types, message: { u: umax, i: imax, j: imin } } },
      { id: `error-uint${bits}-above`, typed_data: { domain: { name: 'W' }, types: ONE(`uint${bits}`), message: { v: ((1n << BigInt(bits))).toString() } } },
      { id: `error-int${bits}-below`, typed_data: { domain: { name: 'W' }, types: ONE(`int${bits}`), message: { v: '-' + ((1n << BigInt(bits - 1)) + 1n).toString() } } },
    ];
  }),
  // ethers rejects these; so does the core.
  { id: 'error-ambiguous-root', typed_data: { domain: { name: 'E' }, types: { A: [{ name: 'a', type: 'uint8' }], B: [{ name: 'b', type: 'uint8' }] }, message: { a: 1 } } },
  { id: 'error-unused-type', typed_data: { domain: { name: 'E' }, types: { M: [{ name: 'a', type: 'uint8' }], U: [{ name: 'x', type: 'uint8' }] }, message: { a: 1 } } },
  { id: 'error-cycle', typed_data: { domain: { name: 'E' }, types: { M: [{ name: 'm', type: 'M' }] }, message: { m: {} } } },
  { id: 'error-unknown-type', typed_data: { domain: { name: 'E' }, types: { M: [{ name: 'a', type: 'Missing' }] }, message: { a: {} } } },
  { id: 'error-domain-key', typed_data: { domain: { foo: 1 }, types: ONE('uint8'), message: { v: 1 } } },
  { id: 'error-domain-type-in-types', typed_data: { domain: { name: 'E' }, types: { ...ONE('uint8'), EIP712Domain: [{ name: 'name', type: 'string' }] }, message: { v: 1 } } },
  { id: 'error-uint8-overflow', typed_data: { domain: { name: 'E' }, types: ONE('uint8'), message: { v: 256 } } },
  { id: 'error-uint-negative', typed_data: { domain: { name: 'E' }, types: ONE('uint256'), message: { v: '-1' } } },
  { id: 'error-int8-underflow', typed_data: { domain: { name: 'E' }, types: ONE('int8'), message: { v: -129 } } },
  { id: 'error-float', typed_data: { domain: { name: 'E' }, types: ONE('uint256'), message: { v: 1.5 } } },
  { id: 'error-unsafe-number', typed_data: { domain: { name: 'E' }, types: ONE('uint256'), message: { v: 9007199254740992 } } },
  { id: 'error-bytes32-short', typed_data: { domain: { name: 'E' }, types: ONE('bytes32'), message: { v: '0x01' } } },
  { id: 'error-bytes-not-hex', typed_data: { domain: { name: 'E' }, types: ONE('bytes'), message: { v: 'hello' } } },
  { id: 'error-bad-checksum', typed_data: { domain: { name: 'E' }, types: ONE('address'), message: { v: '0x8Ba1f109551bD432803012645Ac136ddd64DBA72' } } },
  { id: 'error-missing-field', typed_data: { domain: { name: 'E' }, types: ONE('uint8'), message: {} } },
  { id: 'error-string-not-string', typed_data: { domain: { name: 'E' }, types: ONE('string'), message: { v: 5 } } },
  { id: 'error-fixed-array-length', typed_data: { domain: { name: 'E' }, types: ONE('uint8[2]'), message: { v: [1, 2, 3] } } },
  // ethers signs these; the core rejects them (design 0002: bool is strict).
  { id: 'deviation-bool-string-false', deviation: 'bool-strict', typed_data: { domain: { name: 'D' }, types: ONE('bool'), message: { v: 'false' } } },
  { id: 'deviation-bool-number', deviation: 'bool-strict', typed_data: { domain: { name: 'D' }, types: ONE('bool'), message: { v: 1 } } },
  { id: 'deviation-bool-missing', deviation: 'bool-strict', typed_data: { domain: { name: 'D' }, types: ONE('bool'), message: {} } },
  { id: 'deviation-bool-null', deviation: 'bool-strict', typed_data: { domain: { name: 'D' }, types: ONE('bool'), message: { v: null } } },
  { id: 'deviation-bool-string-zero', deviation: 'bool-strict', typed_data: { domain: { name: 'D' }, types: ONE('bool'), message: { v: '0' } } },
  // ethers parses quantity strings with JS BigInt(); the core takes only
  // [-]digits or [-]0x/0X hex (design 0002).
  { id: 'deviation-quantity-lone-minus', deviation: 'quantity-strict', typed_data: { domain: { name: 'D' }, types: ONE('uint256'), message: { v: '-' } } },
  { id: 'deviation-quantity-whitespace', deviation: 'quantity-strict', typed_data: { domain: { name: 'D' }, types: ONE('uint256'), message: { v: ' 12 ' } } },
  { id: 'deviation-quantity-plus', deviation: 'quantity-strict', typed_data: { domain: { name: 'D' }, types: ONE('uint256'), message: { v: '+5' } } },
  { id: 'deviation-quantity-binary', deviation: 'quantity-strict', typed_data: { domain: { name: 'D' }, types: ONE('uint256'), message: { v: '0b101' } } },
  { id: 'deviation-quantity-octal', deviation: 'quantity-strict', typed_data: { domain: { name: 'D' }, types: ONE('uint256'), message: { v: '0o17' } } },
  // A type's name with a ':', as Hyperliquid's user-signed actions have it
  // (design 0002, "A ':' in a type's name"); referenced, too, and in an array.
  { id: 'type-name-colon', typed_data: { domain: { name: 'HyperliquidSignTransaction', version: '1', chainId: 42161, verifyingContract: '0x' + '00'.repeat(20) }, types: { 'HyperliquidTransaction:Withdraw': [{ name: 'hyperliquidChain', type: 'string' }, { name: 'destination', type: 'string' }, { name: 'amount', type: 'string' }, { name: 'time', type: 'uint64' }] }, message: { hyperliquidChain: 'Mainnet', destination: ADDRESS.toLowerCase(), amount: '12.5', time: 1767225600000 } } },
  { id: 'type-name-colon-referenced', typed_data: { domain: { name: 'C' }, types: { 'M:Root': [{ name: 'one', type: 'P:Item' }, { name: 'many', type: 'P:Item[2]' }], 'P:Item': [{ name: 'id', type: 'uint32' }] }, message: { one: { id: 1 }, many: [{ id: 2 }, { id: 3 }] } } },
  // ethers takes any string as a type or field name; the core takes
  // identifiers only, but for a type's ':', so encodeType strings can't be
  // forged (design 0002).
  { id: 'deviation-field-name-colon', deviation: 'names-identifiers', typed_data: { domain: { name: 'D' }, types: { M: [{ name: 'a:b', type: 'uint8' }] }, message: { 'a:b': 1 } } },
  { id: 'deviation-type-name-colon-first', deviation: 'names-identifiers', typed_data: { domain: { name: 'D' }, types: { ':M': [{ name: 'a', type: 'uint8' }] }, message: { a: 1 } } },
  { id: 'deviation-field-name-not-identifier', deviation: 'names-identifiers', typed_data: { domain: { name: 'D' }, types: { M: [{ name: 'a,uint8 b', type: 'uint8' }] }, message: { 'a,uint8 b': 1 } } },
  { id: 'deviation-type-name-not-identifier', deviation: 'names-identifiers', typed_data: { domain: { name: 'D' }, types: { 'Mail Box': [{ name: 'a', type: 'uint8' }] }, message: { a: 1 } } },
  // ethers has no limits; the core does (design 0002, "Limits").
  { id: 'deviation-limit-name-length', deviation: 'limits', typed_data: { domain: { name: 'D' }, types: { M: [{ name: 'n'.repeat(257), type: 'uint8' }] }, message: { ['n'.repeat(257)]: 1 } } },
  { id: 'deviation-limit-types', deviation: 'limits', typed_data: { domain: { name: 'D' }, types: { M: Array.from({ length: 256 }, (_, i) => ({ name: `f${i}`, type: `T${i}` })), ...Object.fromEntries(Array.from({ length: 256 }, (_, i) => [`T${i}`, []])) }, message: Object.fromEntries(Array.from({ length: 256 }, (_, i) => [`f${i}`, {}])) } },
  { id: 'deviation-limit-fields-per-type', deviation: 'limits', typed_data: { domain: { name: 'D' }, types: { M: Array.from({ length: 257 }, (_, i) => ({ name: `f${i}`, type: 'bool' })) }, message: Object.fromEntries(Array.from({ length: 257 }, (_, i) => [`f${i}`, true])) } },
  { id: 'deviation-limit-dimensions', deviation: 'limits', typed_data: { domain: { name: 'D' }, types: ONE('uint8' + '[]'.repeat(33)), message: { v: [] } } },
  { id: 'deviation-limit-depth', deviation: 'limits', typed_data: { domain: { name: 'D' }, types: ONE('uint8' + '[]'.repeat(32)), message: { v: JSON.parse('['.repeat(32) + '1' + ']'.repeat(32)) } } },
  // ethers encodes a type named like a primitive with the primitive's
  // encoder (a struct "bool" hashes as true); the core refuses such names.
  { id: 'deviation-primitive-named-primary', deviation: 'names-identifiers', typed_data: { domain: { name: 'D' }, types: { bool: [{ name: 'v', type: 'uint8' }] }, message: { v: 1 } } },
  { id: 'error-primitive-named-primary-uint', typed_data: { domain: { name: 'D' }, types: { uint256: [{ name: 'b', type: 'bool' }] }, message: { b: true } } },
  // ethers hashes and signs a struct named EIP712Domain that the primary
  // type references, but its getPayload refuses such types, so there is no
  // view of what is signed (#88); the core refuses the name.
  { id: 'deviation-domain-type-referenced', deviation: 'domain-type', typed_data: { domain: { name: 'D' }, types: { M: [{ name: 'd', type: 'EIP712Domain' }], EIP712Domain: [{ name: 'name', type: 'string' }] }, message: { d: { name: 'x' } } } },
  // A type or field named __proto__ (#88, deviation proto-name). JSON.parse
  // makes it an own key, as a dApp's JSON does; an object literal would set
  // the prototype instead. ethers' TypedDataEncoder can't keep it: a type of
  // that name is lost (an error), and its visitor assigns a field of that
  // name into a plain object, so its payload, and the copy signTypedData
  // signs, lose the field, while TypedDataEncoder.hash still hashes it.
  // There is no view to match, and main (JavaScript) couldn't carry the
  // key either: the core refuses the name. `reference` records ethers' hash
  // and payload for each.
  ...PROTO_CASES,
  // ethers reads no fields of an empty struct, so any value (or none)
  // passes; the core wants an object, like every struct.
  { id: 'deviation-empty-struct-null', deviation: 'struct-object', typed_data: { domain: { name: 'D' }, types: { E: [], M: [{ name: 'e', type: 'E' }] }, message: { e: null } } },
  { id: 'deviation-empty-struct-string', deviation: 'struct-object', typed_data: { domain: { name: 'D' }, types: { E: [], M: [{ name: 'e', type: 'E' }] }, message: { e: 'x' } } },
  { id: 'deviation-empty-struct-missing', deviation: 'struct-object', typed_data: { domain: { name: 'D' }, types: { E: [], M: [{ name: 'e', type: 'E' }] }, message: {} } },
  // Accepted by both: aliases, null domain fields, chain id 0, empty structs.
  { id: 'uint-int-aliases', typed_data: { domain: { name: 'Alias' }, types: { M: [{ name: 'a', type: 'uint' }, { name: 'b', type: 'int' }] }, message: { a: '7', b: '-7' } } },
  { id: 'domain-null-field-skipped', typed_data: { domain: { name: null, version: '1', chainId: 0 }, types: ONE('uint8'), message: { v: 1 } } },
  { id: 'empty-struct', typed_data: { domain: { name: 'Empty' }, types: { M: [] }, message: {} } },
  { id: 'quantity-forms', typed_data: { domain: { name: 'Q' }, types: { M: [{ name: 'a', type: 'uint256' }, { name: 'b', type: 'int256' }, { name: 'c', type: 'uint256' }, { name: 'd', type: 'int16' }] }, message: { a: '0X1F', b: '-0x10', c: '00012', d: '-0' } } },
  { id: 'address-uppercase', typed_data: { domain: { name: 'A' }, types: ONE('address'), message: { v: '0x' + ADDRESS.slice(2).toUpperCase() } } },
  { id: 'domain-unknown-key-null-skipped', typed_data: { domain: { name: 'N', foo: null }, types: ONE('uint8'), message: { v: 1 } } },
  { id: 'unreachable-cycle-accepted', typed_data: { domain: { name: 'C' }, types: { M: [{ name: 'v', type: 'uint8' }], A: [{ name: 'b', type: 'B' }], B: [{ name: 'a', type: 'A' }] }, message: { v: 1 } } },
  { id: 'array-suffix-written-form', typed_data: { domain: { name: 'S' }, types: ONE('uint8[02]'), message: { v: [1, 2] } } },
  { id: 'error-duplicate-field', typed_data: { domain: { name: 'E' }, types: { M: [{ name: 'a', type: 'uint8' }, { name: 'a', type: 'uint8' }] }, message: { a: 1 } } },
  { id: 'error-mutual-reference', typed_data: { domain: { name: 'E' }, types: { A: [{ name: 'b', type: 'B' }], B: [{ name: 'a', type: 'A' }] }, message: {} } },
  { id: 'error-bad-width', typed_data: { domain: { name: 'E' }, types: ONE('uint7'), message: { v: 1 } } },
  { id: 'error-address-no-prefix', typed_data: { domain: { name: 'E' }, types: ONE('address'), message: { v: '8ba1f109551bd432803012645ac136ddd64dba72' } } },
  { id: 'error-quantity-empty', typed_data: { domain: { name: 'E' }, types: ONE('uint256'), message: { v: '' } } },
  { id: 'error-quantity-exponent', typed_data: { domain: { name: 'E' }, types: ONE('uint256'), message: { v: '1e3' } } },
];

// Typed data given as JSON text, which the core must read as JSON.parse
// reads it (#87): each number correctly rounded to the nearest double, ties
// to even, however it is spelled. ethers signs JSON.parse's value.
const PADDING = '0'.repeat(752);
const FIVE_TO_1075 = (5n ** 1075n).toString();
const textOf = (type, number) => `{"domain":{"name":"N"},"types":{"M":[{"name":"v","type":"${type}"}]},"message":{"v":${number}}}`;
const TYPED_DATA_TEXT = [
  { id: 'tie-plain', typed_data_json: textOf('uint256', '4503599627370496.5') },
  { id: 'tie-exponent', typed_data_json: textOf('uint256', '45035996273704965e-1') },
  { id: 'tie-up-to-even', typed_data_json: textOf('uint256', '4503599627370497.5') },
  // 2^52 + 1/2 with its integer significand padded by 752 zeros.
  { id: 'tie-padded', typed_data_json: textOf('uint256', `45035996273704965${PADDING}e-753`) },
  { id: 'tie-padded-negative', typed_data_json: textOf('int256', `-45035996273704965${PADDING}e-753`) },
  { id: 'above-tie-padded', typed_data_json: textOf('uint256', `45035996273704965${PADDING}1e-754`) },
  // 2^-1075, halfway between 0 and the smallest subnormal: 0. Just above
  // halfway it is the subnormal, which no integer type takes.
  { id: 'subnormal-half', typed_data_json: textOf('uint256', `${FIVE_TO_1075}${'0'.repeat(17)}e-1092`) },
  { id: 'subnormal-half-negative', typed_data_json: textOf('int256', `-${FIVE_TO_1075}${'0'.repeat(17)}e-1092`) },
  { id: 'error-subnormal-above-half', typed_data_json: textOf('uint256', `${FIVE_TO_1075}${'0'.repeat(17)}1e-1093`) },
  { id: 'error-unsafe-tie', typed_data_json: textOf('uint256', '9007199254740991.5') },
  { id: 'error-not-integral', typed_data_json: textOf('uint256', '4503599627370495.5') },
];

// The view's reports (design 0002, #88): what the primary_type and chain_id
// parameters are compared with. ethers ignores both and signs the inferred
// root; the expected reports come from the design text, not from ethers. A
// case with no report is one the core refuses.
//
// A named primary_type is the type the core signs (design 0002, "The named
// primary type", MetaMask's rule): it must be a string naming a type of
// `types`, and the types it doesn't reach play no part, though each is still
// checked. Where that makes the core's answer differ from ethers', the case
// is marked `deviation: 'named-primary'` and records `core`: a refusal, or
// ethers' own result over the named type's tree alone (namedTree), which
// ethers signs with that type as its single root.
const NAMED = (types, message) => ({ domain: { name: 'R' }, types, message });
const REPORT_MAIL = { domain: { name: 'Ether Mail', version: '1', verifyingContract: MAIL_DOMAIN.verifyingContract }, types: MAIL_TYPES, message: MAIL_MESSAGE };
const CHAIN = (chainId) => ({ domain: { name: 'C', chainId }, types: ONE('uint8'), message: { v: 1 } });
// The MetaMask test dApp's "Sign Typed Data V4" request (MetaMask/test-dapp
// 017a9f6b, src/components/signatures/signTypedDataV4-sign.js) on chain 1,
// in the core's form, as main sends it: `types` without EIP712Domain, the
// dApp's primaryType beside it. Its Group is a type Mail doesn't reach.
const METAMASK_V4 = {
  domain: { chainId: '1', name: 'Ether Mail', verifyingContract: '0xCcCCccccCCCCcCCCCCCcCcCccCcCCCcCcccccccC', version: '1' },
  types: {
    Group: [{ name: 'name', type: 'string' }, { name: 'members', type: 'Person[]' }],
    Mail: [{ name: 'from', type: 'Person' }, { name: 'to', type: 'Person[]' }, { name: 'contents', type: 'string' }, { name: 'attachment', type: 'bytes' }],
    Person: [{ name: 'name', type: 'string' }, { name: 'wallets', type: 'address[]' }],
  },
  message: {
    contents: 'Hello, Bob!',
    from: { name: 'Cow', wallets: ['0xCD2a3d9F938E13CD947Ec05AbC7FE734Df8DD826', '0xDeaDbeefdEAdbeefdEadbEEFdeadbeEFdEaDbeeF'] },
    to: [{ name: 'Bob', wallets: ['0xbBbBBBBbbBBBbbbBbbBbbbbBBbBbbbbBbBbbBBbB', '0xB0BdaBea57B0BDABeA57b0bdABEA57b0BDabEa57', '0xB0B0b0b0b0b0B000000000000000000000000000'] }],
    attachment: '0x',
  },
};
// M, the primary type, and U, a type it doesn't reach: well formed, then
// ill formed in each way the core checks every type for.
const UNUSED = (unused) => NAMED({ M: [{ name: 'v', type: 'uint8' }], ...unused }, { v: 1 });
const NAMED_PRIMARY = 'named-primary';
const TYPED_DATA_REPORTS = [
  { id: 'named-root', typed_data: REPORT_MAIL, primary_type: 'Mail', report: { named_type: 'match', chain: 'absent' } },
  // Mail's message isn't a Person: the named type is refused.
  { id: 'named-other-declared-type', typed_data: REPORT_MAIL, primary_type: 'Person', deviation: NAMED_PRIMARY },
  { id: 'named-undeclared-type', typed_data: REPORT_MAIL, primary_type: 'Order', deviation: NAMED_PRIMARY },
  { id: 'named-eip712domain', typed_data: REPORT_MAIL, primary_type: 'EIP712Domain', deviation: NAMED_PRIMARY },
  { id: 'named-case-differs', typed_data: REPORT_MAIL, primary_type: 'mail', deviation: NAMED_PRIMARY },
  { id: 'named-absent', typed_data: REPORT_MAIL, report: { named_type: 'unknown', chain: 'absent' } },
  // A non-string names no type, even beside a root of the same name: true,
  // false and null are valid struct names.
  { id: 'named-true-root-boolean', typed_data: NAMED({ true: [{ name: 'v', type: 'uint8' }] }, { v: 1 }), primary_type: true, deviation: NAMED_PRIMARY },
  { id: 'named-true-root-string', typed_data: NAMED({ true: [{ name: 'v', type: 'uint8' }] }, { v: 1 }), primary_type: 'true', report: { named_type: 'match', chain: 'absent' } },
  { id: 'named-false-root-boolean', typed_data: NAMED({ false: [{ name: 'v', type: 'uint8' }] }, { v: 1 }), primary_type: false, deviation: NAMED_PRIMARY },
  { id: 'named-null-root-null', typed_data: NAMED({ null: [{ name: 'v', type: 'uint8' }] }, { v: 1 }), primary_type: null, deviation: NAMED_PRIMARY },
  { id: 'named-null-root-string', typed_data: NAMED({ null: [{ name: 'v', type: 'uint8' }] }, { v: 1 }), primary_type: 'null', report: { named_type: 'match', chain: 'absent' } },
  { id: 'named-number', typed_data: REPORT_MAIL, primary_type: 1, deviation: NAMED_PRIMARY },
  { id: 'named-array', typed_data: REPORT_MAIL, primary_type: ['Mail'], deviation: NAMED_PRIMARY },
  { id: 'named-object', typed_data: REPORT_MAIL, primary_type: { Mail: [] }, deviation: NAMED_PRIMARY },
  { id: 'chain-match-number', typed_data: CHAIN(100), primary_type: 'M', chain_id: '100', report: { named_type: 'match', chain: 'match' } },
  { id: 'chain-match-hex-string', typed_data: CHAIN('0x64'), primary_type: 'M', chain_id: '100', report: { named_type: 'match', chain: 'match' } },
  { id: 'chain-match-hex-parameter', typed_data: CHAIN(100), chain_id: '0x64', report: { named_type: 'unknown', chain: 'match' } },
  { id: 'chain-match-leading-zeros', typed_data: CHAIN('0x0064'), chain_id: '00100', report: { named_type: 'unknown', chain: 'match' } },
  { id: 'chain-mismatch', typed_data: CHAIN(100), chain_id: '1', report: { named_type: 'unknown', chain: 'mismatch' } },
  { id: 'chain-unknown', typed_data: CHAIN(100), report: { named_type: 'unknown', chain: 'unknown' } },
  { id: 'chain-absent', typed_data: { domain: { name: 'C' }, types: ONE('uint8'), message: { v: 1 } }, chain_id: '1', report: { named_type: 'unknown', chain: 'absent' } },
  { id: 'chain-absent-without-parameter', typed_data: { domain: { name: 'C' }, types: ONE('uint8'), message: { v: 1 } }, report: { named_type: 'unknown', chain: 'absent' } },
  { id: 'chain-null', typed_data: CHAIN(null), chain_id: '1', report: { named_type: 'unknown', chain: 'absent' } },
  { id: 'chain-null-without-parameter', typed_data: CHAIN(null), report: { named_type: 'unknown', chain: 'absent' } },
  { id: 'chain-zero-match', typed_data: CHAIN(0), chain_id: '0', report: { named_type: 'unknown', chain: 'match' } },
  { id: 'chain-zero-mismatch', typed_data: CHAIN(0), chain_id: '1', report: { named_type: 'unknown', chain: 'mismatch' } },
  { id: 'chain-zero-unknown', typed_data: CHAIN(0), report: { named_type: 'unknown', chain: 'unknown' } },
  { id: 'chain-2-53-match', typed_data: CHAIN('9007199254740992'), chain_id: '0x20000000000000', report: { named_type: 'unknown', chain: 'match' } },
  { id: 'chain-max-u256-mismatch', typed_data: CHAIN(MAX_U256), chain_id: '0x' + 'f'.repeat(63) + 'e', report: { named_type: 'unknown', chain: 'mismatch' } },
  { id: 'named-mismatch-chain-mismatch', typed_data: CHAIN(1), primary_type: 'Mail', chain_id: '100', deviation: NAMED_PRIMARY },
  // The named primary type signed: types it doesn't reach (MetaMask's test
  // dApp, the field report of 2026-12-06), a type that isn't the root, and
  // a cycle it doesn't reach, which ethers lists in its payload too.
  { id: 'named-metamask-test-dapp-v4', typed_data: METAMASK_V4, primary_type: 'Mail', chain_id: '1', deviation: NAMED_PRIMARY, report: { named_type: 'match', chain: 'match' } },
  { id: 'named-unused-type', typed_data: UNUSED({ U: [{ name: 'x', type: 'uint8' }] }), primary_type: 'M', deviation: NAMED_PRIMARY, report: { named_type: 'match', chain: 'absent' } },
  { id: 'named-non-root-type', typed_data: { ...REPORT_MAIL, message: MAIL_MESSAGE.from }, primary_type: 'Person', deviation: NAMED_PRIMARY, report: { named_type: 'match', chain: 'absent' } },
  { id: 'named-unreachable-cycle', typed_data: UNUSED({ A: [{ name: 'b', type: 'B' }], B: [{ name: 'a', type: 'A' }] }), primary_type: 'M', deviation: NAMED_PRIMARY, report: { named_type: 'match', chain: 'absent' } },
  // Refused by both: unused types with no primary type named (ethers' rule
  // stands), a named type that isn't there, and an unused type that is ill
  // formed, which the core checks as it checks every type (eth-sig-util
  // ignores it: design 0002).
  { id: 'unnamed-metamask-test-dapp-v4', typed_data: METAMASK_V4, chain_id: '1' },
  { id: 'unnamed-unused-type', typed_data: UNUSED({ U: [{ name: 'x', type: 'uint8' }] }) },
  { id: 'named-undeclared-type-beside-unused', typed_data: METAMASK_V4, primary_type: 'Order', chain_id: '1' },
  { id: 'named-unused-bad-width', typed_data: UNUSED({ U: [{ name: 'x', type: 'uint7' }] }), primary_type: 'M' },
  { id: 'named-unused-unknown-type', typed_data: UNUSED({ U: [{ name: 'x', type: 'Missing' }] }), primary_type: 'M' },
  { id: 'named-unused-field-not-identifier', typed_data: UNUSED({ U: [{ name: 'a b', type: 'uint8' }] }), primary_type: 'M' },
  { id: 'named-unused-field-proto', typed_data: UNUSED({ U: [{ name: '__proto__', type: 'uint8' }] }), primary_type: 'M' },
  { id: 'named-unused-duplicate-field', typed_data: UNUSED({ U: [{ name: 'x', type: 'uint8' }, { name: 'x', type: 'uint8' }] }), primary_type: 'M' },
  { id: 'named-unused-primitive-name', typed_data: UNUSED({ bool: [{ name: 'x', type: 'uint8' }] }), primary_type: 'M' },
  { id: 'named-unused-type-not-identifier', typed_data: UNUSED({ 'U V': [{ name: 'x', type: 'uint8' }] }), primary_type: 'M' },
  { id: 'named-unused-too-many-fields', typed_data: UNUSED({ U: Array.from({ length: 257 }, (_, i) => ({ name: `f${i}`, type: 'uint8' })) }), primary_type: 'M' },
  { id: 'named-unused-name-too-long', typed_data: UNUSED({ U: [{ name: 'n'.repeat(257), type: 'uint8' }] }), primary_type: 'M' },
  { id: 'named-unused-too-many-dimensions', typed_data: UNUSED({ U: [{ name: 'x', type: 'uint8' + '[]'.repeat(33) }] }), primary_type: 'M' },
];

const SOCS = [
  { id: 'one-byte', identifier: '00'.repeat(32), payload: '01' },
  { id: 'thirty-two', identifier: '11'.repeat(32), payload: 'ab'.repeat(32) },
  { id: 'thirty-three', identifier: '22'.repeat(32), payload: 'cd'.repeat(33) },
  { id: 'full-4096', identifier: '33'.repeat(32), payload: Buffer.alloc(4096, 7).toString('hex') },
  { id: 'span-above-payload', identifier: '44'.repeat(32), payload: 'ef'.repeat(64), span: '1000000' },
  { id: 'span-below-payload', identifier: '55'.repeat(32), payload: 'ef'.repeat(64), span: '1' },
  // bee-js treats a 0n span as omitted: the payload length.
  { id: 'span-zero-means-length', identifier: '66'.repeat(32), payload: 'ef'.repeat(40), span: '0' },
  { id: 'span-max', identifier: '77'.repeat(32), payload: '01', span: (2n ** 64n - 1n).toString() },
];

// The named primary type's tree (design 0002, "The named primary type"):
// the type and every type it reaches, in the request's order. Each field's
// base is its type up to the first `[`, as ethers' splitArray reads it; a
// base that names no type is a primitive (or an alias), which ethers checks.
function namedTree(types, primary) {
  const reached = new Set();
  const visit = (name) => {
    if (reached.has(name) || !Object.hasOwn(types, name)) return;
    reached.add(name);
    for (const field of types[name]) visit(field.type.split('[')[0]);
  };
  visit(primary);
  return Object.fromEntries(Object.entries(types).filter(([name]) => reached.has(name)));
}

function keyFor(reference, mnemonicFor, { mnemonicId, key }) {
  const mnemonic = mnemonicFor(mnemonicId);
  const d = reference.derivation;
  if (key.kind === 'account') return d.deriveUserWallet(mnemonic, key.index);
  if (key.kind === 'bee_wallet') return d.deriveAllKeys(mnemonic).beeWallet;
  return d.derivePublisherKey(mnemonic, key.origin_index);
}

function toEthersTx(tx) {
  const ethersTx = {
    type: tx.type, chainId: BigInt(tx.chain_id), nonce: Number(tx.nonce), gasLimit: BigInt(tx.gas_limit),
    to: tx.to, value: BigInt(tx.value), data: tx.data,
  };
  if (BigInt(tx.nonce) > BigInt(Number.MAX_SAFE_INTEGER)) ethersTx.nonce = BigInt(tx.nonce);
  if (tx.type === 0) ethersTx.gasPrice = BigInt(tx.gas_price);
  else {
    ethersTx.maxFeePerGas = BigInt(tx.max_fee_per_gas);
    ethersTx.maxPriorityFeePerGas = BigInt(tx.max_priority_fee_per_gas);
  }
  return ethersTx;
}

async function settle(fn) {
  try {
    return { status: 'success', ...(await fn()) };
  } catch (error) {
    return { status: 'error', message: error.shortMessage || error.message };
  }
}

async function buildSigning(reference, mnemonicFor, meta) {
  const { ethers, beeJs } = reference;
  const keys = KEY_CASES.map((entry) => {
    const derived = keyFor(reference, mnemonicFor, entry);
    return { ...entry, address: derived.address, wallet: new ethers.Wallet(derived.privateKey) };
  });
  const byId = Object.fromEntries(keys.map((entry) => [entry.id, entry]));
  const accounts = keys.filter((entry) => entry.key.kind === 'account');

  const transactions = [];
  for (const { id, tx, deviation } of TRANSACTIONS) {
    for (const signer of accounts) {
      transactions.push({
        id: `${id}/${signer.id}`, keyId: signer.id, tx,
        ...(deviation ? { deviation } : {}),
        result: await settle(async () => {
          const raw = await signer.wallet.signTransaction(toEthersTx(tx));
          return { raw, hash: ethers.keccak256(raw) };
        }),
      });
    }
  }

  // Signed transactions read back as the intent store reads them
  // (design 0013, PRF-5e-1), those above included.
  const transactionDecoding = await buildTransactionDecoding(ethers, accounts[0].wallet,
    transactions.filter(({ result }) => result.status === 'success').map(({ id, result }) => ({ id, raw: result.raw })));

  const storageSignIns = [];
  for (const { id, privateKey, keyId, lines } of STORAGE_SIGN_INS) {
    const wallet = privateKey ? new ethers.Wallet(privateKey) : byId[keyId].wallet;
    const message = lines(wallet.address).join('\n');
    // Main signs no expiry at or before its clock, `Issued At`'s here
    // (storage-service.js: `Date.parse(expirationTime) <= Date.now()` is
    // invalid_params).
    const expiry = /^Expiration Time: (.*)$/m.exec(message);
    if (expiry) {
      assert.ok(Date.parse(expiry[1]) > Date.parse(/^Issued At: (.*)$/m.exec(message)[1]),
        `STOP: main refuses ${id}'s expiry`);
    }
    const signature = await wallet.signMessage(message);
    if (id === 'swip') assert.equal(signature, SWIP_SIGNATURE, "STOP: ethers doesn't give the SWIP's signature");
    storageSignIns.push({
      id, ...(privateKey ? { privateKey, address: wallet.address } : { keyId }), message,
      result: { status: 'success', signature },
    });
  }

  const messages = [];
  for (const { id, message } of MESSAGES) {
    for (const signer of accounts) {
      messages.push({
        id: `${id}/${signer.id}`, keyId: signer.id, message: '0x' + message,
        result: await settle(async () => ({
          signature: await signer.wallet.signMessage(Buffer.from(message, 'hex')),
        })),
      });
    }
  }

  // What the core shows of typed data it signs (#88): getPayload, for every
  // case the core accepts. A deviation is refused, so it has no view.
  const withPayload = (result, data, deviation) => {
    if (result.status !== 'success' || deviation) return result;
    return { ...result, payload: ethers.TypedDataEncoder.getPayload(data.domain, data.types, data.message) };
  };

  const typedData = [];
  for (const { id, typed_data: data, deviation, proto } of TYPED_DATA) {
    // What ethers' encoder alone makes of a __proto__ name: its hash and
    // its payload, recorded beside the signing result.
    const reference = proto
      ? await settle(async () => ({
        hash: ethers.TypedDataEncoder.hash(data.domain, data.types, data.message),
        payload: ethers.TypedDataEncoder.getPayload(data.domain, data.types, data.message),
      }))
      : null;
    for (const signer of accounts) {
      typedData.push({
        id: `${id}/${signer.id}`, keyId: signer.id, typed_data: data,
        ...(deviation ? { deviation } : {}),
        result: withPayload(await settle(async () => ({
          signature: await signer.wallet.signTypedData(data.domain, data.types, data.message),
          hash: ethers.TypedDataEncoder.hash(data.domain, data.types, data.message),
        })), data, deviation),
        ...(reference ? { reference } : {}),
      });
    }
  }

  const typedDataText = [];
  for (const { id, typed_data_json: text } of TYPED_DATA_TEXT) {
    for (const signer of accounts) {
      typedDataText.push({
        id: `${id}/${signer.id}`, keyId: signer.id, typed_data_json: text,
        result: withPayload(await settle(async () => {
          const data = JSON.parse(text);
          return {
            signature: await signer.wallet.signTypedData(data.domain, data.types, data.message),
            hash: ethers.TypedDataEncoder.hash(data.domain, data.types, data.message),
          };
        }), JSON.parse(text), undefined),
      });
    }
  }

  const typedDataReports = [];
  const signed = (signer, data) => settle(async () => ({
    signature: await signer.wallet.signTypedData(data.domain, data.types, data.message),
    hash: ethers.TypedDataEncoder.hash(data.domain, data.types, data.message),
  }));
  for (const { id, typed_data: data, report, deviation, ...parameters } of TYPED_DATA_REPORTS) {
    for (const signer of accounts) {
      const result = withPayload(await signed(signer, data), data, undefined);
      // What the core answers where it isn't ethers' (named-primary): a
      // refusal, or ethers' result over the named type's tree alone.
      let core;
      if (deviation) {
        assert.equal(deviation, NAMED_PRIMARY, id);
        if (report) {
          const tree = { ...data, types: namedTree(data.types, parameters.primary_type) };
          core = withPayload(await signed(signer, tree), tree, undefined);
          assert.equal(core.status, 'success', `${id}: ethers signs the named type's tree`);
          assert.equal(core.payload.primaryType, parameters.primary_type, `${id}: the named type is the tree's root`);
          assert.notDeepEqual(core, result, `${id}: no deviation`);
        } else {
          core = { status: 'error' };
          assert.equal(result.status, 'success', `${id}: ethers refuses it too, no deviation`);
        }
      } else {
        assert.equal(result.status, report ? 'success' : 'error', `${id}: the core answers as ethers`);
      }
      typedDataReports.push({
        id: `${id}/${signer.id}`, keyId: signer.id, typed_data: data,
        // Present only when the case passes it: null is a value.
        ...('primary_type' in parameters ? { primary_type: parameters.primary_type } : {}),
        ...('chain_id' in parameters ? { chain_id: parameters.chain_id } : {}),
        ...(deviation ? { deviation } : {}),
        ...(report ? { report } : {}),
        result,
        ...(core ? { core } : {}),
      });
    }
  }

  const bee = new beeJs.Bee('http://127.0.0.1:1633');
  const socs = [];
  for (const { id, identifier, payload, span } of SOCS) {
    for (const signer of keys) {
      const derived = keyFor(reference, mnemonicFor, signer);
      socs.push({
        id: `${id}/${signer.id}`, keyId: signer.id, identifier: '0x' + identifier, payload: '0x' + payload,
        ...(span ? { span } : {}),
        result: await settle(async () => {
          const cac = bee.makeContentAddressedChunk(
            Buffer.from(payload, 'hex'), span ? BigInt(span) : undefined
          );
          const soc = cac.toSingleOwnerChunk(
            new beeJs.Identifier(identifier), new beeJs.PrivateKey(derived.privateKey.slice(2))
          );
          return {
            span: soc.span.toBigInt().toString(),
            chunkAddress: '0x' + cac.address.toHex(),
            signature: '0x' + soc.signature.toHex(),
            owner: soc.owner.toChecksum(),
            socAddress: '0x' + soc.address.toHex(),
          };
        }),
      });
    }
  }

  return {
    meta,
    encodings: {
      quantities: 'decimal or 0x-hex strings, as on the core wire',
      bytes: '0x-prefixed lowercase hex',
      signature: '65 bytes r || s || v with v in {27, 28}, 0x hex',
      deviation: 'ethers signs these; the core must reject them (design 0002). In typedDataReports, named-primary marks a case the core answers as its core says, not as ethers (result)',
      typed_data_json: 'typed data as JSON text, which ethers signs as JSON.parse reads it; the core must read the text the same way',
      payload: "TypedDataEncoder.getPayload's output, for each typed-data case the core accepts: the core's view is it, with primaryType as primary_type (design 0002, #88)",
      reference: 'for a type or field named __proto__, which the core refuses (proto-name): ethers\' TypedDataEncoder.hash and getPayload of the input alone, beside the signing result',
      report: 'the view\'s named_type and chain for the primary_type and chain_id given, from the design text: ethers ignores both. A report case without one is refused by the core',
      core: "for a report case marked deviation named-primary (design 0002, The named primary type): what the core answers instead of result, ethers' own: a refusal, or ethers' signature, hash and getPayload over the named type and the types it reaches alone, of which it is the single root",
      storageSignIns: "the storage sign-in (design 0002's amendment): message is the text, signed as ethers' Wallet.signMessage of its UTF-8; swip names its key (privateKey, address: Foundry's anvil key #0, the SWIP's test vector), the others a key of keys (keyId)",
      transactionDecoding: "signed bytes as the intent store checks them (verifySigned and signerOf, wallet/intent-store.js): ethers' Transaction.from, a signature, type 0 or 2, tx.serialized equal to raw. verdict is the first check that fails: undecodable (Transaction.from throws; message is ethers'), unsigned, unsupported_type (type), unserializable (tx.serialized throws; message is ethers'), not_canonical; or accepted, with the fields ethers decoded (decimal strings, lowercase addresses; v as a legacy transaction carries it; s as written), digest (tx.unsignedHash), hash (keccak256 of raw) and signer (tx.from, null where it throws). Entries marked deviation tx-other-types are types 1, 3 and 4 that ethers refuses before its type check; core is the core's answer",
    },
    keys: keys.map(({ id, mnemonicId, key, address }) => ({ id, mnemonicId, key, address })),
    transactions, transactionDecoding, messages, typedData, typedDataText, typedDataReports, socs, storageSignIns,
  };
}

module.exports = { buildSigning, TYPED_DATA };
