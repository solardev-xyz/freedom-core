'use strict';

// The swarm reference's main-process modules, loaded whole from the
// checkout for each run, with main's later changes to them applied in memory
// (swarm-patches.js), over a scripted world (design 0015, SWM-1).
// Everything under src/ is loaded fresh, so each run starts with the
// modules' own state empty (read budgets, tag owners, the GSOC cache, the
// feed store's cache, the dispatcher's manifest checks). The packages
// (bee-js, core-sdk, ethers, better-sqlite3) are the checkout's install,
// loaded once.
//
// Stubbed, as the world a run scripts:
// - Electron and electron-log, main's logger: inert; a guest's webContents
//   is the run's live guest, on the default session;
// - the service registry: the fake node's URL (`getAntApiUrl`);
// - the publish setup service: the run's readiness (`getPublishReadiness`);
// - the Ant manager: whose node it is (`ant`), for the PSS mailbox;
// - the vault timer: each reset noted;
// - the identity core (`core/vault-backend.js`): the vault's status, its
//   addresses for the test keys of keys.json (`abandon-12`'s Bee wallet and
//   publisher keys) or the locked vault's refusal, and `sign.soc`, which
//   signs with core-sdk's own makeContentAddressedChunk(…).toSingleOwnerChunk(…)
//   under the key the reference names, each call noted;
// - identity-manager.js's own lower modules (its profile paths, the node
//   identity guard, the Radicle gate, private files, the fs offload), for
//   its requires only, as stores.js loads it: the module itself is the
//   reference's, so every text it answers is its own;
// - the core's grant mirror (`core/grants.js`): the run's Swarm grants,
//   each write noted;
// - the Freedom data directory: a fresh directory per run, where the feed
//   store, the manifest store, the publish history and settings.json keep
//   their files.

const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const Module = require('node:module');
const { createRequire } = Module;
const { patchedSources } = require('./swarm-patches');

const SILENT = { info() {}, warn() {}, error() {}, debug() {}, log() {}, verbose() {} };
// A world with `ipc` (a Map) keeps each IPC handler the modules register,
// by channel, so a case can call it as the chrome would; one with `pick`
// answers the native file dialog with that path.
const ELECTRON = (dir, world = {}) => ({
  ipcMain: { handle(channel, fn) { world.ipc?.set(channel, fn); }, on() {}, removeHandler() {} },
  app: { getPath: () => dir, isPackaged: false },
  dialog: { showOpenDialog: async () => (world.pick ? { canceled: false, filePaths: [world.pick] } : { canceled: true, filePaths: [] }) },
  BrowserWindow: { getAllWindows: () => [], fromId: () => null, getFocusedWindow: () => null },
  session: { defaultSession: {} },
  webContents: { fromId: () => null, getAllWebContents: () => [] },
  nativeTheme: {},
});
const inert = () => {};

/** The test keys the signer uses: keys.json's `abandon-12`. */
function testKeys(keysJson) {
  const vector = keysJson.vectors.find((v) => v.id === 'abandon-12');
  assert.ok(vector, 'keys.json lacks abandon-12');
  const publishers = new Map(vector.publisherKeys.map((k) => [k.originIndex, k]));
  // The user wallets' accounts, by index: the addresses a wallet list holds.
  const users = new Map(vector.userWallets.map((k) => [k.accountIndex, k]));
  // A site's own keys (#1155, #991), by site and number: the sites keys.json
  // derives them for.
  const sitePublishers = new Map(vector.sitePublisherKeys.map((k) => [`${k.site}\n${k.index}`, k]));
  const siteEncryption = new Map(vector.siteEncryptionKeys.map((k) => [k.site, k]));
  return { bee: vector.beeWallet, publishers, users, sitePublishers, siteEncryption };
}

// Whose node it is (a world's `ant`), as ant-manager.js tells it: Freedom's
// own antd, another's node it reuses or reaches, or not known yet, the node
// still starting.
const ANT = {
  own: { settled: true, managed: true, bundled: true },
  other: { settled: true, managed: false, bundled: false },
  starting: { settled: false, managed: true, bundled: false },
};

/** The reference's patched modules, by their path in the checkout: read once. */
const patched = new Map();
function patchesOf(checkout) {
  if (!patched.has(checkout)) patched.set(checkout, patchedSources(checkout));
  return patched.get(checkout);
}

/**
 * Loads the reference fresh and returns its modules and the run's state.
 * `world`: { nodeUrl, ant, readiness, unlocked, grants, keys, core, dir, clock }.
 */
function loadReference(checkout, world) {
  const src = path.join(checkout, 'src') + path.sep;
  for (const key of Object.keys(require.cache)) {
    if (key.startsWith(src)) delete require.cache[key];
  }
  const events = world.events;
  const { core, keys } = world;
  // A world the case didn't script (a key keys.json lacks): the run fails
  // after its step (world.fatal), whatever the reference made of the throw.
  const fatal = (message) => {
    world.fatal ??= new Error(message);
    return world.fatal;
  };
  const signSoc = (key, { identifier, payload, span }, options = {}) => {
    const record = {
      key,
      identifier: Buffer.from(identifier).toString('hex'),
      payload: Buffer.from(payload).toString('hex'),
      ...(span !== undefined && span !== null ? { span: String(span) } : {}),
      ...(options.authorization ? { authorization: options.authorization } : {}),
      page: options.page ?? null,
    };
    events.push({ sign_soc: record });
    if (!world.unlocked) return Promise.reject(Object.assign(new Error('Vault is locked'), { code: 'vault_locked' }));
    let privateKey;
    if (key.kind === 'bee_wallet') privateKey = keys.bee.privateKey;
    else if (key.kind === 'publisher') privateKey = keys.publishers.get(key.origin_index)?.privateKey;
    else if (key.kind === 'site_publisher') privateKey = keys.sitePublishers.get(`${key.site}\n${key.index}`)?.privateKey;
    if (!privateKey) return Promise.reject(fatal(`no test key for ${JSON.stringify(key)}`));
    const cac = core.makeContentAddressedChunk(payload, span === undefined || span === null ? undefined : BigInt(span));
    const soc = cac.toSingleOwnerChunk(new core.Identifier(identifier), privateKey.replace(/^0x/, ''));
    return Promise.resolve({
      signature: '0x' + soc.signature.toHex(),
      owner: soc.owner.toChecksum(),
      chunk_address: '0x' + cac.address.toHex(),
      soc_address: '0x' + soc.address.toHex(),
      span: cac.span.toBigInt().toString(),
    });
  };
  const grantStore = () => ({
    get: (key) => (world.grants[key] ? structuredClone(world.grants[key]) : null),
    all: () => Object.values(world.grants).map((g) => structuredClone(g)),
    // The entries by key in the file's order, and the parked batch claims
    // (swarm-storage-claims.json, #1416): what the core's claimant lookup
    // reads.
    entries: () => Object.entries(world.grants).map(([key, g]) => [key, structuredClone(g)]),
    claims: () => structuredClone(world.parked ?? {}),
    whenLoaded: async () => world.grantsLoaded !== false,
    grant: async (change, caller) => {
      const key = change.key ?? caller?.origin;
      events.push({ grant: { change, caller: caller === null ? 'shell' : (typeof caller === 'string' ? caller : 'page') } });
      // A new entry's rules, as the core's store writes them: main's
      // DEFAULT_AUTO_APPROVE, `storage` included since #1416.
      const record = world.grants[key] || { origin: key, connectedAt: world.clock.now, lastUsed: world.clock.now,
        autoApprove: { publish: false, feeds: false, signing: false, messaging: false, storage: false } };
      if (change.op === 'connect') world.grants[key] = record;
      else if (change.op === 'flag') world.grants[key] = { ...record, autoApprove: { ...record.autoApprove, [change.flag]: true } };
      else if (change.op === 'messaging') world.grants[key] = { ...record, messaging: true };
      // The storage grant (#1416), as the core's store writes it: a
      // connected site's, its batch claims kept.
      else if (change.op === 'storage' && world.grants[key]) {
        world.grants[key] = { ...record, storage: { grantedAt: world.clock.now, batches: record.storage?.batches || {} } };
      }
      // An ACT grant (#1187), as the core's store writes it.
      else if (change.op === 'act' && world.grants[key]) {
        const act = record.act && typeof record.act === 'object' ? record.act : {};
        world.grants[key] = { ...record, act: { ...act, [change.publisher]: { grantedAt: world.clock.now } } };
      }
    },
    revoke: async (key, what, caller) => {
      events.push({ revoke: { key, what, caller: caller === null ? 'shell' : (typeof caller === 'string' ? caller : 'page') } });
      const record = world.grants[key];
      if (!record) return;
      if (what === 'grant') delete world.grants[key];
      else if (what === 'messaging') world.grants[key] = { ...record, messaging: false };
      // The storage revoke: the grant and its rule go, the claims stay.
      else if (what === 'storage') {
        if (record.storage?.grantedAt) {
          world.grants[key] = { ...record, storage: { batches: record.storage.batches || {} },
            autoApprove: { ...record.autoApprove, storage: false } };
        }
      }
      else if (what?.act) {
        const { [what.act]: _gone, ...act } = record.act || {};
        const { act: _old, ...rest } = record;
        world.grants[key] = Object.keys(act).length > 0 ? { ...rest, act } : rest;
      }
      else if (what?.flag) world.grants[key] = { ...record, autoApprove: { ...record.autoApprove, [what.flag]: false } };
    },
    // A batch claim (#1416's recordStorageBatch, which only swarm_addBatch
    // makes), as the core's store writes it: under the storage grant,
    // `storage.batches[batchId] = { relay, addedAt }`; a batch map that is
    // truthy and not an object is refused (storage-batches-shape).
    recordBatch: (key, batch, relay) => {
      const record = world.grants[key];
      const storage = record?.storage;
      const batches = storage?.batches;
      const isMap = batches && typeof batches === 'object' && !Array.isArray(batches);
      const recorded = !!storage?.grantedAt && (isMap || !batches);
      events.push({ claim: { key, batch, relay, recorded } });
      if (!recorded) return false;
      world.grants[key] = { ...record, storage: { ...storage, batches: { ...(batches || {}), [batch]: { relay, addedAt: world.clock.now } } } };
      return true;
    },
    // A claim removed (#1416's removeStorageBatch, when the node refused
    // the batch), as the core's store removes it: from the site's entry,
    // else from its parked claims.
    removeBatch: (key, batch) => {
      const isMap = (b) => b && typeof b === 'object' && !Array.isArray(b);
      const live = world.grants[key]?.storage?.batches;
      let removed = false;
      if (isMap(live) && Object.hasOwn(live, batch)) {
        const { [batch]: _gone, ...rest } = live;
        world.grants[key] = { ...world.grants[key], storage: { ...world.grants[key].storage, batches: rest } };
        removed = true;
      } else if (isMap(world.parked?.[key]?.batches) && Object.hasOwn(world.parked[key].batches, batch)) {
        const { [batch]: _gone, ...rest } = world.parked[key].batches;
        if (Object.keys(rest).length) world.parked[key] = { ...world.parked[key], batches: rest };
        else delete world.parked[key];
        removed = true;
      }
      events.push({ unclaim: { key, batch, removed } });
      return removed;
    },
    // `approval.touch`: a page's last use, under `page`.
    touch: async (page) => {
      events.push({ touch: page?.origin === undefined ? 'shell' : 'page' });
      if (world.grants[page?.origin]) world.grants[page.origin] = { ...world.grants[page.origin], lastUsed: world.clock.now };
    },
  });
  // The identity core's vault (core/vault-backend.js), as identity-manager.js
  // and the signer call it: its status, the addresses of keys.json's test
  // keys while it is unlocked, the core's refusal while it is locked.
  const lockedError = () => Object.assign(new Error('Vault is locked'), { code: 'vault_locked' });
  const vaultBackend = {
    status: async () => ({ exists: true, unlocked: world.unlocked }),
    addresses: async ({ accounts = [], publishers = [] } = {}) => {
      if (!world.unlocked) throw lockedError();
      if (accounts.length) throw fatal('the swarm vectors derive no user wallet');
      return {
        user_wallets: [],
        bee_wallet: keys.bee.address,
        publishers: publishers.map((index) => {
          const key = keys.publishers.get(index);
          if (!key) throw fatal(`keys.json has no publisher key at index ${index}`);
          return { origin_index: index, address: key.address };
        }),
        radicle: null,
      };
    },
    // The user's accounts (`accounts.list`): none, or the world's; a world's
    // `throws`, a list the core fails.
    accounts: {
      list: async () => {
        if (world.accounts === 'throws') throw Object.assign(new Error('The accounts could not be read'), { code: 'storage' });
        return structuredClone(world.accounts ?? []);
      },
    },
    sign: {
      soc: signSoc,
      // A page's storage sign-in (#1416), as the core's vault signs it
      // (design 0002's amendment): EIP-191 by the Bee wallet, keys.json's,
      // with ethers' own signMessage as main's signer had it; the core's
      // refusal while locked, and for a message that names another address
      // (`other_key`, main's mismatch).
      storageSignIn: async (message, { approval } = {}) => {
        events.push({ sign_in: { message, approval } });
        if (!world.unlocked) throw lockedError();
        const { Wallet, getAddress } = createRequire(path.join(checkout, 'package.json'))('ethers');
        if (message.split('\n')[1] !== getAddress(keys.bee.address)) {
          throw Object.assign(new Error('another key'), { code: 'other_key' });
        }
        return new Wallet(keys.bee.privateKey).signMessage(message);
      },
    },
    // A site's own keys, as the core's vault derives them from the test
    // mnemonic (keys.json): a publisher key's address, and the encryption
    // key main's handlers agree secrets with; the core's refusal while
    // locked.
    siteKeys: {
      publisherAddress: async (site, index) => {
        if (!world.unlocked) throw lockedError();
        const key = keys.sitePublishers.get(`${site}\n${index}`);
        if (!key) throw fatal(`keys.json has no publisher key ${index} for ${site}`);
        return key.address;
      },
      encryptionKey: async (site) => {
        if (!world.unlocked) throw lockedError();
        const key = keys.siteEncryption.get(site);
        if (!key) throw fatal(`keys.json has no encryption key for ${site}`);
        return { privateKey: key.privateKey, publicKey: key.publicKey, path: key.path };
      },
    },
    touch: inert,
  };
  // identity-manager.js's own lower modules, for its requires only (as
  // stores.js loads it): profile paths in the run's directory, the node,
  // Radicle and file wiring inert.
  const identityStubs = {
    'src/main/fs-offload.js': {},
    'src/main/profile-paths.js': {
      getIdentityDataDir: () => path.join(world.dir, 'identity'),
      getAntDataDir: () => path.join(world.dir, 'ant'),
      getIpfsDataDir: () => path.join(world.dir, 'ipfs'),
      getRadicleDataDir: () => path.join(world.dir, 'radicle'),
      prepareRadicleDataDir: async () => {},
    },
    'src/main/profile-resolver.js': { getActiveProfile: () => ({ id: 'default' }) },
    'src/main/windows/request-window.js': { forSenderWindow: (fn) => fn },
    'src/main/core/node-identity-guard.js': { blockNode: inert, unblockNode: inert, nodeWriteStatus: () => null, restoreNodeWrite: inert },
    'src/main/radicle/radicled-gate.js': { withRadicleGate: (fn) => fn() },
    'src/main/radicle/radicle-backend-kind.js': { radicleBackendKind: () => 'service' },
    'src/main/private-files.js': { withPrivateDir: inert },
    'src/main/swarm/ant-keystore-password.js': {},
  };
  const identityManager = path.join(checkout, 'src', 'main', 'identity-manager.js');
  const stubs = {
    'src/main/service-registry.js': { getAntApiUrl: () => world.nodeUrl },
    // main's chain-data router (#1416's chain reads), which the pin lacks:
    // the world's PostageStamp contract, each read noted.
    'src/main/networks/chain-data-router.js': { request: (chainId, method, params) => world.chainRequest(chainId, method, params) },
    'src/main/swarm/publish-setup-service.js': {
      getPublishReadiness: async () => {
        events.push({ readiness: 'publish', after_requests: world.requestCount ? world.requestCount() : 0 });
        if (world.readiness === 'throws') throw new Error('readiness failed');
        return world.readiness;
      },
    },
    'src/main/ant-manager.js': {
      isNodeSettled: () => ANT[world.ant].settled,
      isManagedAntNode: () => ANT[world.ant].managed,
      isBundledAntNode: () => ANT[world.ant].bundled,
    },
    'src/main/vault-timer.js': { resetVaultAutoLockTimer: () => events.push({ vault_timer_reset: true }) },
    'src/main/core/vault-backend.js': { vaultBackend },
    'src/main/core/grants.js': { grantStore },
    'src/main/freedom-root.js': { getFreedomDataPath: (name) => path.join(world.dir, name) },
    'src/main/logger.js': SILENT,
    'src/main/private/private-windows.js': { isPrivateWebContents: () => false, getPartitionForWebContents: () => null },
    // The bzz: handler, as the manifest check fetches a document's
    // swarm-manifest.json and freedom-manifest.json (#1160) on its guest's
    // session: the world's file of that name (`swarmManifest`, `manifest`),
    // or the node's 404.
    'src/main/swarm/bzz-protocol.js': {
      handleBzzRequest: async (request) => {
        const named = /^bzz:\/\/[^/]+\/(swarm|freedom)-manifest\.json$/.exec(request.url);
        if (!named) throw new Error(`no bzz: ${request.url} in the harness`);
        events.push({ manifest_fetch: request.url });
        // A world's scripted fetch: a status and body, or a throw.
        if (world.manifestFetch) {
          const fetched = world.manifestFetch(request.url);
          if (fetched.throws) throw new Error(fetched.throws);
          return new Response(fetched.body, { status: fetched.status });
        }
        const file = named[1] === 'swarm' ? world.swarmManifest : world.manifest;
        if (file === undefined) return new Response('Not Found', { status: 404 });
        return new Response(JSON.stringify(file), { status: 200, headers: { 'content-type': 'application/json' } });
      },
    },
  };
  const electron = ELECTRON(world.dir, world);
  const originalLoad = Module._load;
  Module._load = function load(request, parent, isMain) {
    if (parent?.filename?.startsWith(src)) {
      if (request === 'electron') return electron;
      if (request === 'electron-log') return SILENT;
      // Subscription ids: deterministic, from the world's counter.
      if (request === 'crypto' && world.crypto && parent.filename.endsWith(`${path.sep}subscription-registry.js`)) return world.crypto;
      // Consent tokens: deterministic, from the world's own counter.
      if (request === 'crypto' && world.tokenCrypto && parent.filename.endsWith(`${path.sep}permission-manifests.js`)) return world.tokenCrypto;
      if (request.startsWith('.')) {
        // A module main added (swarm-patches.js), which the pin doesn't
        // have: compiled from the patch, once.
        const added = path.resolve(path.dirname(parent.filename), request.endsWith('.js') ? request : `${request}.js`);
        const addedRel = path.relative(checkout, added).split(path.sep).join('/');
        // A module main has that the pin doesn't, scripted by the world.
        if (!fs.existsSync(added) && Object.hasOwn(stubs, addedRel)) return stubs[addedRel];
        if (!fs.existsSync(added) && sources.has(addedRel)) {
          if (!Module._cache[added]) {
            const module = new Module(added, parent);
            module.filename = added;
            module.paths = Module._nodeModulePaths(path.dirname(added));
            Module._cache[added] = module;
            module._compile(sources.get(addedRel), added);
            module.loaded = true;
          }
          return Module._cache[added].exports;
        }
        const resolved = Module._resolveFilename(request, parent, isMain);
        const rel = path.relative(checkout, resolved).split(path.sep).join('/');
        if (Object.hasOwn(stubs, rel)) return stubs[rel];
        if (parent.filename === identityManager && Object.hasOwn(identityStubs, rel)) return identityStubs[rel];
      }
    }
    return originalLoad.call(this, request, parent, isMain);
  };
  const sources = patchesOf(checkout);
  const originalJs = Module._extensions['.js'];
  Module._extensions['.js'] = function compile(module, filename) {
    const source = filename.startsWith(src) ? sources.get(path.relative(checkout, filename).split(path.sep).join('/')) : undefined;
    if (source === undefined) originalJs(module, filename);
    else module._compile(source, filename);
  };
  const restore = () => {
    Module._load = originalLoad;
    Module._extensions['.js'] = originalJs;
  };
  const requireRef = createRequire(path.join(checkout, 'src', 'main', 'swarm', 'index.js'));
  try {
    return {
      provider: requireRef('./swarm-provider-ipc.js'),
      feedStore: requireRef('./feed-store.js'),
      feedService: requireRef('./feed-service.js'),
      chunkService: requireRef('./chunk-service.js'),
      swarmService: requireRef('./swarm-service.js'),
      publishService: requireRef('./publish-service.js'),
      messagingService: requireRef('./messaging-service.js'),
      history: requireRef('./publish-history.js'),
      manifests: requireRef('./permission-manifests.js'),
      permissions: requireRef('./swarm-permissions.js'),
      registry: requireRef('./subscription-registry.js'),
      miner: requireRef('./gsoc-miner.js'),
      antApi: requireRef('./ant-storage-api.js'),
      batchErrors: requireRef('./batch-errors.js'),
      identityManager: requireRef('../identity-manager.js'),
      pageSwarm: requireRef('../page/page-swarm.js'),
      load: (rel) => requireRef(rel),
      restore,
    };
  } catch (err) {
    restore();
    throw err;
  }
}

function scratchDir() {
  return fs.mkdtempSync(path.join(os.tmpdir(), 'freedom-core-swarm-vectors-'));
}

module.exports = { loadReference, testKeys, scratchDir, SILENT };
