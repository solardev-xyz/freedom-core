# Golden vectors from the desktop JavaScript

**These are public test secrets. Never fund these keys, wallets or addresses, and never use these passwords or mnemonics for real data.**

The oracle is Freedom Browser at commit
`fb540328162839e68150fe2c5e517edb86734d1c`. The generator imports its real
`src/main/identity/{derivation,formats,vault}.js` with `createRequire` anchored in
that checkout. It uses the installed packages from that checkout and adds no npm
dependencies. It does not implement derivation, encryption or identity encoding.
One file with no reference needs a construction Node doesn't offer whole:
`keystore.json` seals with HPKE (RFC 9180). `generator/hpke.js` composes it from
`node:crypto`'s primitives alone (X25519 `diffieHellman`, HMAC-SHA256 and AES-GCM),
step by step as the RFC writes it, and implements no primitive of its own.
`check.test.js` pins the composition to the RFC's own test vectors (Appendix A.1.1,
and the AES-256-GCM suite's entry in the JSON file Appendix A cites), and the Rust
replay opens every seal with the `hpke` crate.

The Radicle vectors (`radicle-*.json`) have their own reference: freedom-browser's
`integration/rust-core` at commit `1ea598373fcc406bed8a3df1e54b734dcc4e5ac5`
(`RADICLE_REFERENCE_COMMIT` in `generate.js`). Their generators load that checkout's
main-process modules, whose main the service replaces, and freedom-browser's parity
harness (`src/main/radicle/radicle-vectors.test.js`) replays every recorded `main`
against them. The Radicle reference moves on its own, deliberately, when that main
changes what the vectors record; moving the shared reference instead would re-derive
every other file from another browser and break the random fixtures' `meta`.

`approvals.json` has a third reference, for the same reason: freedom-browser's
`integration/rust-core` at commit `7f85551d82bddb1337df73b331785e969d62d1b9`
(`APPROVALS_REFERENCE_COMMIT` in `generate.js`), which has SEC-1's eleventh token
kind (#1016) and design 0011's page tokens (PRQ-5a). Its generator loads that
checkout's `src/main/wallet/signing-confirmation.js`, which requires only Node's
`crypto` and `src/shared/origin-utils.js`: no package is read, so the checkout needs
no install, and its `meta` names the commit, the Node version and the generator path. Its
x402 code (X402-1) runs over the main reference's installed `@x402/core` and `@x402/evm`,
which `meta.packages` names.

`profiles.json` (design 0013, PRF-3) uses the approvals reference's checkout too
(`PROFILES_REFERENCE_COMMIT` in `generate.js`, the same commit): its profile modules
(`profile-catalog.js`, `profile-resolver.js`, `profile-lock.js`,
`profile-switch-scheme.js`) are byte for byte `integration/rust-core`'s at `2f0c571f`.
They require one package, `proper-lockfile`, which is resolved from the main
reference's install: the same version (4.1.2) and integrity in both lockfiles. Its
`meta` names that package.

`journal.json` (design 0013, PRF-5d) uses the approvals reference's checkout too
(`JOURNAL_REFERENCE_COMMIT` in `generate.js`, the same commit): its
`src/main/lib/durable-journal.js` is byte for byte `integration/rust-core`'s at `5e62992a`
(the module last changed in `db09e7f7`), and the shared reference predates it. The module
requires only Node's `fs`, `path` and `crypto`, so nothing is installed or stubbed. The other
direction, the reference's `readJournal` reading files the core wrote, is
`generator/interop.test.js`'s, against a testhooks build's `test-journal`.

`eip1193.json` (design 0012, APR-5a) uses the approvals reference's checkout too
(`EIP1193_REFERENCE_COMMIT` in `generate.js`, the same commit). Its `src/main/page/` is
design 0011's Ethereum dispatcher whole (PRQ-3 to PRQ-6), from before APB-1 to APB-3 moved
its tokens, standing rules and grants into the core, so no answer it records is the
core's own. The dispatcher's modules read one package, ethers. `signing-utils.js` and
`transaction-service.js` read it too. It is resolved from the main reference's install:
the same version (6.17.0) and integrity in both lockfiles. The file's `meta` names that package.

`stores.json` (design 0013, PRF-5a) has a fourth reference: freedom-browser's
`integration/rust-core` at commit `9d4ea62516034731dea082c6d81765e355f1182f`
(`STORES_REFERENCE_COMMIT` in `generate.js`), whose `src/main/identity-manager.js`
has the Safe owners' address checks (#1065, #1078), the verified deployed mark (#1066)
and the identity core's vault backend. Its generator loads that file whole, unpatched,
with its requires stubbed, and reads no package of the checkout's, so it needs no
install: ethers (its `isAddress`) and `@sinonjs/fake-timers` (`createdAt`) come from the
main reference's install, the same versions (6.17.0 and 15.4.0) and integrity in both
lockfiles, and the file's `meta` names them. Like the Radicle reference, it moves on its
own.

`sqlite.json` (PRF-5g-1) has the same reference: its generator loads the reference's
`src/main/payment-history.js` and `src/main/swarm/publish-history.js`, unchanged from it
to `integration/rust-core`'s head when it was added, and the driver is better-sqlite3 from
the main reference's install (13.0.3, the same integrity in both lockfiles). From 13.x the
package ships Node-API prebuilds for every platform inside its tarball, which `npm ci
--ignore-scripts` unpacks and whose loader picks the running Node's, so CI's Node 24 needs
no rebuild.

`bee-seal.json` (design 0013's 5.4c, PRF-7f) has the same reference: its generator
(`generator/bee-seal.js`) loads the reference's `src/main/swarm/ant-keystore-password.js`
(#946's seal) and `ant-config-password.js` (the `password:` line), with the latter's fixture of
serde_yaml verdicts (`src/main/swarm/__fixtures__/ant-config-password.serde-yaml.json`, 86
cases from Ant v0.5.77's `BeeConfig`). The three are byte for byte `integration/rust-core`'s
at `25801e8c2`; the file's `meta.files` holds each one's git blob id, so a later head can be
compared with `git rev-parse <commit>:<path>`. It reads no package. The keystore module runs
whole over the real `private-files.js` in a fresh owner-only directory per run, with
`require('electron')` answered by a stub `safeStorage` (the file's `safe_storage` says how it
stands in: the reference's own tests' `fakeSafeStorage`), under each `process.platform`
(Linux opens only a keyring's `v11` or `v12` ciphertext). `readSeal` isn't exported:
`naming.js`'s harness appends a test-only export of it, and every record's verdict is also
taken end to end through `unsealPassword`. The keystores are `fixtures/bee-keystores.json`'s.
The core reads both as migration input (PRF-7h's `nodes.adopt_bee_password`), and
`fc-bee` replays the file (`crates/fc-bee/tests/vectors.rs`). `generate.js` builds it last, once
`fixtures/bee-keystores.json` is verified (each keystore decrypted with its password), since
its seals bind to those keystores: a damaged keystore fails as the fixture's. The commands
below regenerate and check it; it adds no checkout or install.

`wallet-seed.json` (BIP-39 passphrases, freedom-browser #1107), `wallet-paths.json`
(wallet accounts at a path the user chose, #1095) and `account-list.json` (the account list
file, #1037) have their own reference, freedom-browser's
`main` at commit `893566f6cdee14fcec8c959ac768ccb50d8176d3`
(`WALLET_REFERENCE_COMMIT` in `generator/wallet-reference.js`): the others predate
them. Their generators run by themselves, not under `generate.js`, and load that
checkout's `src/main/identity/derivation.js` and `vault.js`, `wallet-paths.js` and
`account-list.js` its `identity-manager.js` over them, and `account-list.js` its
`wallet/account-list.js` and Safe predictor, unpatched. The packages are the
main reference's, at the same versions and integrity in both lockfiles, so CI links
`wallet-reference/node_modules` to that install. Like the Radicle reference, it moves on its
own. `wallet-seed.json`'s vaults are random, and stay as they were first made. Two of its cases
deviate: a vault whose passphrase isn't text, which no writer makes, unlocks in the
reference and then gives no key, where the core refuses it (`passphrase-not-text`).

`sends-desktop.json` (design 0025, DSK-3, DSK-6a and DSK-6c) has the design's own reference:
freedom-browser's `integration/rust-core` at commit
`066a2a42939e4dc746e35e76c0b61ff27778a657` (`DESKTOP_SENDS_REFERENCE_COMMIT` in
`generator/sends-desktop.js`), whose `src/main/wallet/tx-recorder.js` the design
describes and which the sends reference predates (it has no Safe executor's sends). Its
generator runs by itself, not under `generate.js`, and loads that checkout's
`tx-recorder.js`, `page/page-core-sends.js`, `wallet/safe/core-accounts.js`,
`payment-history.js`, `wallet/transaction-service.js`, `networks/chain-data.js`,
`core/chain-driver.js`, `x402/intercept.js` and `x402/payment-utils.js` whole, unpatched,
with what they require stubbed. It reads no package, so the checkout needs no
install, and the file's `meta` names no Node version: nothing in it depends on one. Like
the Radicle reference, it moves on its own.

`colibri.json` (design 0014, COL-1) has a fifth reference: freedom-browser's
`integration/rust-core` at commit `7cf6a0c299b50b64944d5d246a911bdb25dc5c82`
(`COLIBRI_REFERENCE_COMMIT` in `generate.js`), which has #1081 (a failed remote proof is
no longer proven locally), #1071 (the private store) and #1083 (no ENS through Colibri).
Its generator (`generator/colibri.js`) loads that checkout's `src/main/ens/colibri-runtime.js`
and `colibri-worker.js` (the chain-data worker's `createColibriService`, driven in the
generator's thread as the worker's message loop drives it) and
`src/main/myotis/checkpoint-verifier-worker.js` (`verifyCheckpoint`), fresh for every case.
- **The package** is `@corpus-core/colibri-stateless` built from the code of the coming
  3.2.5, upstream's `dev` at `717b724d8` with freedom-colibrid's fork commits
  (solardev-xyz/colibri-stateless `freedom/colibri-3.2.5-dev-717b724`), because the
  provers send the ZK sync proof only to 3.2.5 clients (freedom-browser #1541).
  `scripts/colibri-reference-package.sh` builds it as upstream's workflow builds the npm
  package, reproducibly, and the generator checks its `c4w.wasm` by digest. It moves to the
  published v3.2.5, and the vectors are recorded again, once that is on npm. freedom-colibrid
  itself now builds upstream's tag v3.2.5 with the fork's commits (`freedom/colibri-3.2.5`),
  and replays these vectors unchanged.
- **ethers** (6.17.0) only rebuilds ENS's Universal Resolver call. It comes from the Radicle
  reference's install, whose lockfile pins the same version and integrity; CI builds the
  package into `colibri-reference/node_modules` and links ethers there.
- **One reference patch,** applied in memory (`REFERENCE_PATCHES` in `colibri.js`, named in
  the file's `reference.patches`): `skip-fork-schedule` gives the worker's client
  `skip_fork_schedule: true`, as freedom-colibrid sets `VERIFY_FLAG_SKIP_FORK_SCHEDULE`.
  3.2.5's RPC context otherwise refreshes its fork table from a beacon API's
  `eth/v1/config/fork_schedule` first, a request design 0014's closed fetch contract has
  no variant for; with it, proofs are checked against the build's own fork table, as the
  service checks them. Generation runs one case without the patch as a control, and fails
  unless the control fetches the schedule and no patched case does. The reference's own
  #1081 hook (no local proving) works on 3.2.5 unchanged; a local prover or any request
  outside the contract fails generation.

Like the Radicle reference, it moves on its own. Its worlds come from `fixtures/colibri/`
(below), so `check` needs no network. What the recording found, against design 0014's text:
- **Light-client updates** are reached through a scripted checkpoint server a sync period
  behind (`*-std-lagging-checkpoint`: a real finalized root of the previous period), as no
  capture can wait for a period to roll over; the bootstrap and updates are live answers.
  3.2.5 checks a gap past the weak subjectivity period against the checkpoint server's
  finality, so the lagging root must be one period old, no more (`colibri-cases.js`).
- **`exclude_mask`** is `0` in every request: `fetch_from_servers` fails over within one
  fetch (the answer's `node` shows it, `*-std-failover`), and no flipped answer made the C
  core ask again with a server excluded.
- **F-12:** 3.2.5 binds or refuses every form: `safe` and `finalized` need a
  `signatureFinalized` proof, `justified`, `0X10` and `1x10` aren't block numbers, an
  account read without its block and every EIP-1898 object are refused, and a number or
  hash the proof doesn't name is a mismatch. The cases keep `deviation: colibri-unbound`:
  the service still refuses them before any context, where the reference asks the prover.
- **The transaction index** (`tx_cache?max_blocks=256`) holds transactions days old, so the
  prover fallback is reached only for hashes it lacks: an unknown hash, whose lookup
  recurses until the stack runs out (#750, corpus-core/colibri-stateless#435; the native
  build dies at that step), and a 2024 transaction, which the mainnet prover refuses with an
  HTTP error and on Gnosis recurses the same way. Where the WASM build runs out depends on
  the host's stack and tiering (a `RangeError` after one number of reads, or a `memory
  access out of bounds` trap after another, each with its own end), so these three cases
  record the exhaustion itself (`STACK_EXHAUSTION_CASES` in `colibri.js`), once the raw run
  is one of those two shapes exactly and the step read nothing but its chain's pending list,
  a miss each time, at least 256 times: the step's trap as `stack exhausted`, that one read,
  nothing after it, and the outcome `{ ok: false, stack_exhausted: true }`. The native
  replay compares such a step by distinct reads and ordered writes. Any other shape, or a
  trap in any other case, fails generation (`generator/colibri-stack.test.js`). A ZK-off client now reads a days-old receipt
  (`100-std-receipt`).
- **F-1's `earliest`** is sent unproved to the package's first RPC host, like `pending`,
  `eth_gasPrice` and `eth_feeHistory`, but that host answers with its own error, which the
  adapter returns: `state not available: historical state <root>` on chain 1, `No state
  available for block 0 (<hash>)` on chain 100 (`*-balance-earliest`). Sent unproved isn't
  always answered.
- **A short storage slot** (`0x0`) goes to the prover as given, which refuses it, so the
  read ends as a failed remote proof (`*-storage-short-slot`).
- **`fetch-error-text`:** the design's fetch text keeps `fetch_from_servers`' form, payload
  included (` with payload <json>`), with URLs as `<url>`; its "The rest" section shows the
  form without the payload.
- **The decoder** answers `{"result": <proof>}` or `{"error": "<why>"}` since 3.2.5, and
  checks a proof before it decodes it, so 3.0.3's deviation `checked-decode` is gone: a
  decode records the proof's text by length and digest, or the reason it was refused.

`swarm.json` and `swarm-grammar.json` (design 0015, SWM-1) have a sixth reference:
freedom-browser's `integration/rust-core` at commit `dea09d2f58c18c5ffe5baef464fdf70af1ef40ef`
(`SWARM_REFERENCE_COMMIT` in `generate.js`), which has #1057 (the metered feed reads,
`feedEntryExists`, `publishFiles` through `publishCollection`) and #1062 (the PSS recipient
sent as the compressed key). What freedom-browser's main changed in those modules after that
commit, and the core took, is applied to their source in memory (`generator/swarm-patches/`,
main's own diffs; both files' `meta.patches` names each by its SHA-256): #992's redaction
of the chain bridge's capability from Ant's messages (ant-storage-api.js), #1056's empty feed
write, #1181's page-signed SOC (`publishSingleOwnerChunk`), #1187's ACT shares (`openAct`;
its `act-*.js` modules loaded from the patch), #1160's manifest names (`swarm-manifest.json`
first, then `freedom-manifest.json`), #1153's encryption key, #1170's
latest feed entry, #1162's PSS `history` and unsubscribe, #1164's site keys, and so far
#1416's and #1444's batch model (`relay`, `stampedChunks`: stamp-service.js), in main's
merge order (a module main added, `shared-secrets-request.js`, loaded from its patch). Its
generator (`generator/swarm.js`) loads that checkout's `src/main/swarm/`,
`src/main/page/page-swarm.js` and `src/main/identity-manager.js` whole,
fresh for every case, with Electron, the identity core, identity-manager's own lower modules
(profile paths, the node identity guard, the Radicle gate), the core's grant mirror, the
service registry, the publish setup service, the Ant manager and the vault timer stubbed as
each case's world
(`generator/swarm-world.js`), over a recording fake Swarm node on loopback
(`generator/swarm-node.js`) that bee-js's global `fetch` and `page-upload.js`'s `http` both
reach. Every `methods` step goes through main's page dispatcher (`createSwarmDispatchers`),
with only its UI and core boundaries scripted: the prompt's answer, Agent custody, the guest's
webContents and the setup screen, and page-requests.js's context (the attested requester,
the name holding unless the case moves it). The packages are the checkout's install:
`@ethersphere/bee-js` 13.2.0 and `@ethersphere/core-sdk` 0.2.2 exactly (any other version is
refused before anything is built), with its ethers and better-sqlite3; `meta.files` digests
every installed package file the run loads (Node's require cache, the GSOC workers'
included), and every native addon a package ships once the run loads one of them
(better-sqlite3's prebuilds, each platform's), so a changed file fails `check` at the same
version. The reference's lockfile pins
every package at the Radicle reference's version and integrity (it only drops
`@corpus-core/colibri-stateless`), so CI links `swarm-reference/node_modules` to the Radicle
reference's install, as for the colibri reference. The vectors run in a worker thread of
`generate.js`, beside the other files. `generate.js` sets `TZ=UTC` before that thread starts,
so the reference reads a time without an offset (the `legacy-dates` and `history-blobs`
cases) as UTC on any machine. Like the Radicle reference, it moves on its own.
What the recording found, against design 0015's text before its 2026-11-24 amendment for
SWM-1's findings (which pins `b39bf724`):
- **#1062 is in:** the reference sends `window.swarm.sendPss`'s recipient as the page's
  compressed key (66 hex), so `pss-recipient` is parity, not a deviation; the 128-hex form
  stays a forbidden alternative.
- **`publishData` and `publishFiles` upload through `page-upload.js`** (PRQ-7c), Node's `http`
  rather than bee-js: its own ustar writer, which `bodies` holds equal to bee-js's
  `collection.upload` for every path a page may publish, and the same `POST /bzz` headers.
- **The head probe reads at most 80 chunks** (index 0, 40 growing to 2^40 − 1, 39 halving, as
  #1170 steps it; 81 before it): `update-feed-head-80-reads` is the longest run, and one more
  head index throws `Feed head probe exceeded the maximum feed index`. The grammar's cap is 80,
  and an 81st read is a forbidden alternative.
- **A feed write refuses an empty payload after its index lookup** (`write-feed-empty-*`), and
  before anything is signed.
- **The approval path is the dispatcher's** (`page/page-swarm.js`): the prompts (connect,
  messaging, publish, feed, the vault's unlock), the site's rules and Agent custody, read when
  a rule is chosen and again just before the effect, and its own answers before the service's
  (a site not connected gets the dispatcher's `Origin not authorized. Call swarm_requestAccess
  first.`; a missing feed or messaging grant is asked for on the prompt, and granted). The
  service's own refusals are reached when the world changes after the dispatcher's checks
  (`at_execute`: the vault's auto-lock, a grant revoked meanwhile).
- **The deep-tree and zero-length readData cases are reachable**: a chain of lone-reference
  wrappers reaches any depth inside 5 MiB, and an over-full intermediate has zero-length
  children; `swarm-grammar.json` builds them with core-sdk and plays every level-0 readData
  scenario against the design's admission rules.

`ledger.json` and `ledger-grammar.json` (design 0016, LDG-1) use the swarm reference's
checkout (`LEDGER_REFERENCE_COMMIT` in `generate.js`, the same commit), whose
`src/main/wallet/ledger/` has #1063 (every Ledger signature recovered against the account)
and #1065 (an added account's address read back from the device). Their generator
(`generator/ledger.js`) loads that checkout's `signer.js`, `transport.js`, `errors.js` and
`ipc.js` (with `account-checks.js`), and `identity-manager.js` for `addLedgerWallet`,
`getLedgerRecordsToCheck` and `recordLedgerAddressCheck`, fresh for every case with Electron
stubbed, over its installed `@ledgerhq/hw-app-eth` 7.11.1, which
builds every APDU. `TransportNodeHid.open` hands `transport.js` a recording transport over a
scripted device (`generator/ledger-device.js`); the transport subclasses the `Transport` class
hw-transport-node-hid's own transport extends (hw-transport 6.35.5, the copy
`hw-transport-node-hid-noevents` pins; 6.36.0 is hw-app-eth's, for its types only), so
`send`'s framing, its 255-byte limit and its status check are the package's. The device
holds `keys.json`'s abandon-12 mnemonic. Every version design 0016 pins is required exactly
(`meta.packages`), and x402's three forms come from the checkout's `@x402/evm` 2.29.0 under a
fixed clock and nonce. The swarm reference's install is the Radicle reference's, so CI needs no
other checkout or install. `generator/ledger-grammar.js` is the design's grammar written as an
encoder; `generator/ledger-grammar-file.js` checks every recorded APDU against it (the stream
the design predicts for the case, with the case's deviations applied as the design describes
the reference) and derives the deviation marks the streams show, so a case whose APDUs differ
from the core's for a reason the design doesn't name fails the run. The set is built right
after `keys.json`. What the recording found, against design 0016's text before its LDG-1
amendment:
- **#1063 and #1065 are in:** signer.js recovers every signature over what it asked, and
  `wallet:add-ledger-wallet` reads the address at the path from the device (display off) and
  refuses another (`LEDGER_ADDRESS_MISMATCH`); discovery also checks the records no device has
  matched (`account-checks.js`), in a second session. The `discovery-records-*` cases (LDG-2's
  L3, design 0016's D1) write a `vault-meta.json` (`meta`) whose records the reference lists
  (`records`) and reads: matched and not, records the check skips, 20, 21 and 25 of them (the
  core checks at most 20, `check-bound`), a path outside the schemes (`path-strict`), the core's
  write failing, and a status or a disconnect at the check's first and last APDU, which leave
  discovery answered with `mismatched` empty.
- **What #1063 still takes:** a type 0 signature with `s` in the high half
  (`answer-tx-type0-high-s`), and the first 65 bytes of a longer answer (`answer-*-long`);
  a type 0 `v` of 27 or 28 ends `LEDGER_UNKNOWN`, not `LEDGER_BAD_SIGNATURE`
  (`signature-check`).
- **A chain ID of 2^53 or more** can't be signed: hw-app-eth parses the transaction with ethers
  v5, whose `toNumber` overflows, so a type 2 fails before its first piece (`LEDGER_UNKNOWN`) and
  a type 0's `v` is read as the device's byte, which the recovery refuses
  (`LEDGER_BAD_SIGNATURE`; `chain-id-width`).
- **A definition APDU carries at most 255 bytes:** a field descriptor holds the type byte, a size
  or a custom type's name, and the name, so a string field's name over 253 bytes, a sized
  field's over 252, a referenced type's name over 251 and a primary type's over 255 end
  `LEDGER_UNKNOWN` (`DataLengthTooBig`); the UTF-16 length byte reaches the wire only for names
  that fit (`name-*-short`, `-252`, `-253`).
- **No Ledger attached** ends `LEDGER_UNKNOWN`: the transport's own `TransportError("NoDevice")`
  matches no rule of `errors.js` (`open-no-device-*`); node-hid's "cannot open device" is
  `LEDGER_DEVICE_NOT_FOUND`.
- **The hash-only fallback** follows a `6D00` to any APDU of `signEIP712Message`, `B0 01` and
  `E0 0C 00 01` included (`blind-typed-data`); one to the address check ends the operation.
- **0002's `array-suffix-written-form`** isn't carried: the device rebuilds `uint8[2]` from the
  descriptor, while the hash keeps `uint8[02]` (`typed_data_excluded`).

`ledger-grammar.json`'s `sends` (design 0025, DSK-4) has desktop's Ledger sends: `send.start` and
`send.replace` of a Ledger account's payment, and a page's `eip1193.request` for
`eth_sendTransaction`, each with main's `shell.ledger_prepare` before its first APDU. It is a
member of its own, so the members above stay as LDG-1 to LDG-3 count them and as main's relay
suite holds them. `generator/ledger-sends.js` builds it in the same run. What it records, and what
it specifies:
- **Recorded:** each honest case's stream, `sign.transaction`'s for the transaction main pinned
  at the nonce the core prepared. The ledger reference's own `signer.js` signs that transaction
  over the same scripted device, and the run keeps its exchanges and signed transaction
  (`reference`). The grammar's check holds them to the case's stream: the reference sends no
  `B0 01` (`app-check`), and nothing else may differ. The cases are 11: seven `send.start`s
  (types 0 and 2, both paths, a token transfer, three pieces, hw-app-eth's smaller legacy pieces,
  the nonce 2^53 − 1), two replacements and two page sends.
- **Specified, not recorded:** which requests are parents, what main pins for each, the exchange,
  its refusals (`refused`: `parent`, `payload`, `count`) and the APDUs main refuses
  (`forbidden`: before the exchange is admitted, while main holds it, after a refusal, and in the
  stream). No freedom-browser commit has them yet: at design 0025's reference (`066a2a429`) main's
  `core/ledger-grammar.js` `operationOf` opens no operation for the three parents, and no commit
  has `shell.ledger_prepare`. They are main's DSK-7e. Each entry names the design text it is
  written from (`specified`), and `prepareRule` in the generator, that text as code, gives each
  refusal's rule.

`sends.json` (design 0022, SND-1) uses the swarm reference's checkout too
(`SENDS_REFERENCE_COMMIT` in `generate.js`, the same commit). What it records is decided there as
in the design's own reference, `82214bd1`: `nonce-reservations.js` is the same file, and the
other modules gained only what a Safe's payments and an answer past one frame need.

`safe.json` (design 0016, SAFE-1) uses the swarm reference's checkout too
(`SAFE_REFERENCE_COMMIT` in `generate.js`, the same commit), whose `src/main/wallet/safe/`
modules its generator (`generator/safe.js`) runs whole over the checkout's installed
`@safe-global/protocol-kit` 8.0.11, `@safe-global/safe-deployments` 1.37.66 and ethers 6.17.0.
Its `phoneOwners` (design 0016, "Phone owners"; SAFE-3's C2) come from a reference of their
own (`SAFE_PHONE_REFERENCE_COMMIT`, freedom-browser `28ea03d7`, `integration/rust-core` with
cored 0.34.0's pin), the last main JS Safe path before SAFE-3 removes it, the one a phone
owner signs on: the same modules over the same stubs, its backend switch answering `js`.
Its lockfile is the swarm reference's, so CI links its `node_modules` to the Radicle
reference's install as well, and `phoneOwners.meta` names its commit and packages.

| File | Contents |
| --- | --- |
| `keys.json` | Six mnemonic seeds; user and publisher keys at indices 0, 1, 2, 1000 and 2147483647; Bee, Radicle and IPFS keys; a site's own keys (`sitePublisherKeys`: five sites' publisher keys 0, 1 and 2147483647; `siteEncryptionKeys`: each site's encryption key and the secrets it shares with four keys), by main's recipe (`generator/site-keys.js`); exact index errors and special JS inputs for every mnemonic. |
| `mnemonic-validation.json` | Valid 12/15/18/21/24-word phrases, checksum/word/type/case/spacing/Unicode failures, accepted compatibility forms, seeds and wallet 0 for accepted inputs. |
| `signing.json` | Design 0002's signing contract, from the reference's ethers and bee-js: EIP-155 and EIP-1559 transactions (`Wallet.signTransaction`, with `keccak256` hashes), EIP-191 messages, EIP-712 typed data (signature and `TypedDataEncoder.hash`, including the Safe, x402 and Permit2 payloads and every ethers rejection), and single-owner chunks (`makeContentAddressedChunk(…).toSingleOwnerChunk(…)`) for account, Bee wallet and publisher keys (bee-js signs with all three; over the wire the core refuses account keys, design 0002 #89). Inputs are in the core's wire form; `typedDataText` gives typed data as JSON text, which ethers signs as `JSON.parse` reads it (padded ties and halfway subnormals included). Each typed-data case the core accepts records `TypedDataEncoder.getPayload` as `payload`, which the core's view of what is signed reproduces (design 0002, #88); `typedDataReports` adds the `primary_type` and `chain_id` parameters, with ethers' signature and the view's expected `named_type` and `chain` reports, which come from the design text; a case with no `report` is one the core refuses. A named `primary_type` is the type the core signs (design 0002, "The named primary type", MetaMask's rule): where that makes the core's answer differ from ethers', the case is marked `deviation: named-primary` and records `core`, the core's answer, beside ethers' `result`: a refusal, or ethers' own signature, hash and `getPayload` over the named type and the types it reaches alone (the generator's `namedTree`), of which it is the single root. They include MetaMask's test dApp's "Sign Typed Data V4" request (`named-metamask-test-dapp-v4`, whose hash is `@metamask/eth-sig-util` 10.0.1's, pinned in fc-evm's replay), and unused types ill formed in each way the core checks every type, refused by both. Cases naming a type or field `__proto__`, which the core refuses (`proto-name`), also record `reference`: ethers' `TypedDataEncoder.hash` and `getPayload` of the input alone. Entries marked `deviation` are signed by ethers but must be rejected by the core. `transactionDecoding` (design 0013, PRF-5e-1) reads signed bytes back as freedom-browser's intent store checks them (`verifySigned` and `signerOf` in `wallet/intent-store.js` on `integration/rust-core`, run on this reference's ethers, the same version): every transaction above that ethers signed, then bases the test key signs and inputs the generator derives from them (`generator/tx-decode.js`) through ethers' RLP coder and a few header forms: field counts, the first byte, long and padded lengths, leading zeros, legacy `v` values, y parity, `r` and `s` values and forms (high `s` included), addresses, data and the access list. Each records the first check that fails (`undecodable` with ethers' message, `unsigned`, `unsupported_type`, `unserializable` with ethers' message, `not_canonical`) or, when accepted, the fields ethers decoded, the signed digest, the hash and `tx.from` (null where ethers' recovery throws). Types 1, 3 and 4 that ethers refuses before the store's type check are marked `deviation: tx-other-types`, with the core's answer (`core`): it refuses them by their first byte. `storageSignIns` (design 0002's amendment "The Bee wallet's storage sign-in", freedom-browser main's #1416) holds storage sign-in messages, laid out as main's `storage-service.test.js` lays out the SWIP's, with ethers' `Wallet.signMessage` over each: `swip` is the SWIP storage extension's test vector under Foundry's anvil key #0 (`privateKey`, `address`), whose signature the generator checks against the SWIP's; the others are the `abandon` Bee wallet's (`keyId`). It has its own `meta`, which adds the bee-js packages. |
| `naming.json` | Design 0003's codec contract, from the reference's own `ens-resolver.js`, `tezos-domains-resolver.js` and `ccip-fetch.js`. A harness reaches their internal functions by appending test-only exports to the original source and stubbing Electron, so no reference code is copied. It covers ENS names (trim, `fastNormalize`, ethers' `namehash` and `dnsEncode`, and the stage that refuses a name), coin types, contenthash (quirks included), the ABI rules (whole-decode failures versus deferred field errors), Universal Resolver calls, results, reverts, `OffchainLookup` and callbacks, CCIP gateway policy and answers (through `ccipReadFetch` with a fake transport; hosts with an empty label, which the reference fetches, are marked `deviation: ccip-hosts`), and the Tezos encodings, Micheline helpers and published URIs. Its `meta` adds `@adraffy/ens-normalize`. |
| `naming-replay.json` | Design 0004's replay harness: the pinned `ens-resolver.js` and `tezos-domains-resolver.js` run whole in scripted worlds (endpoints, gateways, the Myotis and Colibri adapters), each scenario's seed, world, steps, results with their settlement times, and every exchange and verifier operation. Scenarios marked `deviation` run the reference patched to do what the core does at one of its bounds. A rule of main's after the pin is a reference patch, which the core shares: `no-colibri-names`, main's #1076 (freedom-browser #1082 at `0da2215b`), takes Colibri out of name resolution, and the scenarios it changes, with the ports of main's tests (`no-colibri-names-*`), record it in `patches` and the pinned reference's results as `unpatched` (design 0004, Reference patches). Generation fails unless each patch changes its scenario. The deviation `evm-fallback` (design 0004, Address on any EVM chain) has an address off chain 1 be the chain's own record, else the default EVM record, else the Ethereum address, and name the one it used (`record`), a resolver without `addr(bytes32,uint256)` counting as no record on the chain's and the default read: `deviation-evm-fallback-*` and `address-multicoin-base` run with it, and generation also runs the chain-1 address scenarios, `wns-address-on-l2` and the `address-multicoin-*` stops with it and fails if it changes them. A world scripts a multicoin read by its coin type as `resolve:addr-multicoin:<coin type>`. The deviation `evm-reverse` (design 0004, Reverse on any EVM chain), which needs `evm-fallback`, has a primary name off chain 1 come from the chain's own reverse, else the default reverse, else the Ethereum reverse, and be shown only if the address lookup for that chain gives this address, naming the reverse it used (`record`): `deviation-evm-reverse-*` run with it, and generation also runs every reverse lookup on chain 1 and the `reverse-multicoin-*` stops with it and fails if it changes them. A world scripts a reverse by its coin type as `reverse:<coin type>`. The deviation `cross-wave-agreement` (design 0004, Agreement across waves) gives a first wave's one answer a second wave on any endpoint left; unless that wave verifies on its own, both waves' answers are judged together (one different answer is a conflict). `deviation-cross-wave-agreement-*` run with it, generation also runs `quorum-second-wave-overrules-lone-answer` and `-minority` with it and fails if it changes them, and a world stalls an endpoint's call with `{ hang: true }`. Its `meta` adds `@sinonjs/fake-timers`. |
| `chain.json` | Design 0005's codec contract (step 1), from the reference's own `chain-data-router.js` through the same harness as `naming.json`; the router's modules are stubbed, and observers wrapped around its internal functions record, without changing anything, the errors each source throws. It covers `normalizeParams` for `eth_call` and `eth_estimateGas` (`BigInt` quirks, the `input` alias, property order and `JSON.stringify` output) and the UTF-16 units `BigInt(string)` trims; `stableValue` strings with their SHA-256 and equivalence pairs (duplicate keys, number spellings, `__proto__`, lone surrogates, `undefined`); answers through the real `requestRpcUrl` and Node's `Response` (statuses, BOMs, UTF-8 replacement, V8's grammar, `result`, `error`, bodies that aren't objects); `feeQuote` with its block, the cases main's #749 changes run with the reference patch `fee-headroom` (`patches`, and the pinned router's own answer as `unpatched`; design 0005, Main's #749), and Colibri's with `colibri-unproven` after it, which no longer counts them verified (design 0005, Main's #1046); `safeErrorMessage` and its whitespace; the aggregate errors of `request`, `getFeeQuote` and `broadcastRawTransaction`; ethers' `keccak256` of signed transactions; `READ_METHODS`, the sources' capabilities (with the reference patch `colibri-unproven`: Colibri doesn't serve `eth_gasPrice`, `eth_feeHistory`, `eth_call` or `eth_estimateGas`, its pinned list kept as `unpatched`) and the source order with its `No chain source left …` and `Unsupported read method` texts; Myotis reads through the real `requestMyotis` (the gates, `assertMyotisAnswer`'s classes with each error's code, data and finality, the per-method answers, each payload also in main's snake_case wire form) and `myotisTrust`'s block; and the Ant bridge's `rankLogScanError` and `logScanRangeCap` (with every pattern's source and flags), its router options and the range refusal text, all as main has them since #1148 (the reference patch `direct-scans`; an error the pinned bridge reads differently keeps that as `unpatched`). `broadcast_refusals` is the design's own (deviation `broadcast-outcome`): client error wordings with the classes design 0005 gives them, each answer still read by the router's `requestRpcUrl`; the generator cites each client's source. So is `fee_combinations` (deviation `fee-combination`): B's combination of Direct's quotes, each endpoint's quote from the patched router's `feeQuote` and the combined quote, with its `answered`, from design 0005's text. Strings that may hold lone surrogates are recorded as their JSON text (`*_json`). Entries marked `deviation` are where the core differs by design: `json-depth` (more than 512 levels refused), `json-parse-text` (a fixed text instead of V8's `SyntaxError`) and `bigint-width` (decimal conversions stop below 2^4096). It has the shared `meta`; `response.json()` is the undici bundled with the recorded Node version. |
| `chain-replay.json` | Design 0005's replay harness (step 2): the pinned `chain-data-router.js`, with the Ant bridge's real router options (`LOG_SCAN_ROUTER_OPTIONS`, `rankLogScanError`, `logScanRangeCap`), run whole in scripted worlds under the reference's own fake timers. Fresh modules per scenario; global `fetch`, the registry, the Myotis manager (its thrown errors by class, with the manager's and child process's texts), and Colibri's `requestViaColibri` are stubbed; no reference code is copied, and the router's state tables are read through accessors appended to its source. Each scenario has a stable `id` and `from` (the suite test it ports, `file:line` at the pinned commit, or the design 0005 section it pins): the ports of `chain-data-router.test.js`, `ant-log-scan-routing.test.js` and `ant-chain-bridge.router.test.js`, with those of main's #1148 at `b0cd6012` (`ant-direct-*`: Ant's log scans, a span no quorum is known to serve handed to Direct), then the design's named boundary cases (`boundary-*`), then the ports of two later rules of main's at `94b0af4e`, #752's (`tx-lookup-*`, `colibri-fault-*` and their `boundary-*` cases) and #749's (`fee-headroom-*`), then those of freedom-browser #1048 at `a515f9a7`, a fix to main not merged yet: Colibri serves no answer it can't prove (#1046), no call (it runs calls on code it doesn't check), and only reads it ties to the requested block (#1060: account reads at `latest`, appended when left out; blocks at `latest`, a number or a hash; no other tag and no non-string block) (`colibri-unproven-*`). Scenarios on Colibri's own handling drive it with an account read, as #1048's tests do. A scenario a later rule changes runs the pinned router with that rule's reference patch (`patches`: `direct-scans`, which patches the Ant bridge too, and `tx-lookups`, `fee-headroom`, `colibri-unproven`, the last always last) and also records the unpatched reference's results (`unpatched`); generation fails if a patch changes nothing, or if `colibri-unproven` changes nothing beside the patches before it. It records its world, steps and calls; every call's result or thrown error (class, name, message and own properties in order) with its settlement time; the state tables after each step (adaptive routes, Myotis slots, Colibri's in-flight work, log-range learning; instants in virtual milliseconds); and every I/O request with its call, virtual start and end, outcome and answer: JSON-RPC exchanges (`id` normalized to 0), Myotis and Colibri operations, and Myotis status samples. Encodings are in its `encodings`. Every value the reference produced or was given (results, thrown properties, operation params and answers, call params) is JSON text in a string field (`*_json`, or `json` in an entry), never a JSON value, so none can pass for an encoding and every value `JSON.parse` makes survives: lone surrogates as escapes, any nesting, `-0` and ±Infinity (written `-0` and `±1e400`). A present `undefined` is a field of its own (`*_undefined: true`). An object the router returned or threw is a list of entries in property order. A text over 64 KiB is written in its field's repeat form (`*_json_repeat`, `body_repeat`: head, unit, count, tail, length and SHA-256), so the `html()` 8 MiB answers stay small. Worlds, steps and state tables are plain JSON. Ported calls carry the settle times their tests assert (`expect_settle_ms`), and generation fails if a fixture drifts from them; scripted answers are immediate unless they name a delay, as the suites' mocks are. Ant's scan loops are recorded call by call. Calls with `options` use router options no production caller passes alone. `boundary-json-depth-513` is marked `deviation: json-depth` (the reference reads it; the core refuses the body), `boundary-quorum-duplicate-endpoint` `deviation: endpoint-dedup` (the reference counts an endpoint listed twice as two members; the core asks it once) and `boundary-quorum-singleton-not-verified` `deviation: singleton-quorum` (the reference labels a quorum with m = 1 verified; the core labels it as Direct would); there are no patched deviation vectors yet. Its `meta` adds `@sinonjs/fake-timers`. |
| `dweb.json` | Design 0006's transport contract (step 2), from the reference's own `bzz-protocol.js`, `ipfs-protocol.js`, `ipfs-manager.js`, `content-name-resolver.js`, `lib/gateway-location.js`, `lib/gateway-response-headers.js`, `shared/cid-utils.js`, `shared/origin-utils.js`, `onchain-html.js` and `onchain-app-protocol.js`, through the same harness as `naming.json`. Name resolution is stubbed: each case scripts what the resolver returns or throws, and records which resolver the handler asked. It covers whole requests through the real handlers (`bzz:` hash and name hosts, encoded separators, published base paths, the 404/415/502 mapping, CIDs and IPNS keys in every multibase, lowercased hosts, gateway-form 307s and 400s, both header policies, methods, and backends that aren't up, each mode with its own text; a request's `backend` is `{ ant | ipfs: mode, up }`), whole exchanges with scripted node answers (redirect rewrites, header strips, small text with lying lengths and oversized chunks, counting the reads), `rewriteGatewayLocation` and `decodeURIComponent` directly, the response operations, failures after the dial, the `html()` decode and its caps (8 MiB documents as `recipe`s), and the gate's class. `plan` composes the reference's outcome (`js`) with the tables in `constants`; its response operations, trust labels and `body_idle_ms` are the design's, and so is all of `validation` (`source: design`), which has no reference; there, `{ "$repeat": [text, count] }` stands for a long string. Entries marked `deviation` are where the core differs by design: `native-page-state` (page-state headers are stripped from the native IPFS node's answers too) `plan-paths` (plans whose targets today's handlers dial, which validation refuses, judging paths as decoded too) and `plan-headers` (plans whose header values hold a control character other than an interior tab). It has the shared `meta`. |
| `dweb-verify-plans.json` | Design 0009's verify plans (step 1), the design's: every `dweb.json` case whose plan 0006 accepts, run again through the same reference handlers on its external backend, in four forms (verification on; on with strict mode; strict mode with verification off; and for IPFS, strict mode with a gateway the probe found without raw blocks), with the plan 0009 composes from the reference's outcome: a `{ verify }` plan, the `{ fetch }` that stays (a 128-hex reference, a DNSLink name, an IPNS name with another inlined key), strict mode's 403 with its message, or the redirect or error unchanged. Then requests at the verifier's 8 KiB bound (`*-bound-*`, verification on), on each side of it: a verify plan, or the 414 or 431 `dweb.open` plans in its place; each request whose plan is the 414 or 431 is there again with strict mode, with the same plan. A backend is `dweb.json`'s with `verify`, `strict` and `unsupported`. `validation` changes one member of a plan (root, path, query, headers, retry, timers, response, trust, strict mode's error, the bound's errors) and names the stage that refuses it. Its `formats` and `constants` define every field and the fixed texts. It has the shared `meta`. |
| `streams.json` | Design 0007's stream frames (step 3: order, credit and coalescing), 0009's, 0014's and 0015's two-way connections, with no reference: freedom-browser's `frame.js` gains the stream kinds later, and is to pass these cases too. Every case and outcome is the design's, written out by hand in `generator/streams.js`, which only lays the bytes out and checks each case's shape; nothing is computed by a model of the rules. `frames` decodes byte strings as each side reads them (main, the service, a `freedom-cored` connection before its hello settles protocol 2, which takes no stream frame, one after it, which takes them both ways, and either end of a two-way service connection), in any chunking, with each failure's category; `encodings` are exact frame bytes and refusals; `sender` scripts the service's side (requests, cancels and credit from main; heads, replies, body bytes, `finish` and `abort` from its producers; then exactly the frames its writer writes, in order) and `receiver` main's (replies and stream frames from the service, pulls with their credit, local cancels, and each record's state and ring); `duplex` scripts `freedom-cored`'s connection at protocol 2 (design 0009), both directions on one connection: main's requests with the sender's steps, the core's own with their replies and stream frames from main, the consumer's releases and the credit the core then owes, the core's cancels, and the frames written, credit first; `service_duplex` scripts a service connection that takes main's bodies (design 0014, COL-3) in `duplex`'s steps, decoded at both ends as `service_streams`: the service's own requests and main's bodies in answer to them, with a service's abort codes for what it sends and a piece's for what main sends, heads that give their body an exact length (`sized`, a `shell.colibri_fetch` head's `bytes`) and the bodies that break it alone, past it or short of it at their end, and every `sender` case replayed on it too; `swarm_duplex` scripts the Swarm thread's streams on `freedom-cored`'s connection (design 0015, Streams) in `duplex`'s steps: its `swarm.body` uploads, which end only with `cancelled`, `internal` or `body_stream_error`, and main's parts and `shell.swarm_api` bodies, each with the codes its request gave it (`["ask", id, codes]`: a piece's, or a piece's and `too_large`), and every `sender` case replayed on it with its codes mapped. Body bytes follow a fixed pattern by stream and offset, so cases state lengths and offsets, never bytes. Its `formats` member defines every step and outcome. It has the shared `meta`. |
| `dweb-verify.json` | Design 0009's verification vectors (step 1), from the pinned nodes rather than the JavaScript reference: verification reads no user data, and the formats are Ant's, Bee's and IPFS's. Its own generator records them (`dweb-verify/`, below). The Swarm half: data trees from Ant v0.5.71's splitter for eight sizes at every erasure-coding level, Bee's tree where Ant's differs, manifests from Ant's writers (single files, directories with index and error documents, Unicode and long names) and the shapes they can't write (an obfuscated node, a node over one chunk, encrypted content below a plain root), sequence feeds (v1, v2 with a manifest and with raw bytes as the latest update, an encrypted v1 update, an empty feed), leaves whose span or payload differs from their logical length, `lookup_path`'s answer for each manifest path, and Ant's gateway's answers to the requests the verifier and the bundled-node parity care about: status, headers and body. The IPFS half: DAGs Kubo v0.43.1 writes from seeded content (six sizes, CIDv0 with dag-pb leaves and CIDv1 with raw leaves, balanced and trickle, a file whose leaves repeat), directories (an index document, a listing, a HAMT, Unicode names, files without an extension), identity CIDs, IPNS records the generator signs (Ed25519 and RSA, with freedom-ipfs's verdict on each), Kubo's trustless answers (CARs with `dag-scope` and `entity-bytes`, raw blocks), and `GatewayCore`'s answers over the same blocks, the parity target. Bodies are slices of seeded content, inline bytes or a length and SHA-256; data leaves are rebuilt from the content. Its `formats` member defines every field. Its `meta` records the pinned commits, the headers Freedom sends, the headers that describe the node, and the Bee cross-check's result. |
| `dweb-verify-cases.json` | Design 0009's own cases (Tests first), written by the same generator: checks on single pieces, then whole requests through the verifier (`requests`: a plan, the honest node of `dweb-verify.json` with one thing changed, and the head and body, the error, or the head and the exact prefix released before the abort, for Swarm, IPFS and IPNS, including steps that share a partition, and two manifests at the edge of a Swarm request's 2 MiB, one served and one refused for its memory; files whose sizes disagree, from the case's own blocks, and IPNS chains past `GatewayCore`'s limit, each with `GatewayCore`'s own answer beside it), and `answers`: `dweb.verify`'s two answers on the wire for four of those requests, a bundled node's own 404 as a head with its trust beside the core's own 404 as an error plan, for each node. The piece checks: A chunk where a content-addressed one is needed (the empty chunk, spans and payloads that differ, zero-extended payloads, flips, single-owner chunks off the feed path), feed updates (v1, v2, v1's length, an encrypted v1, other owners and indices, high-s and every other `v`, no EIP-191 prefix, the replicas owner), leaves against their logical length (Ant's surplus payloads and one-reference wrapper, a payload too short, flipped bytes), intermediate chunks (one to 128 references, zero padding, child geometry over one and two levels, every erasure level's data and parity counts from Ant's own splits, levels no table has, and the shapes Ant's joiner refuses, each read back through Ant's joiner), mantaray nodes (obfuscation, both versions, reference sizes, prefix lengths, 256 forks, a missing fork, metadata at its 65,535-byte maximum on every fork, nested and malformed metadata, the 1 MiB cap and past it, each through Ant's lookup), blocks against their CIDs (identity, 2 MiB and one past, unsupported hashes with honest digests, codecs), dag-pb and UnixFS decoding (either field order, DAG-PB's strictness: unknown, repeated and out-of-order fields and split Links, groups, long varints, the link cap and past it, maximal blocks of minimal fields, inconsistent sizes, HAMT parameters and the bitfield's width), HAMT lookup by hash for every name of `dweb-verify.json`'s HAMT and for entries out of their place (through GatewayCore), CAR framing (headers and their CBOR in the strict profile, section limits, a CID's non-minimal varint, block mismatches, early ends and boxo's truncation marker), and IPNS records (RSA keys outside libp2p's rules or in non-canonical DER, signatures a byte short, equal to the modulus or over SHA-1, a missing key, a validly signed ECDSA record, a small-order Ed25519 key, CBOR depth, lengths, indefinite lengths, key order, shortest forms, floats, keys and tags). Every `expect` is the design's; beside each case are the pinned nodes' own checks on the same bytes, and a case where they differ names its deviation. Its `formats` member defines every field. |
| `radicle-reads.json` | Design 0008's `rad.read` composed ops and the ops main parses and writes again (step 4, item 11), from the reference's own `radicle-embedded.js`, `radicle-api-protocol.js` and `radicle-manager.js` through the same harness as `naming.json`: the add-on is scripted (each export main calls, its arguments and the JSON text it returns, in libradicle's shapes at the service's pin), and nothing of the reference is copied. Each case is an op with the service's `args` (a page's are what `paginate` reads of its `query`), the scripted answers, and main's: the radapi handler's status and body (`serveRepoApi` with `allowPrivate`, or the `/api/v1/repos` listing), the calls main made and what it logged. It covers `readme_at` (every candidate and their order, a directory or submodule with a candidate's name, binary, escapes, lossy text, errors), `repo_meta` (public, private, a seeders failure, the fallbacks of a missing or falsy field), `repos_meta` (order, a seeders failure, the first failure of several), `issues_page` and `patches_page` (every state, `parseInt`'s white space, signs and digits, the clamps, more than 100 items), `issue`, `patch`, `remotes` (a branch named as an index) and `repo_stats`, and what `JSON.parse` then `JSON.stringify` make of numbers (past 2^53 and 2^53 ± 1, floats, halfway cases, where of two decimals of the fewest digits as close to the double main writes the even one, every power of two where the closest such decimal doesn't read back, the range's ends and the exponent form's thresholds, doubles drawn from every magnitude, `-0`, out of range), strings (every escape, lone surrogates), index and repeated keys, whitespace and depth. `node_info`'s body is the design's (`source: design`), and the generator checks that main's `serveNodeApi` and `getConnections` answers rebuild from it. A case marked `synthetic` holds a text libradicle never writes. It has the Radicle reference's `meta`. |
| `radicle-blob.json` | Design 0008's `rad.blob` (step 4, item 12): a fixture of files (text, binary by each of libgit2's rules, empty, one byte, Latin-1, a UTF-8 mark, a symlink, a submodule, exactly 64 MiB and one byte more), each with its blob ID, size and `binary` (libgit2's `git_blob_is_binary`, ported in the generator and checked against libradicle by the service's tests), and main's answer for it today at `/blob/<rev>/<path>`, from the reference's own `radicle-embedded.js` and `radicle-api-protocol.js` through `radicle-reads.json`'s harness with a scripted add-on. The reference has no raw route and reads no Range header, so each case's head (with its `body`: whether a stream follows), bytes and error, and main's HTTP answer on them (status, Content-Length, Content-Range), are the design's (`source: design`): the Range header main gets, the `range` main sends for it, `HEAD` as `head_only`; open-ended, suffix, an end past the blob, a start at or past it, a suffix of 0 and past the size, an empty blob, several ranges and headers that don't parse, the 64 MiB cap from the header. The generator checks them against the browser's pending `blob-api` and `size-caps` contract tests. libradicle's errors (a missing path, a directory, a submodule) are the add-on's v0.8.0 texts, through main's `/blob/` (404 by its message test, else 500); params that don't parse are `invalid_argument`. It has the Radicle reference's `meta`. |
| `radicle-network.json` | Design 0008's network operations (step 4, item 13), from the reference's own `radicle-embedded.js`, `radicle-manager.js` and `radicle/seed-status.js` through the same harness as `radicle-reads.json`, with the add-on scripted in libradicle's shapes at the service's pin (`json::seed_report`, `json::progress`, its `Error` texts) and `Date.now` counting from a fixed instant. `reports`: seed reports (ready, degraded with escapes in reasons, already connected, an empty book, live peers that reach the target, a large `elapsedMs`) and a failure, with what `connectAndSeedDefault` then called and logged; the service answers the report's text byte for byte. `progress`: a clone's events of every phase with each one's text, as `cloneRepoWithProgress` hands it on, and the statuses `seedRepository` published. `queue`: the design's progress queue (`source: design`): scripted emits and writer takes, and every envelope written, exactly (coalescing, the 8 failures and the summary, its folding while it waits, the terminal's slot, the 4 KiB cut at character boundaries with escapes, multi-byte characters and the ID's digits, exactly 4096 bytes and one over, dropped summary reasons, the browser's pending contract scenario). `results`: how a clone libradicle ended is answered (`ok`, `cancelled` by main or not, no seeds, a failed fetch, one that matches today's not-found test, a timeout, the gate's states), with the add-on's text and main's last status. It has the Radicle reference's `meta`. |
| `radicle-stats.json` | Design 0008's `rad.stats` (step 4, item 14). Main at the reference asks for no stats (there is no health probe today), so `cases` are the design's (`source: design`): for each state of the service a case scripts (the node's phase, whether its thread runs where its lock could be tried, the watch's last count of its peers, NAT64 discovery's stats, the repair unit in progress, the quarantine record's count, each pool's use and the output budget's), the result the service writes, byte for byte: before the start, reconciling, starting, running before and after the first count, held exclusively, its thread ended, down, stopped, `socks5`, every pool full, the budget full and shrunk, NAT64 at and past its 16 prefixes and 16 failures (cut to the first 16), and the largest result, within 4 KiB. `connections` ties `connected_peers` to the count main shows today: the reference's own `getConnections` over the add-on's `status`, through the same harness as `radicle-network.json`. freedom-browser's contract suite on `integration/rust-core` reads `budget.output` (its `used` at most its `limit`, its `limit` 256 MiB), which the generator checks every case at the service's budget meets. It has the Radicle reference's `meta`. |
| `radicle-import.json` | Design 0008's import (step 4, item 15; design 0010, D5), from the reference's own `github-bridge.js` (its `importGitHubRepo`, main's one caller of `importRepo`), run whole over the reference's `radicle-embedded.js` and a scripted add-on, through the same harness as `radicle-reads.json`; `git`, GitHub's API, the network check and the profile's temporary directory are scripted, and each case loads the modules afresh. `imports`: four imports (a description, none, a `trunk` branch, a branch `git symbolic-ref` can't name) and main's own refusal of an invalid RID, each with the one `importRepo` call main makes (the clone's path, the name, the description, the default branch: `rad.import_repo`'s `path`, `name`, `description` and `default_branch`), the add-on's answer and what main then did (its result, git commands, HTTPS requests, progress, bridge map, removals, console lines); then each of the service's errors (`source: design`: its code and message), handed to main as the add-on's error text, with what main made of it. The generator checks that only "already exists in storage" trips one of main's readings (`ALREADY_BRIDGED`). It has the Radicle reference's `meta`. |
| `approvals.json` | Design 0012's tokens (APR-1), from the approvals reference's own `signing-confirmation.js`. `bindings`: for each request, as the reference takes it (`kind`, `account`, `payload`, and the `page` main's page issuer binds: its handle and key), `bindingFor`'s facts or its error; `core`, the same request in fc-approval's form (the `sign.*` parameters but the key; a typed-data text as `payload_text`, which the core parses itself; the page as `PageContext`'s origin, frame and navigation with the handle), and `expect`, whether the core issues a token for it. `pairs`: two requests the reference binds, whether a token minted for either spends for the other (`alike`) or not (`apart`), asked of the reference both ways, with the facts that differ (`changed`) and the core's answer (`core`). Each fact of each kind's binding is changed by an apart pair. `runs`: issue, consume, discard and count in order under `_setNow`, with each outcome: the two-minute boundary (`expiresAt <= now`), the cap of 32, burning on a mismatch, an expiry, another kind and a malformed request, a page's token without its page, a Safe send's site and wallet tokens, and a wall clock set back. Where the core differs, the case, pair or step says so (`deviation`, from 0012's Deviations: `token-strict`, `token-clock`, `token-page`, `token-typed-parse` and `token-message-bytes`) and gives the core's answer. `kinds` records the reference's twelve kinds; the cap edit (#1023) is not one of 0012's eleven. `x402` (X402-1): the approvals reference's own `src/main/x402/` code over the main reference's installed `@x402/core` and `@x402/evm` 2.28.0, which `meta.packages` names (the approvals checkout installs nothing). It records the SDK's default assets, `originKeyForUrl`, `tupleFromAccept`, and `findCoveringPermission` with its charge. It also records each payload `sign-flow.js` signs for one entry under a fixed `Date.now`, `getRandomValues` and test key, or the error, after `@x402/core`'s own schema parse; `core` is the core's answer. `devices` (core #392) records the same payloads for a Ledger or phone account: the typed data the SDK hands the signer, its hash, the device's signature text in several forms, the header's JSON with that text in it, and what ethers' `recoverAddress` recovers from it, with the core's answer. The grant files' x402 runs carry the core's own answer to each operation (`core`), with `deviation` (`x402-asset-case`, `x402-clock-back`). The Swarm grant file is main's as its later diffs leave it, applied in memory (`generator/approval-patches/`, by SHA-256 in `meta.patches`): #1187's ACT grant per publisher (runs `act` and `act-foreign`, whose `getActGrants` steps are main's own read of the entry, `core: main`), and #1416's storage grant with its batch claims (runs `storage` and `storage-foreign`; its `DEFAULT_AUTO_APPROVE` gives every connect `storage: false`; a step where the core refuses a batch record its `storage.batches` can't keep, or answers from that, carries `deviation: storage-batches-shape` and the core's own answer in `core`), and a disconnected site's claims parked in `swarm-storage-claims.json` (runs `storage-park`, `storage-park-foreign`, `storage-claims-corrupt`, `storage-claims-null` and `storage-claims-unreadable`, each step with the claims file's text and the files moved aside; an unreadable file is the in-memory `fs` answering EACCES). `rules.decisions` (APR-2): the standing rules, from the reference's `page-signing.js` and `page-sends.js` driven with injected dependencies over its own `dapp-permissions.js` and `fee-check.js`: runs of requests and grant changes, what the reference did (its rule, its prompt or its error) and the core's answer, `covered` or 0012's reason, against the same grants in Q9's form (`deviation`: `rule-legacy`, `rule-expiry`, `rule-rate`, `rule-value`, `rule-inputs`). It has its own `meta`, which names no package. |
| `profiles.json` | Design 0013's profile catalog (PRF-3), from the profiles reference's `profile-catalog.js` and `profile-resolver.js`. The pure functions: `sanitizeProfileId` with its refusals, `displayNameFromId`, `hashPath` and the checkout id, the dev ports' offset, `getManagedPorts`, `allocateSlot`, and `rebaseNodeConfig` and `fillMissingNodeConfig` (reached through `importProfile` and `ensureProfile`, which use them). `lockStaleness`: proper-lockfile's `checkSync` with `Date.now` held, one millisecond either side of each stale time. `scenarios`: the reference's operations (`resolveProfile`, `createProfile`, `renameProfile`, `importProfile`, `updateProfileNodeConfig`, `getReservedManagedPorts`, `listProfileSummaries`, and `validateProfileDeletion` as `delete-validate`, the delete's refusals, whose value is `valid` where it throws nothing) run in order on one app root under a fixed clock, each step's result or refusal and every file's text and directory after it. They ran in a temp directory, written `/vectors` throughout. A refusal keeps the reference's message; a file that isn't JSON is `unreadable`, a `TypeError` `malformed`. A step where the core answers otherwise has `deviation`, the row of 0013's Deviations table (`profile-delete-overlap`), and `core`, the core's answer, beside the reference's `result`. |
| `eip1193.json` | Design 0012's Ethereum dispatcher (APR-5a), from the eip1193 reference's own `page-ethereum.js` with its `page-signing.js` and `page-sends.js` (`createEthereumDispatchers`), driven through the dependencies and the request context they take for their tests, as `page-requests.js` gives them. Grants come from the reference's `dapp-permissions.js` over an in-memory file (`approval-stores.js`'s harness, `Date.now` fixed at `now`). The send's gas limit and fees come from the reference's `transaction-service.js` (`estimateGas` with its 20% buffer, `getGasPrices`) over the reads it makes. Tokens come from `page-requests.js`'s `confirm` and `spend` over the reference's `signing-confirmation.js`, named in the order minted. Signatures come from the first three test wallets of `abandon … about`, standing for the vault, a Ledger and a phone. The chain reads, the name's resolution, the prompts' decisions, Agent custody, the fee check's verdicts, D12's pause and the broadcast's hash are scripted. `methods`: each Ethereum row of `page-methods.js` (class, deadline, refusal) and whether the dispatcher serves it. `scenarios` (96): `id`; `from`, the reference test each mirrors (`<file>:<line>`, checked to start a test) or the design; `step`, the APR-5 PR that replays it (reads APR-5b, connects, chain switches and prompts APR-5c, signatures APR-5d, the prepared send APR-5e, names over IPNS APR-5f); `world`; the grant file before and after; and `requests` in order on one world. Each request records every effect with its arguments and its answer or what it threw, the dispatcher's result, what main delivers (`answer`: a keyless answer once the name no longer holds, or `{ gone: true }`), and the events sent after it. `format` names each effect. It has its own `meta`, which names ethers. |
| `journal.json` | Design 0013's JSON Lines journal (PRF-5d), from the journal reference's own `src/main/lib/durable-journal.js` (`generator/journal.js`). `constants`: the file name, the 64 MiB default bound, the intent store's 16 MiB read bound and 8 MiB file cap, and the mode. `encode`: `encodeLine` of records given as JSON text (`JSON.parse`d first: property order, numbers, escapes and lone surrogates as V8 has them), each line in hex, or the refusal's code for a record that isn't an object. `parse`: `parseJournal` of bytes in hex, its records each as their `JSON.stringify` text, the damaged lines (`line`, `offset`, `reason`), `completeLength`, `tornTail` and `unterminated`: whole last records without their newline, torn tails (zeros included), damaged lines (checksums, digests in upper case or not hex, another record key, a CRLF, records that aren't objects or JSON, a BOM, ill-formed UTF-8, which reads as U+FFFD), and a damaged unterminated tail, which is torn. `read`: `readJournal` of a file at, under and over each bound (small ones, the default and the intent store's, the large ones sparse zeros given by `size`), a missing file, a directory and a symlink. `journal`: runs of `createJournal`'s `open`, `append`, `compact` and `moveAside` on a temp directory, from the files given (mode 0644): each step's result or refusal code, `size`, every file in the directory in hex and the journal's mode after it: open's repairs, compaction and its leftover temp files, moving aside to the first free name, a file over the bound, and the refusals. A case where the core answers otherwise has `deviation` and `core`: `json-depth`, a record nested deeper than 512 levels, which the core counts a damaged line. It has its own `meta`; the module reads no package. |
| `stores.json` | Design 0013's set-A stores (PRF-5a), from the stores reference's own `identity-manager.js` (`vault_meta`), run whole over an in-memory file system with a scripted identity core, Ledger, phone, Swarm feed store and Safe modules. `runs`: its operations from a start text, each with its arguments, the wall clock, its result or error (`message`, `code`), the calls it made with their answers, whether it wrote, and the file's exact text after it; each step's `core` is the codec's operation once main has done its part (the device's or the phone's check, the feed references), or null where main refuses first. A step where the core answers otherwise names design 0013's Deviations row (`deviation`), and its `core` adds the core's result, whether it wrote and the file's text, which the run goes on from: `phone-add-unchecked`, a phone add the reference writes `matched` and the core with no `addressCheck` (the reference's own `addDeviceWallet` with no extra fields, over the file before the step), so it reads `unchecked`. `malformed`: texts, bytes and filled files, what the reference loads from each (`getVaultMeta`, a locked `getDerivedWallets`, `getActiveWalletIndex`), and the core's reading, `unreadable` with its reason or `parsed` (the design's, with its 1 MiB bound: `source`). `intents` (PRF-5e-2): the reference's `intent-store.js` over its `durable-journal.js` in a temporary directory, ids and clock fixed; each run's live operations with main's run, the call the store got (with a handoff's answer, its exact bytes), the ids it named and its refusal (an empty code for one of JavaScript's own `TypeError`s), the file's records after each, the live store's views and usage after it (PRF-5e-2b), and a fresh store's load of them (its verdict, rewritten file, views and usage); `damaged`: records with the reason the reference moves the file aside for. `safe_pending` (PRF-5f): the reference's `wallet/safe/pending-store.js` over an in-memory file system; each run's `get`, `set`, `clear` and `list` from a start text, with the answer, whether it wrote and the file's exact text after each (a fresh load over the file answers as the live store); `malformed`: what the reference loads, lists, gets and writes over each, and the core's reading; `bound`: the 1 MiB edge at a set. `rpc_api_keys` (PRF-5h): the reference's `rpc-api-key-store.js` driven through its `rpc-manager.js` (`setApiKey`, `removeApiKey`, `hasApiKey`) over an in-memory file, a fixed registry catalog and `Date.now`; each set and remove with its result, the file's exact text after it and the keys a fresh `rpc-manager.js` reads back; `malformed`: what the key store reads from each file, the keys counted, a set over it, and the core's reading, with the Deviations row (`rpc-key-provider-id`, `rpc-keys-unreadable`) where the core deliberately differs. Its `formats` member defines every field. |
| `sqlite.json` | Design 0013's SQLite stores (PRF-5g-1), from the stores reference's own `payment-history.js` and `swarm/publish-history.js`, each loaded whole over a fresh directory and opened as main opens it (`getDb()` on a new file: `journal_mode = WAL`, `migrateDatabase`, the one-shot imports, which find nothing; then `closeDb()`), with its Electron, logger, Freedom-root and broadcast requires stubbed. `databases`: for `payment-history.sqlite` and `publish-history.sqlite`, the closed file read back: `sqlite_master`'s rows in rowid order (`type`, `name`, `tbl_name`, `rootpage`, `sql`), `user_version` and `journal_mode`. The core creates each with the same DDL and reads back the same rows (`freedom-cored`'s `sqlite` tests). Its own `meta` names better-sqlite3 and the SQLite it bundles (`sqliteVersion`). `payments` (PRF-5g-2, `generator/sqlite-payments.js`): `payment-history.js` run through 107 operations on one database and 9 legacy `x402-receipts.json` imports, each on its own database, with `Date.now` set per step: each step's answer or the error it threw (class and message), and the table after each step that changed it, every cell as `[typeof, value]` (an INTEGER as its decimal text), so the vectors show how better-sqlite3 binds each value; each import also records the files left, and `ticks`, what `Date.now` answered (it ticks during an import: its nth call answers `now + n`). `blob`: a database the reference wrote with `Buffer` cells (a BLOB as its hex), then JSON-only steps on it, each answer with a `Buffer` as `{ blob: hex }` (0013's `payments-json-values`). `pages`: `getRecent`'s pages on 501 appended rows (length, first and last id) and the count. |
| `bee-seal.json` | Design 0013's 5.4c (PRF-7f), from the stores reference's own `ant-keystore-password.js` and `ant-config-password.js` (`generator/bee-seal.js`). `keystores`: `fixtures/bee-keystores.json`'s two, as `keys/swarm.key` holds them, with `keystoreDigestOf`'s SHA-256 and the password that opens each. `seals`: what `sealPassword` writes for a keystore and for none (`keystoreSha256: null`), under `v11`, `v12` and a non-Linux `v10`, and that it writes nothing under Linux's `v10`. `records`: 73 seal files, main's records and variants valid and not (number forms of `version`, duplicate keys, escapes, a `__proto__` member, every way the digest can fail its `^[0-9a-f]{64}$`, invalid UTF-8, a byte-order mark), each with `readSeal`'s reading, the keystore it binds to (`binds`), and `unsealPassword`'s verdict with no keystore and with each keystore, on Linux, macOS and Windows; one, nested past fc-json's 512 levels, carries `deviation: json-depth`. `runs`: `unsealPassword` with no seal, no `safeStorage`, no keyring, a rotated keychain key (the record resealed) and a keystore replaced, removed or made while the keychain answers. `config_password`: `readConfigPassword` over the fixture's 86 cases, each beside the fixture's serde_yaml verdict, and over 74 texts of the generator's own for branches the fixture doesn't reach. Its `formats` member defines every field. |
| `origin-keys.json` | The permission key of a page's address (designs 0011, "Keys", and 0012). For each address, `key` is what the reference's `getPermissionKey` (`src/shared/origin-utils.js`) gives, and `page` what the page itself gets by design 0011: the same, but none for an opaque address or one of another scheme, and the name's key for a phone's `tez://name.tez`. |
| `secrets.json` | Design 0013's secrets file (PRF-1a), with no reference: no build of the browser reads or writes it. Every case and outcome is the design's (`source`), written by hand in `generator/secrets.js` as plain states, which the generator lays out as `JSON.stringify(file, null, 2)` and whose entries it seals with Node's AES-256-GCM under fixed keys and nonces (public test values), with the associated data the design gives; nothing is computed by a model of the rules. `files`: files in form, each with the items it names (in fc-profile's reading order too: fc-keystore's tests check that fc-profile reads the same), each entry's key, nonce, binding, canonical JSON, associated data and secret, and opens with the caller's name, binding and key: the secret, or `no_entry`, `other_binding` or `refused` (an entry moved from another name, sealed under another binding, key or nonce, or with a changed tag). `malformed`: texts refused, one change each, with the first reason the core finds (form, bounds, duplicate ids and nonces, keys without entries, entries under no key, and every text but the one the core writes). `transitions`: one change each (`begin_create`, `commit` with its re-wrap, `put`, `remove`, `settle`, `forgotten`, `drop_foreign`) with the RNG's draws, and the exact text after it or the refusal: a pending item and a `forget` list at the four-item bound, the fifth refused (`forget_backlog`), DPAPI's blob and no record. Its `formats` member defines every field. It has the shared `meta`. |
| `keystore.json` | Design 0013's key-store helper (PRF-1b), with no reference: no build of the browser runs it. Every case and outcome is the design's (`source`), written by hand in `generator/keystore.js` as plain states; the generator lays each answer out and seals each `key` with HPKE (`generator/hpke.js`: DHKEM(X25519, HKDF-SHA256), HKDF-SHA256, AES-256-GCM, `info` `freedom-keystore/1`) under a fixed request key and fixed ephemeral keying material (public test values), with the associated data the design gives (`freedom-keystore/1`, the op, the item, and a DPAPI blob's SHA-256); nothing is computed by a model of the rules. `helper`: requests (argv, stdin, what the OS offers), the one OS call each makes and the store's answer, the RNG's draws, and the exact line the helper writes: create, open and forget, the store's failures, an RNG that fails, every out-of-form request and stdin byte refused with no OS call, and `unsupported`. `answers`: answers main relays, with the core's reading under the request key: the wrapping key (a DPAPI create's blob too), done, or the error: a key sealed for another op, item, blob, recipient or `info`, a changed byte in `enc` or the ciphertext, cut short or a byte long, over 4096 bytes (and exactly 4096, which is in), unknown, duplicate and `null` members, the wrong kind for the op, and each failure answer as the core maps it. Its `formats` member defines every field. It has the shared `meta`. |
| `layout.json` | Design 0013's Freedom directory move (PRF-9a), with no reference: no build of the browser writes the move's journal, and the browser's copy of the list is checked against this file (B3). Every case and outcome is the design's (`source`), written by hand in `generator/layout.js` as plain rows, which the generator names and checks for shape; each journal a move writes is laid out as `JSON.stringify({ version: 2, entries, copied })`, and nothing is computed by a model of the rules. `constants`: the names under a profile's directory. `moved_entries`: what moves into `freedom/`, in order. `journals`: texts recovery reads, in form (versions 1 and 2, with their entries and copied ones) or malformed. `written`: the journal a move writes. `rollback` and `roll_forward`: an entry's state (what is at the root, in `freedom/` and as its `.moving` copy), renamed or copied, with its steps or why it can't be settled: every cell of presence, then the placeholder and the kinds. `placeholder`: whether it is written after the roll-forward. `plan_start`: what a starting move found, and the entries it moves or why it defers. Its `formats` member defines every field. It has the shared `meta`. |
| `wallet-copy.json` | Design 0019's backup copy of a wallet on a phone (PHW-4), with no reference: no build of the desktop browser makes one. Every case and outcome is the design's (`source`), written by hand in `generator/wallet-copy.js` as plain rows; each copy is laid out as `JSON.stringify` gives it, and each address is the reference's installed ethers'. `max_bytes`: the longest text. `written`: a copy's members and its exact text, or that it is too long. `read`: a text and the id it was kept under, with the phrase, passphrase, address and time in it, or why it can't be read: `version`, `form` or `mismatch`. Its `formats` member defines every field. It has the shared `meta`. |
| `sends-desktop.json` | Design 0025's rows (DSK-3): for each of desktop's callers (the wallet's own send of coins and of a token, the agent's transfer, a domain step, a page's token and coins, the wallet's own and a site's SafeTx executed, and a Safe's deployment), the transaction it sends (`tx`, or a Safe's execution's `call`), the journal's key and context main would commit it with (`journal`), and the history row `tx-recorder.js` appends for it (`row`). The send is scripted, as `broadcastIntent` answers an intent's, so a row's `txHash` is that answer's; the core's rows name what the core sent. The replay is the core's under design 0025's four differences (`crates/freedom-cored/tests/embed/desktop_sends.rs`, and at a later start `follow.rs`). `sweeps` (DSK-6): `payment-history.js` `repollPending`, with `getTransactionStatus` as its status read, over rows main wrote before the journal (`rows`: what `tx-recorder.js` appends for a send answered without an intent, with its `txFrom` and `txNonce`, and for a phone's payment, as `payments.pending` reads them). Each pass is a start of the core, or the confirming sweep's timer at the time it was set for (`at`, in ms from the replay's wall clock); it has the reads in their order (`exclude`, the sources left out; `source`, the one that answered; `result`, or `fails`), the writes the sweep asked the history for, the timer it set (`confirmIn`), and the history after it. The history is the generator's, which applies each write as the core's store does; the replay checks the core's own store against it (`crates/freedom-cored/tests/embed/follow.rs`). `phone` (DSK-6c): a phone payment's row as `tx-recorder.js` writes it, for the caller's context (`job`: the job main opens for it in the core, and the `row` it names), the phone's answer as `sendThroughDevice` answers it (`answer`: `phoneCheck`, and the core's job, `JOB` in the file, and `answeredAt`), and the history after it, then after each end (`steps`): the core's `phone.checked` (its `data`, the check's `seen` transaction where it differs), `phone.lost`, the row's deadline at a day and 10 minutes, and a start over an earlier build's row with no job (`resumePhoneChecks`), each at `at` ms after the answer. The history is the generator's store, as the core's answers it. `x402` (DSK-6c): the record `intercept.js` `appendX402PaymentRecord` hands the history (`row`) for a payment attached to its request (`accept`, `url`, account 0, a fixed nonce), by how its request ended (`end`): the seller's answer (one naming its hash in mixed case among them), or one of main's four ends of a request whose answer it never saw. `x402V1`: V1 entries' rows, one per V1 network, specified rather than recorded, since the reference writes none (its store refuses a row without a chain). The replays are the core's under the design's differences (addresses checksummed, no `erc20Method`, and x402's `txHash` in lowercase and its marker until main's report): `crates/freedom-cored/tests/phone.rs` and `tests/x402.rs`. |
| `sends.json` | Design 0022's sends (SND-1 to SND-5), from the sends reference's own modules, loaded whole. `nonces`: a node's `pending` count as `nonce-reservations.js` reads it, and the nonce `reserve` gives a new payment beside held ones. `fees`: replacements `transaction-service.js` takes and refuses (`checks`), and what it offers with and without a quote (`offers`). `failures`: a refusal's class for the journal, and what a page hears (`page`, and `page_server` for a server's error). `paid`: what a transaction pays, as `page-core-sends.js` tells the history. `waiting`: a held payment's handoffs, what the tracker saw, its receipt and its signer, and how `intent-ipc.js` lists it, with the buttons `held-payments.js` offers (`actions`, the enabled ones) and whether a later payment waits behind it (`gap`). `runs`: whole payments of keys.json's abandon-12 account 0, sent, sent again and replaced by `transaction-service.js` and `tx-recorder.js`: what the node answered (`node`), the bytes it was given (`sent`), what the journal was asked to write (`journal`), the history after the step, and the answer. A step that `ends` a payment has the label it is given and the row `tx-recorder.js` makes of it. The journal and the history around them are the generator's, and keep what they are given; the replay is the engine's (`crates/freedom-cored/tests/embed/sends.rs`). `receipts`: what `getTransactionStatus` makes of each receipt, as the history has it (`mined`). `labels`: whether the finalized chain has settled a payment, as `intent-labels.js` reads it, several reads over the same headers and bracket where a case has steps; `reads` names each read in its order (a block by its height, a transaction by its first byte). `tracker`: `intent-tracker.js` over hours and days of held payments, a `log` entry whenever a pass ran or something happened. Both are over a scripted chain, which the file describes and the replay answers from (`crates/fc-sends/tests/chain/`); `sources` is who vouches for an answer. `deviation` marks where the core differs: `pending-quantity` (the reference's `BigInt` reads an empty or a decimal text as a count), `receipt-status` (the reference takes a receipt without a status for a failed payment) and `earlier-handoff` (the reference shows only the last handoff, so a payment that may be out reads as refused or not sent). |
| `identity-formats.json` | Deterministic IPFS private-key protobuf/base64 and PeerID; Radicle DID, node ID and public SSH file with default `FreedomBrowser` comment and custom `vector-alias`; `didFromPublicKey`; and `radiclePrivateFiles`, whole private key files with a fixed check integer for aliases around an aligned private section. Those marked `deviation: openssh-padding` carry the reference's full 8-byte padding, which the core omits. |
| `colibri.json` | Design 0014's Colibri adapter (COL-1), from the colibri reference's worker service and checkpoint check, run whole over the real `c4w.wasm` in worlds scripted from `fixtures/colibri/`, with the clock fixed at each case's captured instant. A recording layer wraps the WASM module's exports and its store, so `trace` holds, in order, every call into the C core: method support, context creation and the freshness bound, each step's status text verbatim (each `req_ptr` replaced by the request's index in the case), every answer (`response`: node, length, SHA-256 of the bytes) and error (`error`, the text set), frees, decodes and verifications, the store's gets, sets and deletes (key, length, SHA-256), and each fetch the package made (`fetch`: the request it served, the server type and its index in main's table, URL, verb, headers, body, and the answer: status, length, SHA-256, and `derived` for a flipped body (the flipped offset and the captured body's digest; the byte is XORed with 1) or a scripted one (its text, `body`)). `outcomes`: what the worker posted for each request (main's adapter outcome: the result, or the error's name, code, message cut to 2,000 units, and data; a result over 4 KiB as its digest, the status text carrying it whole), and any trap. `store` and `store_after`: the store's entries before and after, a warm start's from the named case's final store. `servers`: main's table under the default-host answer (the registry's prover, the package's beacon and checkpoint lists for chains 1 and 100, and, for the reference's F-1 and F-11 cases only, its RPC hosts). `contract`: each data request's variant of the design's fetch contract (`generator/colibri-contract.js`); the generator fails on a request in a served form that matches no variant its operation allows, and on a variant no case reaches, and `variants` lists each variant's cases, chains and largest body. Cases marked `deviation` record the reference's outcome and, under `design`, the service's: for `colibri-unproofable`, `colibri-no-calls` and `colibri-unbound`, the refusal before any context and main's adapter error built from it (the reference's own `createError` and `serializeError`); for `fetch-error-text`, main's fetch text (URLs as `<url>`, cut to 2,000 units) and the adapter error built from it. `reference.patches` names the reference patch the recording ran with, and its edit. An answer to the C core that no recorded fetch served (the checkpoint check builds its own) carries its text (`body`, or `body_hex`), and a checkpoint proof the case changed records how (`derived`), so a replay outside the harness can give the C core the same bytes. |
| `swarm.json` | Design 0015's window.swarm backend (SWM-1), from the swarm reference's `src/main/swarm/` at bee-js 13.2.0 and core-sdk 0.2.2, its methods through main's page dispatcher. `methods`: every method's honest paths and tables of bad params (one failing check per row, the checks after it failing too where they can, so the first failure pins the order), the grants, identities, SW-1, readiness, vault and node answers after them, and the dispatcher's approval path (each prompt and its answer, the site's rules, Agent custody, the rechecks just before an effect, the identity wallet switch, a keyless document, the grant mirror unloaded, the world changing after the dispatcher's checks). Each case's world: the page key, the Swarm grants, `swarm-feeds.json`'s text, the vault, its `vault-meta.json` and the accounts `accounts.list` gives (a page-signed SOC's owner is checked against them), the publish readiness, whose node it is, Agent custody, the scripted prompt answers, the fake node's state (with what it sends on a subscription's socket as it opens, a PSS mailbox's backlog), whether the document goes away as messages reach it, the clock, and for subscribe-proxy the session (a proxy or Tor, the node's URL and main's own loopback test of it, and main's answer to the core's subscribe check). Each step: the answer, every node request (method, path, query, the headers the caller set, the body or its length and SHA-256, the status, the feed update it names) with the grammar's verdict, the events in order (custody reads, prompts, what the dispatcher handed the service, the effect guard's checks and outcome, the grant mirror's writes, the identity core's `sign_soc` requests with their PageContext, the messages delivered to the document), the sockets main opened and closed, and the files and publish history after. Params and answers are in the design's typed form (`formats.typed`); data past 64 KiB is a part given by its seed or repeat, its length and SHA-256 (the 10 MiB data, the 50 MiB and 100-file publish). `bodies`, `trees`, `feeds` and `gsoc` keep `crates/fc-swarm/tests/data/write-side.json`'s shapes, which `crates/fc-swarm/tests/swarm_vectors.rs` replays byte for byte: page-upload's tars (each equal to bee-js's), single files (the recorded request body itself), SOC, chunk and PSS bodies; ChunkSplitter over 0, 1, 4,095, 4,096, 4,097, 524,288, 524,289 bytes and 10 MiB; topics, identifiers, feed-service.js's updates, the index runs, `feedEntryExists`' answers and #1057's metered reads over a recording meter; and gsocMine's signers, the cap and the failure among them. `stamps`: bee-js's mapping of raw batches and `selectBestBatch` with each option (where it reads `/stamps` twice, marked `stamps-one-read`). `errors`: bee-js's, `fetchNode`'s (at a 500, after which `readFeedPayload`'s head probe finds an empty feed, and at a 503, which reaches its own text), the SOC upload's and page-upload's error texts over JSON, text, empty, BOM, bad UTF-8 and past-8-KiB bodies (the core's text from the first 8 KiB beside each past-8-KiB one). `stores`: `swarm-feeds.json`, `swarm-manifest-grants.json` and `publish-history.sqlite` through their modules, the stores' deviations among them (`index-allocation`, `history-bound`, `store-shapes`, `store-refusal`, `own-keys`, `legacy-dates`, `history-blobs`), each with the core's answers and files or rows (`core`), which `crates/fc-swarm-provider/tests/stores_vectors.rs` plays through the core's codecs. `shell` (SWM-4's D12): main's own methods, each case from the reference's own code over the same fake node and stores: `swarm.publish` (publish-service.js's uploads, one collection's entries as its list, design 0015's "A folder's list", and the freedom://publish handlers' history rows), `swarm.feed` (feed-service.js's createFeed, updateFeed and readFeedState under the Bee wallet, with the owner main showed, and `feed-owner`'s three under another vault's: the reference's caller holding its frozen signer, the core refusing before any node call), `swarm.stamps`, `swarm.upload_status`, `swarm.identities` (feed-store.js's IPC handlers, page-swarm.js's prompt ops, getEthereumWalletIdentityReferences in ICU order), `swarm.history` (publish-history.js's getEntries, clearEntries and removeEntry, and main's own addEntry and updateEntry: the freedom://publish handlers' rows and the agent's), and `swarm.manifest` (permission-manifests.js's page path and handlers); each step's params and answer in the design's wire forms (D5, D7), the reference's own outcome beside them, every node request with its reply, D6's manifest fetches (#1160's two files, in order), and the files after, which `crates/fc-swarm-provider/tests/shell_vectors.rs` and `ops_vectors.rs` play through the machines and ops. `deviations` lists each of the design's deviations with the cases that mark it, or why none can; a marked case records the reference's outcome and the core's (`core`). |
| `swarm-grammar.json` | Design 0015's operation grammar: the `shell.swarm_api` forms, each parent's row (the head probe capped at 80 reads), the reference's requests the core drops (by deviation), `checked` (every request `swarm.json` records, by row and verdict: the generator fails on any that matches no row and isn't a named deviation's), each row's `honest` scenarios (the reference's requests as the core keeps them, readData's verified walks over `dweb-verify.json`'s trees at every redundancy level, one chunk at two positions, a logical leaf with a large span, one chunk at depths 6 and 7 and a leaf at depth 8 under chains of lone-reference wrappers, an over-full intermediate, and main's own `swarm.publish`, `swarm.feed`, `swarm.stamps` and `swarm.upload_status` from publish-service.js and feed-service.js, a collection's list among them) and `forbidden` alternatives (the nearest wrong call, with the rule that refuses it: an 81st probe read, the 128-hex PSS recipient, a depth-8 intermediate, a zero-length child, a listed collection's index document or tar bound other than its list's entries give among them), and `scenarios_checked`: every readData scenario over level-0 trees played against the design's admission rules, honest ones admitted whole and forbidden ones refused at their last call by their rule. |
| `ledger.json` | Design 0016's Ledger exchanges (LDG-1), from the ledger reference's `src/main/wallet/ledger/` over a recording transport and a scripted device (`generator/ledger.js`). `cases`: discovery for both schemes (ipc.js's `ledger:get-accounts`), with and without records to check (`meta`, `records`), adding an account (`addLedgerWallet`), transactions of types 0 and 2 at chain IDs 1, 100, 137, 2^32 − 1, 2^32, 2^53 and 2^64 with both parities, every piece-size branch of `safeChunkTransaction`, messages at the first APDU's edge for both path lengths, 0002's typed-data cases that fit (the Safe, x402 and Permit2 ones among them), F-2's value lengths, arrays and names, the hash-only fallback, x402's three forms, faulty answers (another key or digest, high `s`, a flipped `v`, a byte long or short, an address beside another key), another app, a missing device, and each status of `errors.js`'s table and a disconnect at each step. Each records the request, the record, the scripted device, every exchange (APDU and answer, hex), the transport's opens and closes, the events and the result; a case the core answers differently names its deviation. `deviations`: each Ledger deviation of the design's table with its cases, or why none can show it. |
| `ledger-grammar.json` | Design 0016's APDU grammar as data, by the same generator: the rows, the refusal rules, the bounds, `checked` (every APDU `ledger.json` records checked against its row, and each row's honest APDUs), `honest` (each complete operation's stream as the core sends it), `refused` (the cases the core refuses before the first APDU), `forbidden` (single APDUs with the rule that refuses them: headers, Lc, order, counts, paths, the end, discovery's check out of its records, a vault parent, the hash-only APDU out of turn, a piece's byte), `same_shape` (another schema and message of the same shape for each typed-data case), `name_ascii` (the reference's UTF-16 definitions), `safe_changes` (a SafeTx's or SafeMessage's field, address, chain or digest changed), `x402_changes` (each form's authorization with one thing changed, its APDUs made to match), `byte_families` (the one-byte changes of every typed-data, transaction and message APDU, as rules with their counts) and `sends` (design 0025's Ledger sends, DSK-4: the three parents, main's `shell.ledger_prepare` and its rules; `honest`, each case's pin, exchange, nonce and stream, the stream recorded from the ledger reference's signer in `reference`; `refused`, the exchanges main refuses; `forbidden`, the APDUs it refuses for these parents; the parents, the exchange and the refusals specified, each naming its design text). |
| `safe.json` | Design 0016's Safe (SAFE-1), from the Safe reference's `src/main/wallet/safe/` (`generator/safe.js`) over the browser's own test chain, `keys.json`'s accounts as the owners (A, B and C abandon-12's accounts 0 to 2, D a Ledger and E a phone, legal-12's accounts 0 and 1; `owners`). `constants`: the pinned Safe 1.4.1 deployment on Gnosis, checked against safe-deployments' files and the factory's code. `addresses`, `created`: predicted addresses and deployments for owner orders and salts, refusals with the core's error kind, and Safes created with drawn salts. `safes`: the Safes the cases use (`S2` 1 of A and B, `S3` 2 of A, B and C, `S4` 2 of D, A and E). `safeTxs`: SafeTxs built for calls and nonces, with their typed data and hash, or the refusal. `executions`: `execTransaction` with the owners' signatures in each order. `ownerSignatures`: one owner's signature in many forms through `signEntryOwner`, what the reference keeps and the core's answer (deviation `owner-signatures`). `flows`: a SafeTx's whole course through `safe-transactions.js` (start, sign, execute, superseded, nonce behind), each step's state, send and pending entry. `messages`: page Safe messages through `safe-messages.js`, the digest, typed data, hash, signatures and the joined signature. `phoneOwners` (C2), from the Safe phone reference, over a scripted phone, safe.json's phone owner E (`phone`): `flows`, a 2-of-3 SafeTx (`S4`) the phone owner signs through `signSafePending` (`two-of-three-phone-owner`), and the phone answering `v` 0 or 1, which the reference keeps and the core writes as 27 or 28 (`phone-owner-v-0`, `-v-1`, deviation `owner-signatures`, `core.v`); `messages`, a page's SafeMessage the phone owner signs through `signSafeMessage` (`S4-phone-owner`). Each phone step records `phone`: the typed data the reference handed the phone's signer (`asked`), its hash, the payload ethers' `getPayload` writes for it, which a Safe owner's job relays as the core's view (design 0002, #88), and the phone's answer. It has its own `meta`. |
| `ledger-devices/` | Design 0016's device recordings (LDG-3, C1), not generated: one file per Ledger model, `ledger-devices-<model>.json`, exactly as freedom-browser's `scripts/ledger-record.js` writes it in the user's device session with the public test phrase on the device (its `formats` says the form), each the whole session the recorder plays for its model (`meta.complete`, every step done as it asks). Nothing else goes in the directory. `crates/fc-ledger/tests/device_recordings.rs` reads each strictly and replays its core-stream cases against the core's Ledger machine. Until the session the directory is missing or empty, and that test replays the synthetic recordings in `crates/fc-ledger/tests/data/ledger-devices-synthetic/` (the same recorder against the fake node-hid, marked `meta.synthetic`; not device evidence). |
| `fixtures/colibri/` | `colibri.json`'s worlds, captured once from the live servers by `generator/colibri-capture.js` on 2026-12-19 (the 3.2.5 recording; 2026-11-22's were 3.0.3's): `sessions.json` (each session's chain, capture time, the parameters it found, such as the block and transaction it read, every case's clock, and each exchange: URL, verb, headers, body, any redirect, and the answer's status, content type, length and SHA-256) and `bodies/` (each answer's bytes, named by their SHA-256: 83 files, 5.5 MB in all; the largest is mainnet's 2.1 MB transaction index). `checkpoints/<network>/` holds the checkpoint cases' worlds, captured as freedom-browser's `capture.cjs` captures its own (`proof.ssz`, `responses.json`, `verified-checkpoint.json`), since 3.0.3's no longer verify: their ZK sync proofs are the retired guest's. `bodies/` also holds copies of the checkpoint cases' proofs (`checkpoint_proofs`: those two and the reference's v2 controls, 0.6 MB of the 5.5), which the generator checks, so a replay outside this harness has them. `check` fails on a body whose digest differs and on an exchange no case reads. |
| `wallet-seed.json` | Seventeen passphrases over `abandon-12`, and three over two more mnemonics: the seed and the user, Bee, publisher, Radicle and IPFS keys. The passphrases the reference refuses. Vaults with and without one, each with what `unlockVault` and `verifyPassword` answer as written, with another password and with another version; and vaults around given plaintexts. |
| `wallet-paths.json` | Paths as typed, with and without a passphrase: the key there, or why no account may use it. `previewImport`'s answers. Six runs of the account operations, each step with its result or error and the text of `vault-meta.json` after it, among them a file edited by hand to name Freedom's own keys. |
| `account-list.json` | What the reference takes from an account list file's `accounts`, or refuses: names, addresses, paths, Safes, and lists that aren't whole. Twelve runs of imports over a real vault, each step with its rows or error and the text of `vault-meta.json` after it: after a reinstall, locked, with the index taken, at a reserved path, at the last index below the hardware range, and Safes whose owners are listed, missing, locked out, unstored or Safes. |
| `fixtures/vaults.json` | Exact vault file contents from real `importVault`, including timestamps and the embedded encrypted JSON string. Five password/mnemonic cases, parsed payloads, successful unlocks, exact failing files/passwords/outcomes, plus one explicitly synthetic positive legacy vault. |
| `fixtures/bee-keystores.json` | Two actual `createBeeKeystore` outputs, passwords, expected keys/addresses, parsed JSON, KDF parameters and the Unicode password normalization check. |
| `fixtures/radicle-openssh.json` | Twelve actual `createRadicleIdentity` results (six mnemonics, two comments), extracted check integers and padding; checked by parsing and replaying the same check integer through the reference JS. |
| `generator/generate.js` | Plain CommonJS generator and verifier. |
| `generator/signing.js` | The signing cases and their builder, used by `generate.js`. |
| `generator/tx-decode.js` | `signing.json`'s `transactionDecoding`: the intent store's checks over ethers' `Transaction.from`, and the inputs, used by `signing.js`. |
| `generator/chain.js` | The chain-data cases and their builder, used by `generate.js`. |
| `generator/chain-replay.js` | The chain-data replay harness and its scenarios, used by `generate.js`. |
| `generator/dweb.js` | The dweb transport cases and their builder, used by `generate.js`. |
| `generator/streams.js` | The stream frame cases, used by `generate.js`. |
| `generator/radicle-reads.js` | The composed reads' harness and cases, used by `generate.js`. |
| `generator/radicle-blob.js` | `rad.blob`'s fixture, cases and the design's rules, over the composed reads' harness, used by `generate.js`. |
| `generator/radicle-network.js` | The network operations' harness, the design's progress queue and the cases, used by `generate.js`. |
| `generator/radicle-stats.js` | The design's `rad.stats` results and main's peer count, used by `generate.js`. |
| `generator/radicle-import.js` | The import's harness over main's GitHub bridge, and the service's answers, used by `generate.js`. |
| `generator/approvals.js` | The token cases, the core's form of each, and the reference's decisions, used by `generate.js`. |
| `generator/approval-decisions.js` | The standing rules' runs over the reference's dispatchers, and the core's answers, used by `approval-rules.js`. |
| `generator/eip1193.js` | The Ethereum dispatcher's harness over the reference's modules, its scripted worlds and the scenarios, used by `generate.js`. |
| `generator/profiles.js` | The profile modules' loader, the pure cases, the lock cases and the scenarios, used by `generate.js`. |
| `generator/sqlite.js` | The SQLite stores' harness: the stores reference's two modules over the main reference's better-sqlite3, each database's schema read back, used by `generate.js`. |
| `generator/sqlite-payments.js` | The payments section of `sqlite.json`: the stores reference's `payment-history.js` over the main reference's better-sqlite3, its operations, imports, a database holding BLOB cells and `getRecent`'s pages, the table read back after each. |
| `generator/bee-seal.js` | `bee-seal.json`'s harness over the stores reference's `ant-keystore-password.js` (the stub `safeStorage`, the platforms, a fresh data directory per run), its seals, records and runs, and `readConfigPassword`'s cases, used by `generate.js`. |
| `generator/stores.js` | The set-A stores' harness over the stores reference's `identity-manager.js`, its scripted world, the runs and the malformed files, used by `generate.js`. |
| `generator/stores-intents.js` | `stores.json`'s `intents`: the stores reference's `intent-store.js`, its runs, the fresh store's load after each step, and the damaged files. |
| `generator/stores-safe-pending.js` | `stores.json`'s `safe_pending`: the stores reference's `pending-store.js`, its runs, the malformed files and the bound. |
| `generator/stores-rpc-keys.js` | `stores.json`'s `rpc_api_keys` (PRF-5h): the stores reference's `rpc-api-key-store.js` through its `rpc-manager.js`, over an in-memory file; its sets and removes with the file's text and the keys read back after each, and the malformed files with what the reference reads from each and the core's reading. |
| `generator/origin-keys.js` | The addresses, the reference's keys and the design's, used by `generate.js`. |
| `generator/secrets.js` | The secrets file's states, malformed texts and transitions, used by `generate.js`. |
| `generator/keystore.js` | The key-store helper's requests, the answers main relays, and their outcomes, used by `generate.js`. |
| `generator/layout.js` | The move's list, journals, recovery cells and start cases, used by `generate.js`. |
| `generator/wallet-copy.js` | The backup copies as they are written and read, used by `generate.js`. |
| `generator/sends-desktop.js` | `sends-desktop.json`: its reference's commit, the recorder over a scripted send and history, each caller's payment through it, the sweep over a scripted chain, clock and history, a phone's rows and their ends over a scripted clock and history, x402's records from the interceptor, and the `generate` and `check` commands. |
| `generator/sends.js`, `sends-run.js`, `sends-follow.js` | The sends: the reference's modules over stubs, and the renderer's list with its imports left empty; whole payments over a scripted chain and records; its labels and its tracker over a scripted chain, clock and records. Used by `generate.js`. |
| `generator/hpke.js` | RFC 9180's HPKE base mode composed from `node:crypto`'s primitives, used by `keystore.js` and pinned to the RFC's vectors by `check.test.js`. |
| `generator/colibri.js` | The Colibri harness: the reference loaded fresh per case, the recording layer, the worlds, and the builder, used by `generate.js`. |
| `generator/colibri-cases.js` | The Colibri cases: their sessions, stores, requests, clocks, the rules that script their worlds, and the design's refusals. |
| `generator/colibri-contract.js` | Design 0014's fetch contract, the grammar `colibri.json`'s requests are checked against. |
| `generator/colibri-contract.test.js` | Direct cases for the fetch contract: each variant admitted in its exact form, and refused one step past every bound the table names (the checkpoint row's cross-variants, the 65,536- and 65,537-byte payloads, decimal widths, hex forms, lengths, verbs, ages, `exclude_mask`). |
| `generator/colibri-capture.js` | Captures `fixtures/colibri/` from the live servers through the same harness; run only to replace the fixtures (it needs the network; `generate` and `check` never do). |
| `generator/swarm.js` | The window.swarm vectors' builder: the packages' version refusal, the digest of every package file the run loads, the shared environment, the `methods` section and the deviations list, used by `swarm-worker.js`. |
| `generator/swarm-worker.js` | Runs `swarm.js` in a worker thread of `generate.js`. |
| `generator/swarm-cases.js` | The `methods` cases: their worlds, params, node answers and deviations. |
| `generator/swarm-run.js` | Runs a case: the reference fresh over the fake node and its world, each step through main's page dispatcher with its UI and core boundaries scripted, recorded and checked against the grammar. |
| `generator/swarm-world.js` | Loads the swarm reference's modules (identity-manager.js and page-swarm.js among them) with their stubs: the identity core's vault and signer over keys.json's test keys, identity-manager's lower modules for its requires only. |
| `generator/swarm-patches.js`, `generator/swarm-patches/` | What freedom-browser's main changed in the swarm reference's modules after its commit, each main's own diff (with any part written by hand named in it), applied to their source in memory as they load; a hunk that doesn't match exactly once fails the generation. |
| `generator/swarm-node.js` | The recording fake Swarm node: a loopback server, with wrappers on global `fetch`, `http.request` and `WebSocket`. |
| `generator/swarm-typed.js` | The design's typed form of params and answers. |
| `generator/swarm-sections.js` | `bodies`, `trees`, `feeds`, `gsoc`, `stamps`, `errors` and `stores`. |
| `generator/swarm-shell.js` | `shell`: main's own methods' cases, each recorded from the reference's services, IPC handlers and stores. |
| `generator/swarm-gsoc-worker.js` | gsocMine in worker threads, so the searches to the cap run beside the rest. |
| `generator/swarm-grammar.js` | Design 0015's forms and rows as data, and the checker every recorded request passes. |
| `generator/swarm-grammar-file.js` | `swarm-grammar.json`: the honest and forbidden scenarios, the deep trees among them, and the readData admission check they are played against. |
| `generator/ledger.js` | The Ledger vectors' builder: the packages' version refusal, the reference loaded fresh per case with Electron stubbed, each operation's run, the marks, and both files. |
| `generator/ledger-device.js` | The scripted Ledger and the recording transport over hw-transport's `Transport`. |
| `generator/ledger-cases.js` | The Ledger cases: their requests, records, scripted devices and the marks their streams can't show. |
| `generator/ledger-grammar.js` | Design 0016's grammar as an encoder: paths, pieces, typed data, the hash-only form and the bounds, with a mode that applies F-2's faults. |
| `generator/ledger-grammar-file.js` | `ledger-grammar.json`: the check of every recorded APDU, the honest streams, and the forbidden APDUs and changes. |
| `generator/ledger-sends.js` | `ledger-grammar.json`'s `sends` (design 0025, DSK-4): the three parents' cases, each stream recorded from the ledger reference's signer, and main's exchange and refusals as the design specifies them (`prepareRule`). |
| `generator/wallet-reference.js` | The wallet vectors' reference: its commit, its loader, and the `generate` and `check` commands. |
| `generator/wallet-seed.js` | `wallet-seed.json`: seeds and keys with a passphrase, and the vaults that hold one. |
| `generator/wallet-paths.js` | `wallet-paths.json`: the paths, the import previews, and the runs over a real vault and `vault-meta.json`. |
| `generator/account-list.js` | `account-list.json`: the lists, and the runs over a real vault and `vault-meta.json`. |
| `generator/check.test.js` | Integration tests that damage copies of the oracle outputs and require `check` to fail. |
| `generator/interop.test.js` | Design 0013's interop harness: the profiles reference's `createProfile` and `renameProfile` against `freedom-cored`'s catalog subcommands on one app root, and the catalog's write lock held both ways; the JSON Lines journal read both ways (`test-journal`); and `payment-history.sqlite` read both ways, the stores reference's `payment-history.js` against `test-payments`, which runs the `payments.*` methods and the `x402-receipts.json` import. Needs `FREEDOM_CORED`, a `testhooks` build. |
| `generator/interop-actor.js` | The harness's reference processes: a writer loop, and a holder of the write lock. |
| `generator/downgrade-actor.js` | Design 0013's downgrade runs (PRF-5c-2): the stores reference's `identity-manager.js`, over its own core client and vault backend, reading a profile through the previous core release. `freedom-cored`'s `tests/quick_unlock.rs` runs it when `FREEDOM_CORED_PREVIOUS` (that release's binary) and `FREEDOM_BROWSER_STORES_CHECKOUT` are set. |

Every JSON file has a `meta` block with the full reference commit, actual installed
package versions, Node version and generator path. The Radicle files' `meta` names the
Radicle reference's commit, the Node version and the generator path: they read no
package of the reference's. So does `approvals.json`'s, for the approvals reference; `profiles.json`'s names proper-lockfile, `eip1193.json`'s ethers, `stores.json`'s, for the stores reference, ethers and `@sinonjs/fake-timers`, and `sqlite.json`'s, for the stores reference, better-sqlite3 and its SQLite version, `bee-seal.json`'s, for the stores reference, no package but the git blob ids of the three files it reads, `colibri.json`'s, for the colibri reference, `@corpus-core/colibri-stateless` and ethers, and `swarm.json`'s and `swarm-grammar.json`'s, for the swarm reference, bee-js, core-sdk, cafe-utility, ethers and better-sqlite3 (`swarm.json`'s also the digest of every package file the run loads). The deterministic files use
2-space indentation, LF and one trailing newline, with stable key order. The
fixture containers have the same format. Their embedded `fileContents`,
`keystore`, and SSH strings retain the bytes the reference wrote, including the
vault file's **absence** of a trailing newline.

The checked-in run used Node `v24.15.0` and these installed versions:

| Package | Version |
| --- | --- |
| `ethers` | `6.17.0` |
| `@scure/bip39` | `2.4.0` |
| `@scure/base` | `1.2.6` |
| `micro-key-producer` | `0.10.2` |
| `@metamask/browser-passworder` | `6.0.0` |
| `@ethersphere/bee-js` | `13.1.0` (signing only) |
| `@ethersphere/core-sdk` | `0.1.1` (signing only) |
| `@sinonjs/fake-timers` | `15.4.0` (the replays and `stores.json` only) |
| `better-sqlite3` | `13.0.3`, with SQLite `3.53.4` (`sqlite.json` only) |
| `@corpus-core/colibri-stateless` | `3.0.3`, `c4w.wasm` `3244888b…` (`colibri.json` only) |
| `@ethersphere/bee-js`, `@ethersphere/core-sdk` | `13.2.0` and `0.2.2` (`swarm.json` and `swarm-grammar.json`, the swarm reference's install) |
| `@ledgerhq/hw-app-eth`, `hw-transport`, `hw-transport-node-hid`, `-noevents`, `errors`, `evm-tools`; `@x402/evm` | `7.11.1`, `6.36.0` (and `6.35.5`, -noevents' own, whose `Transport` the recording transport extends), `6.33.5`, `6.36.0`, `6.37.0`, `2.0.0`; `2.29.0` (`ledger.json` and `ledger-grammar.json`, the swarm reference's install) |

From clean checkouts at the seven commits, install the first two's lockfile
dependencies (this changes no tracked files; the approvals and stores references need none,
and the colibri, swarm and Safe phone references link the Radicle reference's install):

```sh
cd /root/herdr/freedom-browser
ELECTRON_SKIP_BINARY_DOWNLOAD=1 npm ci --ignore-scripts
cd /root/herdr/freedom-browser-wt/radicle-reference
ELECTRON_SKIP_BINARY_DOWNLOAD=1 npm ci --ignore-scripts
ln -s /root/herdr/freedom-browser-wt/radicle-reference/node_modules \
  /root/herdr/freedom-browser-wt/colibri-reference/node_modules
ln -s /root/herdr/freedom-browser-wt/radicle-reference/node_modules \
  /root/herdr/freedom-browser-wt/swarm-reference/node_modules
ln -s /root/herdr/freedom-browser-wt/radicle-reference/node_modules \
  /root/herdr/freedom-browser-wt/safe-phone-reference/node_modules
```

Then, from the freedom-core worktree:

```sh
node vectors/generator/generate.js generate --freedom-browser /root/herdr/freedom-browser \
  --radicle-browser /root/herdr/freedom-browser-wt/radicle-reference \
  --approvals-browser /root/herdr/freedom-browser-wt/approvals-reference \
  --stores-browser /root/herdr/freedom-browser-wt/stores-reference \
  --colibri-browser /root/herdr/freedom-browser-wt/colibri-reference \
  --swarm-browser /root/herdr/freedom-browser-wt/swarm-reference \
  --safe-phone-browser /root/herdr/freedom-browser-wt/safe-phone-reference
node vectors/generator/generate.js check --freedom-browser /root/herdr/freedom-browser \
  --radicle-browser /root/herdr/freedom-browser-wt/radicle-reference \
  --approvals-browser /root/herdr/freedom-browser-wt/approvals-reference \
  --stores-browser /root/herdr/freedom-browser-wt/stores-reference \
  --colibri-browser /root/herdr/freedom-browser-wt/colibri-reference \
  --swarm-browser /root/herdr/freedom-browser-wt/swarm-reference \
  --safe-phone-browser /root/herdr/freedom-browser-wt/safe-phone-reference
node vectors/generator/wallet-seed.js check --freedom-browser /root/herdr/freedom-browser-wt/wallet-reference
node vectors/generator/wallet-paths.js check --freedom-browser /root/herdr/freedom-browser-wt/wallet-reference
node vectors/generator/account-list.js check --freedom-browser /root/herdr/freedom-browser-wt/wallet-reference
node vectors/generator/sends-desktop.js check --freedom-browser /root/herdr/freedom-browser-wt/desktop-sends-reference
node --test vectors/generator/check.test.js
node --test vectors/generator/colibri-contract.test.js
cargo build -p freedom-cored --features testhooks
FREEDOM_CORED=target/debug/freedom-cored \
  FREEDOM_BROWSER_STORES_CHECKOUT=/root/herdr/freedom-browser-wt/stores-reference \
  node --test vectors/generator/interop.test.js
# The downgrade runs: cored-v0.22.0's linux-amd64 binary from its release,
# checked against the release's SHA256SUMS (CI pins that file's digest).
FREEDOM_CORED_PREVIOUS=/path/to/v0.22.0/freedom-cored \
  FREEDOM_BROWSER_STORES_CHECKOUT=/root/herdr/freedom-browser-wt/stores-reference \
  cargo test -p freedom-cored --features testhooks --test quick_unlock -- \
  --exact the_downgrade_after_the_commit a_target_the_older_build_changed_sets_the_record_aside
```

The integration tests use `/root/herdr/freedom-browser`,
`/root/herdr/freedom-browser-wt/radicle-reference`,
`/root/herdr/freedom-browser-wt/approvals-reference`,
`/root/herdr/freedom-browser-wt/stores-reference`,
`/root/herdr/freedom-browser-wt/colibri-reference`,
`/root/herdr/freedom-browser-wt/swarm-reference` and
`/root/herdr/freedom-browser-wt/safe-phone-reference` by default; set
`FREEDOM_BROWSER_CHECKOUT`, `FREEDOM_BROWSER_RADICLE_CHECKOUT`,
`FREEDOM_BROWSER_APPROVALS_CHECKOUT`, `FREEDOM_BROWSER_STORES_CHECKOUT`,
`FREEDOM_BROWSER_COLIBRI_CHECKOUT`, `FREEDOM_BROWSER_SWARM_CHECKOUT` and
`FREEDOM_BROWSER_SAFE_PHONE_CHECKOUT` to use other clean checkouts. Run with the Node
version in `meta`: the runtime version is part of the byte comparison. The
generator refuses a different commit or a dirty checkout, for any reference.

`generate` rewrites the three deterministic files. On the first run it creates
missing random fixture files. On subsequent runs it **preserves and verifies**
existing fixtures; it never silently replaces their salts, IVs, timestamps,
keystore UUIDs or OpenSSH check integers. `check` recomputes deterministic files
and compares bytes, decrypts all vaults and Bee keystores, recomputes all negative
vault outcomes, and parses/replays every OpenSSH file. Any mismatch exits nonzero.
Generated temporary vault files and integration-test copies use
`fs.mkdtempSync(path.join(os.tmpdir(), 'freedom-core-vectors-'))`, outside the
repository tree. Existing ignored `vectors/.scratch/` directories are retained;
no files are deleted. All temporary files contain only public test material.

`legacyFixtures` contains one **synthetic** positive legacy vault. Freedom never
wrote such vaults, but its reader must accept them. The generator encrypts
`{ mnemonic }` with the real passworder at 10000 PBKDF2 iterations, removes
`keyMetadata`, and wraps that payload in an envelope produced by real
`importVault`. Both passworder decryption and real `vault.unlockVault` must
succeed through the metadata-free legacy fallback. Its random bytes are frozen
like every other fixture. `generate` can add this fixture to the original file
once, after asserting all original fixtures are byte-identical; `check` requires
the positive case and verifies it on every run.

**Never edit vectors by hand.** Change the generator if coverage must expand,
generate outputs from the pinned JS, and review the resulting diff. Never change
a vector to make a Rust test pass. Existing random fixture changes require an
explicit regeneration decision, since normal `generate` treats them as frozen.

The standard six mnemonic cases include four familiar BIP-39 phrases and two
phrases generated once by the reference's `createMnemonic(128)` and
`createMnemonic(256)`, then hardcoded in the generator. No BIP-39 passphrase is
used; `getSeed` uses the default empty passphrase. Uint8Array Ed25519 keys and
seeds are serialized as lowercase hex without `0x`; Ethereum key strings retain
the exact `0x` form ethers returns. Secp256k1 public keys are **compressed** (33
bytes). Addresses in key vectors are EIP-55; Bee's JSON keystore address is
lowercase and omits `0x`.

Compatibility findings to preserve:

- Validation applies NFKD, then splits on literal ASCII spaces and checks the
  English wordlist/checksum. Uppercase and mixed case, leading/trailing/double
  spaces, tabs/newlines, 11/13 words, unknown/French words, and malformed Unicode
  fail. NFC/NFKD accented `ábandon` fails in both forms. Fullwidth letters,
  ideographic spaces and nonbreaking spaces succeed: their NFKD forms produce
  the same seed and wallet as the canonical ASCII phrase. Invalid `getSeed`
  inputs throw exactly `Invalid mnemonic`; `isValidMnemonic` returns `false`.
- `deriveUserWallet` selects a **hardened account** index in
  `m/44'/60'/{index}'/0/0`. Bee uses `m/44'/60'/0'/0/1`, so it is not user account
  1. The publisher namespace is `m/44'/73406'/{index}'/0/0`. Radicle/IPFS use
  all-hardened SLIP-10 paths with coin types 73404/73405.
- `2147483647` succeeds. `2147483648` is not caught by the app's index guard;
  ethers throws a `TypeError` whose full message is
  `invalid path index (argument="path[2]", value="2147483648'", code=INVALID_ARGUMENT, version=6.17.0)`.
  Negative/fractional/non-number/NaN/infinite indices throw
  `Account index must be a non-negative integer` or
  `Origin index must be a non-negative integer`. Explicit `undefined` defaults
  user account to zero but fails for publisher origins. Negative zero succeeds
  as zero; JSON serializes the returned index to zero, so inputs are tagged to
  preserve that distinction.
- Vaults contain outer `version`, `encrypted`, `createdAt`; `encrypted` is a
  JSON **string**, not an object. Passworder plaintext is UTF-8 JSON
  `{"mnemonic":"..."}`; encrypted fields are `data`, `iv`, `keyMetadata`, `salt`
  in that order. Salt is 32 bytes, IV is **16 bytes**, and both are padded
  base64. PBKDF2-HMAC-SHA-256 uses 900000 iterations for a 256-bit AES-GCM key;
  `data` is base64 ciphertext followed by the 16-byte tag, with no AAD.
- Removing `keyMetadata` selects passworder's legacy **10000** PBKDF2
  iterations. For a new 900000-iteration fixture it fails, as do changing the
  iterations by one and flipping the first byte of data, IV or salt. Every such
  failure and a wrong password become `Error: Incorrect password`, with an
  `Error: Incorrect password` cause added by the vault wrapper.
- Vault passwords are raw UTF-8, with no Unicode normalization. The Unicode
  NFC fixture fails with the equivalent NFD password. In contrast ethers
  normalizes Bee passwords using **NFKC**, and the NFD password successfully
  decrypts its NFC fixture. Bee uses scrypt `N=131072, r=8, p=1, dklen=32`,
  AES-128-CTR, and a Keccak-256 MAC over the second half of the derived key plus
  ciphertext. (ethers internally derives 64 bytes; the standard JSON field
  advertises 32 and the private-key/MAC path uses the first 32.)
- The password minimum tests JavaScript `password.length`: **UTF-16 code
  units**, not Unicode code points or UTF-8 bytes. Four `🔐` characters pass the
  eight-unit minimum; seven ASCII characters fail with
  `Password must be at least 8 characters`.
- `importVault` writes directly to the final filename with `fs.writeFileSync`
  and supplies no mode. The initial imported fixtures had mode `0644` under
  this machine's `0022` umask. The byte fixtures record file contents; the Rust
  repository's separate atomic-write/`0600` rules still apply to storage.
- IPFS stores an Ed25519 private seed plus public key (64 bytes) in protobuf
  `08 01 12 40 || private || public`, encoded as base64. Its PeerID is an
  **identity multihash**, inlining `08 01 12 20 || public` rather than hashing
  it. Radicle DID uses multicodec bytes `ed 01`; node ID is the same multibase
  string with the `did:key:` prefix removed.
- Radicle private SSH files are unencrypted (`none` cipher/KDF), with a random
  big-endian uint32 repeated twice and private seed concatenated with public
  key. The reference pads with `01,02,...` to an 8-byte boundary (including a
  full eight bytes when already aligned, as specified by its source), wraps
  base64 at **70** characters, and ends both private/public files with a
  newline. Default and custom comments are part of the bytes. Injecting the
  extracted check integer into the reference's only `crypto.randomBytes(4)`
  call reproduces the entire stored identity exactly.

## `dweb-verify.json` and its generator

Design 0009's vectors come from the nodes Freedom reaches, not from the JavaScript
reference, so they have a generator of their own: `vectors/dweb-verify/`, a Cargo
workspace outside the core's. For Swarm, it links Ant v0.5.71 (910452d) by its git tag, and
builds Ant's gateway router in process, as antd builds it, configured as Freedom
configures Ant (no CORS origins). The node loop beneath the router is private to
`ant-p2p`, so the arms these requests reach are ported from its `behaviour.rs` at
the same commit (`src/node.rs`), over a memory chunk source; a missing chunk is a
miss the network corroborated. Every random input comes from a label: content is
`content(seed, n)`, encryption keys `key_stream(label)`, feed owners
`keccak256(label)`, and the clock is fixed (`meta.clock_unix`).

For IPFS, it runs Kubo v0.43.1, the binary `KUBO_BIN` names, offline in a
repository of its own: `ipfs add` writes the fixtures, `ipfs dag export` gives
their blocks, and `ipfs daemon --offline` serves the trustless answers on loopback
(each answer's `Date` header left out). freedom-ipfs's `GatewayCore`, at the
commit `freedom-ipfsd` pins (e7dcc6f), answers over a memory provider holding the
same blocks, each request through the native-request parser as `freedom-ipfsd`
makes it. IPNS records are signed by the generator from seeded keys, with
validities far from any day it runs, and `verify_ipns_record` gives each verdict.
Generation takes about two and a half minutes, most of it the 8,192-bit RSA key.

```sh
cd vectors/dweb-verify
export KUBO_BIN=/path/to/kubo/ipfs  # kubo_v0.43.1_linux-amd64.tar.gz; its SHA-512 is in meta.kubo
cargo run --release -- generate   # rewrites ../dweb-verify.json and ../dweb-verify-cases.json
cargo run --release -- check      # regenerates both in memory and compares bytes
cargo run --release -- cases      # rewrites only the cases, from the committed dweb-verify.json; no node runs
```

The cases (`src/cases/`) are the design's: each outcome is written out by hand,
and the generator only lays the bytes out, signs them, and checks each case's
shape. It also records what Ant's and freedom-ipfs's own checks say of the same
bytes. For chunks, feed updates, blocks and IPNS records it refuses to write a
case where they disagree with `expect` and the case names no deviation (a
block's codec, which `verify_block` doesn't read, aside); freedom-ipfs's CAR
parser, which reads the node's own imports and checks no header field, is
recorded for reference only. It checks its MurmurHash3 against SMHasher's
verification value and against Kubo's HAMT, every name of which must sit where
the hash puts it.

Normal CI reads the committed file and never builds the generator. The
`dweb-verify vectors` workflow builds it and runs `check`, and runs `cargo deny
--locked check` against the generator's own `deny.toml`, only when the generator
or the file changes. That policy is the core's, with the advisories the pinned
nodes' graphs carry, each explained: the generator ships in nothing, and its
only sockets are to the Kubo it starts, offline, on loopback.

`bee-check/` is a one-off cross-check against Bee's own writers at a93fb7a7, not
part of CI. It needs Go 1.26 and Bee's module; run it after `generate`, then
`generate` again, since the generator copies its `result.json` into `meta`:

```sh
cd vectors/dweb-verify/bee-check
go run . ../../dweb-verify.json result.json
```

For each file case it splits the same content with Bee's pipeline at the case's
redundancy level, and for each manifest Bee's upload handlers write (a single file,
a directory, a feed) it repeats what those handlers do, then compares references.
Every case agrees but the two where Ant's level-0 splitter wraps a level's lone
leftover reference, which Bee carries up unwrapped; those sizes also carry Bee's
tree as a `-bee` case, which the check finds equal to Bee's.
