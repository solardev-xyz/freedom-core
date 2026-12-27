# 0008: The libradicle service process

**Status:** proposed. Roadmap Phase 4 (item 4.4). Builds on [0001](0001-freedom-cored.md) (process model, lifetime lock, node identity writes, process hardening), [0006](0006-dweb-transports.md) (the outline in *Service processes*) and 0007 (#68: the IPFS service, whose process model, stream frames, ring buffers, `ServiceClient` and SOCKS contract this design reuses). The user decided questions 8, 10, 11 and 12 on 2026-11-25 ([Amendments](#amendments)).

**The references:**
- **freedom-browser** at `c5bd66d5` (#704):
  - `radicle-embedded.js`, `radicle-manager.js` and `radicle-api-protocol.js`;
  - `radicle/rad-protocol.js`, `radicle/cob-service.js`, `radicle/seed-status.js` and `radicle/radicle-provider-ipc.js`;
  - `identity-manager.js` and `profile-paths.js`;
  - `scripts/fetch-radicle-addon.js` and `src/shared/radicle-addon-version.js`.
- **libradicle** v0.8.0 (`e5b137e`), the release freedom-browser pins. Its release workflow builds the add-on with `no-spawn`.
  - `lr` below is `src/lib.rs`; `napi` is `napi/src/lib.rs`.
- **heartwood** at `c208df3`, the `solardev-xyz/heartwood` revision libradicle pins.
  - `hw/` paths are under its `crates/`.

## Summary

Radicle runs inside Electron main today. The libradicle N-API add-on hosts a whole heartwood node in main's process:
- its reactor, its workers and its control socket;
- storage reads on main's libuv pool, under one process-wide mutex.

As a result:
- a panic on an add-on call aborts the browser;
- nothing restarts the node;
- it honors no proxy;
- a blob comes back as JSON, with binary content dropped and text decoded lossily.

This design moves it into **its own supervised process, `freedom-radicled`**. It reuses 0007 wherever the two agree, and differs where heartwood does:

- **The process model is 0007's:**
  - a plain Rust binary on stdio frames;
  - `--parent-pid`;
  - 0001's lifetime lock, keyed by the Radicle home;
  - restarts after 0.5 s, 2 s and 10 s.

  The difference: **one node per process, the process is the only teardown, and the process starts no child.**
  - heartwood's threads can't be cancelled from outside, so stopping the node, changing its policy, or recovering from a failed start all end the process.
  - The import that spawns `git push` today becomes a libgit2 fetch in a one-shot import process, which starts no child either ([0010](0010-service-confinement.md), D5). So when a process has exited, every writer it had is gone, and a restart is always a new generation.
- **The state isn't a cache.** The Radicle home holds:
  - the user's signed issues and comments;
  - the seeding policies.

  It no longer holds the node's key ([Keys](#keys)). So the service reconciles interrupted writes under the lock before it reports `RUNNING`, and a write that has started is either proven, or reported as **outcome unknown**.
- **The blob API (0006's requirement):** `rad.blob` returns a blob's **raw bytes**, **chunked** over 0007's stream frames, with an optional **byte range**.
  - The existing JSON endpoint stays byte-identical.
  - A new `rad:` endpoint, `/raw/<rev>/<path>`, serves the bytes themselves, with Range, under conservative headers.
- **Bounded, cancellable reads:**
  - `rad:` and `radapi:` take main's dweb admission, and a page's abort reaches the service.
  - Reads run on a bounded pool, with no process-wide mutex.
  - JSON results are reserved as they are built and stopped at a cap.
  - Main **streams** them to handlers. Only small results are collected, under their own budget.
- **Keys** (the user's decision, 2026-10-22, [Keys](#keys)):
  - The service holds one secret: the user's Radicle node key, which heartwood needs for every connection and signature. It is a separate identity, not a wallet key, and not a cache that a vault lock wipes.
  - **No file holds it.** On a profile with a vault, the core releases the derived key at each start, sealed (HPKE) to a key the service makes for that start. Main relays only ciphertext.
  - So a start needs the vault unlocked until the core releases the key, every restart included. After that release, a lock stops neither the start nor the node.
  - A profile without a vault runs its node with a throwaway key, made in memory at each start and never written. It reads and browses, with no lasting identity.
- **Network policy:**
  - heartwood's SOCKS5 proxy and onion settings are set in memory, `direct` or `socks5` through Arti, with every other routing field overridden.
  - Names are resolved, checked and pinned, as in 0007's SOCKS contract.
  - An address policy covers addresses learned from peers.
  - The node listens on nothing: no inbound port, and, after an upstream change, no control socket.
- **Private windows** read the profile's node, as today. A private read sends nothing, signs nothing, writes nothing and records nothing. Private partitions can't sync or write, and seed only what the user explicitly seeds there with **Allow seeding from private windows** on, a setting off by default.
- **The code goes beside 0007's,** as `services/freedom-radicled` in its own Cargo workspace (the user's decision, 2026-10-22). Moving it to a new repository later would be a new decision.
- **Tests come first:**
  - a contract suite over the add-on's 30 exports;
  - golden JSON recorded from v0.8.0 on a fixture repository, which the service must reproduce byte for byte.

## Goals and non-goals

**Goals**
- **Crash isolation:** no Radicle fault can end main. A crashed service restarts with back-off.
- **Parity:**
  - the same `Embedded` calls, with `start_with_key` in place of `start`, the same Radicle home, and the same identity on a profile with a vault;
  - the same JSON bytes for every read main passes through;
  - the [deviations](#deviations) are listed.
- **The blob API:** raw, chunked and ranged bytes, with bounded memory.
- **Bounded, cancellable reads:**
  - admission in main;
  - pools and an output budget in the service;
  - streaming to handlers;
  - aborts that reach the service.
- **One owner per Radicle home,** enforced by the OS before anything touches it, for every Freedom writer.
- **Writes with an honest outcome,** and a home that is reconciled after any interruption.
- **A network policy the node honors,** failing closed: under a proxy, no direct peer socket.
- **Honest key custody:** no key at rest. The key's holders, sources and route are stated, with what sealing protects and what it doesn't.

**Non-goals**
- **Planning `rad:` in the core** (0006's model for `bzz:` and `ipfs:`). `serveRepoApi` stays in main. Moving it into `fc-dweb` is a later step, once the service exists.
- **The Radicle provider's consent model** (`window.radicle`): unchanged.
- **New Radicle features:** no patch creation and no repository creation beyond today's `importRepo`.
- **Mobile:** iOS keeps linking libradicle through UniFFI.
- **Content verification (4.5):** not here. heartwood verifies refs against signed sigrefs itself.
- **An OS sandbox.** Process separation is a crash domain and a resource boundary, not a sandbox. Confining the service with the OS is [0010](0010-service-confinement.md)'s, decided by the user (D1).

## Today

- **Loading:**
  - `radicle-embedded.js` `require`s `libradicle.node` from the app's resources or the repository.
  - It checks that the 30 exports in `RADICLE_ADDON_REQUIRED_EXPORTS` exist.
  - `fetch-radicle-addon.js` pins v0.8.0 with an in-repo digest over the release's `SHA256SUMS`.
- **Lifecycle** (`radicle-manager.js`):
  - Start is `start(radHome, 'FreedomBrowser')`, which is `Embedded::start` with `listen: []` (`napi:218`–`243`).
  - Then, in the background, `connectSeeds(15000)` and `cloneRepo(<Freedom's repo>, 120000)`.
  - Stop is `shutdown()`.
  - There is no health check and no restart.
  - Quit gives Radicle no budget of its own beyond the 20 s watchdog.
- **Threads:**
  - Every export except `cancelClone` runs on the libuv pool. `UV_THREADPOOL_SIZE` is 16.
  - Storage reads and writes hold the add-on's one `NODE` mutex for the whole call (`napi:22`, `napi:81`). Connects and clones use a cloned network handle and don't hold it.
  - heartwood runs on its own threads:
    - a reactor;
    - 8 workers;
    - a control-socket listener.
- **Reads:**
  - `serveRepoApi` serves both `rad:` and the internal `radapi:` viewer. It passes the add-on's JSON text through untouched (#514).
  - A blob is `blobAt(rid, revision, path)`. The add-on returns `{"binary": true, "name"}` with no content for a blob libgit2 flags as binary, or `{"binary": false, "name", "content"}` with `String::from_utf8_lossy` text (`napi:742`–`765`).
  - Neither handler reads Range, sets length or caching headers, takes admission, or watches the request's abort signal.
- **Import:** `importRepo` runs `rad::init`, which pushes the working copy into storage with the `git` executable (`hw/radicle/src/rad.rs:107`–`120`, `hw/radicle/src/git.rs:741`–`756`). It is the add-on's one child process.
- **Home:**
  - The Radicle home is `<appRoot>/R/<slot>` for catalog profiles (`profile-paths.js`). It is short because of the control socket's path limit.
  - It holds:
    - `config.json`;
    - `keys/radicle` and `radicle.pub`;
    - `storage/` (bare git repositories);
    - `node/` (`node.db` in WAL mode, `policies.db`, `notifications.db`, `control.sock`);
    - `cobs/cache.db`.
- **Exclusion:** heartwood takes no lock on the home. Binding the control socket is its only exclusion between nodes.
- **Key:**
  - `keys/radicle` is an unencrypted OpenSSH Ed25519 key (`cipher none`), mode `0600`.
  - It is written by the core's `nodes.write_identity` from the vault seed at `m/44'/73404'/0'/0'/0'`, or generated at random by libradicle on a profile that has none.
  - The add-on loads it into main's process.
- **Network:**
  - outbound only (`listen: []`);
  - the shipped seed book (14 DNS seeds) and heartwood's defaults;
  - no proxy or onion setting;
  - `tor-proxy.js`: the decentralized protocols "keep connecting directly".
- **Private windows** register the same handlers on the same node. Only main's log redaction differs.

## Process model

```
Electron main (profile P) ──spawn──▶ freedom-radicled serve --home <rad home> --lock-dir <locks> --network <policy> --parent-pid <pid>
     stdin  ──frames──▶
     stdout ◀──frames──
     stderr ◀──JSON log lines──
```

### Spawn and lock

- **One process per profile,** for the profile's Radicle home (`getRadicleDataDir()`, unchanged).
  - It is spawned when Radicle starts in managed mode.
  - The binary comes from `<resources>/freedom-radicled/`. `FREEDOM_RADICLED_PATH` is honored only when `!app.isPackaged`.
- **No child processes:**
  - The service is built with libradicle's `no-spawn` feature, explicitly, so serving fetches runs in process and `git gc` is skipped.
  - The import becomes a libgit2 fetch, in a one-shot import process of its own ([Writes](#writes); [0010](0010-service-confinement.md), D5).
  - The service never starts a process. So its exit ends every writer it had, and its lock, which is close-on-exec, is held by nothing else.
- **The environment** is cleared, as 0007's is. That drops:
  - `RAD_SOCKET`, `RAD_KEYGEN_SEED`, `RAD_PASSPHRASE`, `RAD_RNG_SEED`, `RAD_LOCAL_TIME`, `GIT_COMMITTER_DATE`, `SSH_AUTH_SOCK` and systemd's `LISTEN_*` variables, all of which heartwood reads;
  - everything else main has.

  `HOME` points at an empty directory the service owns. With libgit2's configuration search paths emptied ([upstream](#upstream-changes)), no global or system git configuration applies.

  The service checks it before anything else, since a process that could have threads can't safely change its environment: it refuses to start (64) with any `RAD_*`, `GIT_*`, `SSH_AUTH_SOCK`, `LISTEN_*` or `XDG_CONFIG_HOME` set, or without `HOME` as an absolute directory.
- **The network policy** is an argument, `--network`, in 0007's `direct` and `socks5` forms ([0007](0007-ipfs-service.md#spawn)); 0007's `none` is `freedom-ipfsd`'s alone. It is fixed for the process's life ([Modes](#modes)), so [0010](0010-service-confinement.md)'s confinement can apply it before `rad.hello`.
- **Handshake:** `rad.hello` within 10 s, as 0001. Its reply carries the X25519 public key the service made for this start ([The sealed release](#the-sealed-release)).
- **The lock:** `<lock-dir>/radicle-<sha256(canonical home)>.lock`, under 0001's rules, which also cover the canonical path, the stable lock directory, network filesystems and bind mounts.
  - Contention retries for 5 s, then exits 75. Other errors and network filesystems exit 74.
  - **It is taken before anything opens the home.** heartwood's own exclusion is the control-socket bind, which comes after its threads have started (`hw/radicle-node/src/runtime.rs:202`–`249`).
- **Every Freedom writer of Radicle files takes this gate:**
  - the service;
  - `hold-lock`;
  - the core, in every path of 0001's node identity protocol that touches Radicle files: `nodes.write_identity` (the [switch](#the-switch) included), its startup recovery before `core.hello`, the `recover` subcommand, and the retries after `pending_recovery` ([Identity changes](#identity-changes)).

  The `rad` CLI pointed at Freedom's home doesn't take it, and is unsupported, as is any older build sharing the home.

  **The one exception** is a development checkout without the binary (no `npm run radicled:download`): it can't run the service, so what needs the gate, the alias rewrite and profile delete among them, goes on ungated, with a warning (freedom-browser `radicled-gate.js`). Only a service run from the same checkout could share the home, and that needs the binary. A packaged build ships the binary, and its absence there fails what needs the gate. [0007](0007-ipfs-service.md#lifetime-lock) has the same exception for IPFS.
- **`freedom-radicled hold-lock --home … --lock-dir …`** holds the gate until stdin closes, as 0001's does. It is used by:
  - the alias rewrite;
  - profile delete and reset;
  - `radicle:reset`.
- **Process hardening** is 0001's, because the process holds a key:
  - Linux: `PR_SET_DUMPABLE=0`;
  - macOS: no core files, plus the hardened runtime from signing.
- **Confinement** by the OS is [0010](0010-service-confinement.md)'s, decided by the user. The service confines itself after its lock and before `rad.hello`, and `rad.hello` reports what it got.

### Start, stop and reconciliation

- **Start:**
  1. spawn;
  2. `rad.hello`;
  3. **`rad.identity`:** the node key arrives, sealed by the core, or, on a profile without a vault, the service makes a throwaway key ([Keys](#keys)). On a profile with a vault, a start while the vault is locked waits in main, before the spawn ([When the node can start](#when-the-node-can-start));
  4. **`rad.reconcile`,** a phase of its own, with its own deadline ([Reconciliation](#reconciliation)). Its reply is the boundary main can see: the home is consistent;
  5. `rad.start`, which runs `Embedded::start_with_key` with today's options, the [network policy](#network-policy) from `--network`, the [inventory mode](#inventory) main sends and the key from `rad.identity`, and returns `{ did, nid, alias, inventory }`;
  6. `RUNNING`;
  7. main runs today's background `rad.connect_seeds` and default-repository `rad.clone`.

  Until `RUNNING`, every other request gets `stopped`.
- **A failed start ends the process.**
  - libradicle can fail after heartwood's threads have started (`lr:777`). Those threads hold each other alive.
  - So the service answers with the error and then exits: `key_file_present`, `bad_sealed_key` or `no_identity` from `rad.identity`; `recovery_failed` or `deadline` from `rad.reconcile`; `start_failed` or `key_file_present` from `rad.start`. Main shows the error and doesn't restart, as a failed start is handled today. The one exception is `key_file_present`: main runs the [switch](#the-switch), then starts once more.
  - The menu's start spawns a fresh process.
- **Stop is the process's end:**
  1. main sends `rad.shutdown` and closes stdin;
  2. the service fences new work, answers waiting requests `stopped`, and calls `Embedded::shutdown`. The pools' drain and the node's stop take at most 3 s together (`SHUTDOWN_WITHIN`), inside the 5 s exit;
  3. it exits 0 when that returns, or after 5 s whatever its state (`lr:1343` joins with no timeout). A stop that doesn't prove the node stopped cleanly logs the calls still waiting on its reactor, by name ([Deadlines](#deadlines));
  4. main kills it 10 s after `rad.shutdown`.

  **The first gossip window no longer delays a stop** (freedom-core #612; solardev-xyz/heartwood#36, [upstream item 18](#upstream-changes), pinned after radicled 0.4.2).
  - **Before:** a fresh home asks each peer for a day of backlog, and receives hundreds of seeds' node announcements in its first seconds online. heartwood computed each one's proof of work on receipt, an scrypt hash of about 70 ms in release, on the reactor's thread. The reactor read a stop only once it had handled every event of its turn, and turns lasted up to 14 s. So a stop in that window, as at a quit soon after `rad.connect_seeds`, often missed its 3 s: the marker stayed, and the next start rebuilt every cache.
  - **Now:** heartwood stores 0 for a received announcement's work, which nothing reads. A stop preempts the reactor: it is read between events, frames, outbox items and commands, so the node stops once the message in hand is handled. Commands queued behind the stop are dropped, and their callers see their reply channel closed.
  - **Measured** with a release build on a fresh home, the stop sent at once after `rad.connect_seeds`: 8 of 8 stops clean, in 50–252 ms. radicled 0.4.2 had 3 of 8 clean, at 1.6–5.0 s.
  - **Tests:** `tests/gossip_burst.rs` stops the service while a loopback peer's burst is under way, each seed made slow at the gate, since a debug build hashes trivially. RELEASING.md's step 5a repeats the measurement on each release binary: only a release build shows the proof of work's cost.
- **Quit:** Radicle gets a 10 s leg in the wind-down. That equals Tor's, so the 20 s watchdog stands.
- **Parent death:**
  - stdin EOF, with `--parent-pid` and `PR_SET_PDEATHSIG` as 0001;
  - a watchdog thread exits the process 5 s after EOF;
  - on Windows, EOF or a writer failure is the guaranteed path. libuv's kill-on-close job object is only a backstop, because libuv carries on when assigning the job fails.

### Reconciliation

A kill can land between the steps of one operation:
- a first clone's temporary directory and its rename;
- a COB write's object, its ref, `rad/sigrefs` and the COB cache.

Each ref is renamed into place atomically, but the steps together aren't. So before `RUNNING`, with the lock held, the service runs an **upstream reconciliation procedure** (`Storage::reconcile`, [upstream](#upstream-changes)) as `rad.reconcile`.

**The dirty marker** (`node/dirty`) records that the home may hold a partial mutation:
- **It is set before any mutation can run.** `rad.reconcile` writes it durably (the file, then its directory, flushed) before it changes anything. It stays present for the whole run, and every mutation of the home happens while it is present: COB writes, `unseed`, the import, clones, and heartwood's own fetches.
- **It names the writers.** It holds the node IDs (public keys, so public data) of every identity that may have left a partial mutation:
  - `rad.reconcile` adds the running identity's before it changes anything. A throwaway key's isn't added: it owns no namespace and signs nothing ([Profiles without a vault](#profiles-without-a-vault)), so a check of it would find nothing, and successive throwaway starts that each reach the deadline would only grow the marker;
  - an earlier identity stays named until its namespace has been checked, whatever key later processes run with. Its vault may have been deleted or replaced since. The [switch](#the-switch) names the identity whose key file it removes in the same way;
  - once every earlier identity's namespace is checked or its repository quarantined, `rad.reconcile` rewrites the marker durably to name only the running identity (none, for a throwaway key), before it replies.
- **It is kept after anything that may be partial:** a write that ends `outcome_unknown`, or a clone or fetch that is cancelled or cut off. For `rad.clone`, that is one past its start that libradicle reports cancelled (main's cancel, its deadline or the stop flipped its token) or timed out (its budget spent: the step it let go of goes on in heartwood), one still running past the stop's drain, and one that panicked. A clone whose libradicle call returned `Ok`, or an error of libradicle's other than these two, `CloneBusy` among them, is proven: its steps were answered.
- **It is cleared only after a proven clean stop.** At `rad.shutdown`, it is removed (durably) only when all of these hold:
  - the write queue is empty, and the executing writer, if any, has returned;
  - every write that ended `outcome_unknown` this run has had its repository repaired or quarantined since ([Writes](#writes));
  - `Embedded::shutdown` has returned, so heartwood's workers have finished their fetches.

  A shutdown with a timed-out writer still running, or one that reaches the 5 s exit, leaves the marker.
- **What it selects:** with the marker present at start, the checks of the namespaces it names and the cache rebuild run. Temporary clones and ref lock files are handled on every start.

- **Temporary clones:**
  - **What is recognized:** directories directly under `storage/` named `<RID>.tmp`, which is heartwood's `TempRepository` format (`hw/radicle/src/storage/git/temp.rs`: `<rid>.<random>` with its extension replaced by `tmp`), and the legacy `<RID>.lock`, where `<RID>` parses as a repository ID.
  - **How they are removed:** after an `lstat` shows a real directory, not a symlink, with a delete that follows no symlinks.
  - Any other name with an extension is left alone and counted.
- **Ref lock files:**
  - **What is recognized:** regular files named `*.lock` under a repository's `refs/`, plus `packed-refs.lock`, `HEAD.lock` and `config.lock` at its root.
  - A lock file is an update that never committed, so its ref keeps its old value. It is removed, with no symlinks followed.
- **The namespaces the marker names,** in every repository, when the marker was present. Each one's refs are checked against its `rad/sigrefs`:
  - **The running identity's own:** if refs advanced without a matching signature (a kill between the ref and the signing), the namespace is re-signed over its current refs, with the node's key, which `rad.identity` has delivered by then. The refs were written by this node. The repository is queued for a refs announcement once the node runs.
  - **An earlier identity's,** whose key this process doesn't hold: checked the same way, and never signed. Refs that don't match its `rad/sigrefs` quarantine the repository as `namespace`, with every byte kept ([the escape](#the-escape)). Nothing recovers that key or writes a key file, and nothing signs that namespace with the running key.
  - A throwaway key owns no namespace, since it never writes ([Profiles without a vault](#profiles-without-a-vault)), so its own check finds nothing.
- **The COB cache,** when the marker was present: rebuilt from storage for every repository, in bounded, resumable batches ([Work units](#work-units)). `cobs/cache.db` is derived data.
  - **Each COB loads as heartwood's own load loads it, from the tips its remotes' verified signed refs name, within its limits, but strictly for what the store fails to read.** It fails if:
    - a commit its tips reach doesn't read from the store (I/O, a missing object, or one whose hash doesn't match);
    - a read of the store fails while its actions apply, or finds missing an object that a change's parents reach (its identity revision, a merge's commit), which git's connectivity guarantees the store holds;
    - the history is past its limits.

    Each of these is a failure within the repository, below.
  - **What heartwood's own load leaves out as the history's, the rebuild leaves out too, and it isn't a failure:**
    - a commit that isn't a change, with the parents named from it. heartwood's older patches (late 2023) name their revision's commit as a parent, with no trailer;
    - a change that doesn't parse (its signature, trailers, manifest or contents);
    - a change whose signature doesn't verify, or whose actions don't apply under the COB's rules, with its branch. An example is an action its author isn't authorized for;
    - another COB's history among the tips, which is never evaluated, since it isn't reached from the COB's root;
    - a whole COB whose root is so, or whose graph has no root (as heartwood's older patches' roots, which name a commit that isn't a change), which gets no row, as heartwood loads no object for it.

    Two examples from heartwood's own repository: issue `696fb92a`, opened in 2023 by an author who isn't a delegate, whose root change labels it, which the issue rules now refuse; and 149 of its patches.
    - **heartwood does the same** on every node that holds the history: on a fetch, the COB cache update logs the COB and removes it; `write_all` and the listings skip it. On heartwood's own repository, the rebuild stages exactly the 1,216 rows that heartwood's `write_all` writes.
    - **Why it isn't the repository's failure:** libgit2 checks every object's hash as it reads it, so a commit that loads is exactly what its author wrote. Its invalidity is the history's, not the disk's, and a peer could otherwise get a repository quarantined at every user's next dirty start by publishing one invalid change.
    - **How the error is judged:**
      - a commit that doesn't load counts as the store's failure unless the store reads it and it isn't a change, or doesn't parse as one;
      - an error of a change's actions counts as the history's only when it is one of the issue or patch rules' own, or is about an object the store holds: a path its identity revision doesn't hold as a blob, or an object of another type than the one named;
      - an object missing from the store counts as the history's only when it is the object whose read failed, and the change names it past its commit's parents: an identity revision or a merge's commit that isn't a parent, or a submodule where the revision's document should be. Another such object the change names doesn't excuse a missing object its parents reach. heartwood writes each as a parent, which git's connectivity guarantees, so an author who names one otherwise may name what was never published, and heartwood leaves the change out on every node that lacks it.

      Any other error fails the COB, so a row never lacks a change because a read failed or an object went missing.
    - **What is reported:** each COB with something left out of its own history is logged (`rad.reconcile`'s run and the online repair), with the repository, the COB, whether the whole COB is left out, how many changes, the first, and why (`signature`, `actions`, `malformed` or `root`): heartwood's `cache::LeftOut`. `rad.reconcile`'s reply counts them (`repaired.left_out`). A commit that isn't a change isn't reported, nor is another COB's history among the tips, since neither is of the COB's history.
- **Failure:**
  - Anything the procedure doesn't recognize, or can't repair, is left exactly as it is. An example is an owned ref that points at a missing object.
  - **Within one repository,** that repository is quarantined ([the escape](#the-escape)), with the step and the evidence kept. The [repository gate](#the-repository-gate) shuts it, and the node runs without it.
  - **Outside any one repository,** for example an unreadable cache database or storage directory, or a temporary clone that can't be removed, `rad.reconcile` answers `recovery_failed`. A temporary clone isn't its repository, so its failure doesn't quarantine it.
  - Either way, nothing is deleted to make the start succeed.
- **Logs:** counts, repository IDs, and COB and change IDs, never paths inside a repository. A COB's error text stays out of the logs, since it may name a ref.

#### Work units

Every potentially long step is a **unit**. Each unit has a work limit and a time limit, and a durable in-progress record (the repository, the unit's kind and its position) is written before it starts. The deadline is checked between units.

| Unit | Work limit | Time limit |
|---|---|---|
| removing one temporary clone, or one repository's ref lock files | one directory | 30 s |
| checking one named namespace against its `rad/sigrefs` | 1,024 refs; a larger namespace takes several units, each with a checkpoint. Two things stay O(n) in each unit: it reads every ref name of the namespace to find the next ones after its checkpoint, a string comparison each, and libgit2 reads `packed-refs` whole | 30 s |
| re-signing the running identity's namespace | one ref update, flushed, with libgit2's fsync option on | 30 s |
| materializing one COB into staging | one COB | 30 s |
| committing a batch | one transaction: at most 64 staged COBs and the checkpoint | 30 s |
| publication | one transaction | 30 s |

- **The cache rebuild** of a repository runs in **batches** of at most 64 COBs:
  - Each batch materializes its COBs into a staging table in `cobs/cache.db` (`rebuild_staging`) and records its checkpoint, the last COB it finished. Both go in one durable transaction, with `synchronous = FULL` during reconciliation.
  - When every COB is staged, **publication** swaps the repository's live cache rows for the staged ones in one transaction, and clears its staging.
  - So a rebuild interrupted at any point resumes from its last checkpoint, and readers never see a half-built cache.
- **The progress state,** in the same database, holds the checkpoints, each repository's finished steps, and the unit in progress. Its tables are its own (`reconcile_repository`, `reconcile_namespace`, `reconcile_unit`, `reconcile_cache`, beside `rebuild_staging`), created if absent, and the cache's schema version doesn't change. It is progress about derived data, and is lost with the cache, which only makes the next run start over.
  - An entry is written in the same transaction as the work it records. For a re-sign, it is written after the ref update has been flushed.
  - So the state never claims work that isn't durable.
  - **It is bound to its input:** each repository's checkpoints carry the repository's input version, a hash over its refs taken when its repair began. A resumed repair whose input version differs discards that repository's staging and starts it over.
    - **The repository's version** is a SHA-1 over every ref as libgit2 stores it, none skipped: its name's raw bytes, UTF-8 or not, and its object ID or, for a symbolic ref, the name it points at, unresolved. Each is length-prefixed.
    - **A namespace's version** is a fold of one hash per ref, so a unit needn't hold the namespace's refs. It is an accidental-change fingerprint, not an authentication boundary: chosen sets of refs can be made to share one. It relies on the single writer: the home's lock, the [repository gate](#the-repository-gate), and no `rad` CLI running at the same time.
    - **If that boundary ever widens,** it has to become a collision-resistant digest: capped-page canonical scans, feeding length-prefixed records to SHA-256 or BLAKE3.
    - **Re-signing moves `rad/sigrefs`,** and with it the repository's version: the repair goes on at the new version, with the steps it finished recorded again.
  - **And to the signing authority:** each namespace check's checkpoint names the namespace it checks (its node ID), that namespace's input version (a hash over its refs), and the signing authority that applies: the namespace's own identity when the running key is that identity, and otherwise none.
    - A resumed check keeps its checkpoint while all three are unchanged, whatever the running key. So successive throwaway keys, none of which can sign A's namespace, each continue A's read-only check where the last one stopped.
    - It starts that namespace over only when its input version or the authority changes: A's key arrives, or A's key goes. A retry alone never changes either.
    - A namespace is never signed with any key but its own.
  - **Online,** a repository's progress rows are deleted in its publication transaction. So a completed repair can't be reused once later mutations begin.
- **Before `RUNNING`:** once every repository is done or quarantined, the progress state is cleared in one durable transaction, before `rad.reconcile` replies. No completion record survives into a run whose new mutations could make it wrong.

#### The deadline

- `rad.reconcile` has 300 s from admission, owned by the service. Main's watchdog is at 315 s: 0001's deadline plus 15 s.
- It is checked between units: between batches, between COBs within a batch, and between namespace checks.
- **No unit starts after 240 s.** That reserves the worst case after the cutoff: one unit already running (at most 30 s) and the partial batch's commit (one unit, at most 30 s). So the reply is sent by 300 s, before main's watchdog at 315 s.
- At the cutoff, the service does all of these:
  - lets the current unit finish;
  - commits the partial batch with its checkpoint;
  - keeps the marker and the progress state;
  - answers `deadline`.
- **A cutoff is not an overrun.** `deadline` is a normal reply, and Retry continues. A unit that exceeds its own 30 s is a [unit overrun](#the-unit-watchdog): the process ends with 70, and the next attempt treats that unit as interrupted.
- Main shows "Radicle is still repairing its data" with **Retry**. A retry spawns a new process, which continues from the checkpoints, with a new throwaway key too ([the progress state](#work-units)). There is no automatic restart loop.
- **Shutdown and kill:** `rad.shutdown` stops after the current unit. A kill is safe at any point, since every unit is idempotent and is recorded only once it is durable.

#### The unit watchdog

A unit that doesn't return can't be interrupted from inside the process. So time is enforced from outside the worker.

- **The watchdog:** an independent thread holds the current unit's time limit. A unit that overruns isn't interrupted: the watchdog ends the process (exit 70, `unit_overrun`), so the worker, and every thread that could still mutate, ends with it.
- **The record survives.** The unit's in-progress record and the dirty marker stay, so the next start sees exactly which unit overran.
- **Online as at startup:**
  - An online repair that hangs ends the process within 30 s.
  - Main restarts it, which counts as a crash, and startup reconciliation retries the unit, or quarantines its repository.
  - `rad.stats` reports the unit in progress and its elapsed time, so a healthy node thread isn't mistaken for a healthy repair.
- **Quarantine waits for the worker to be gone.** A hang is quarantined only at a later start, after the process that ran the unit has ended. A unit that fails with an error has already returned. Either way, no quarantine is acknowledged, and no write resumes, while an old worker could still mutate.
- **The interruption allowance:** the writer is held by at most one unit at a time, so for at most 30 s by the watchdog. Writes to other repositories run between units, and wait at most 30 s behind an online repair, within their 60 s deadline.

#### The escape

A unit that can't finish is not retried forever.

- **After one interrupted attempt,** the next attempt reruns the unit in its smallest form: a batch one COB at a time, and a namespace check in single refs. It does so for the work the unit held in its usual form, 64 COBs or 1,024 refs, then goes back to the usual form. It records each piece durably before starting it.
  - The unit the last process ended during is read when the progress state opens, and its record is kept until that unit runs again, whatever units run before it. So a later process still counts it.
- **A poison unit:** a unit that was in progress when two processes ended quarantines its repository, with the unit's kind and position. A unit that fails with an error quarantines it at once.
- **So every retry makes progress or reaches a diagnosis:** it advances a checkpoint, or it quarantines a repository.
- **Two kinds of quarantine:**
  - **`cache`:** a COB or the cache can't be rebuilt: the store fails to read a commit or a read fails, an object a change's parents reach is missing, or a history is past its limits, as [Reconciliation](#reconciliation) says. What heartwood's own load leaves out as the history's is left out instead, and quarantines nothing. The repository's git data and the node's namespace are intact.
  - **`namespace`:** a namespace the marker names doesn't verify and can't be re-signed: for example an owned ref that points at a missing object, or an earlier identity's refs that its `rad/sigrefs` doesn't sign.
- **The record:** a quarantine is recorded durably, in a `quarantine` table that outlives the run, before anything else resumes. The table is in a database of its own, `node/reconcile.db`, in WAL mode with `synchronous = FULL` and its own migrations. It isn't in `cobs/cache.db`, which is derived data that may be deleted, nor in the node's database, whose schema stays heartwood's. It is written:
  - at a start, before `rad.reconcile` replies;
  - online, before the writer takes its next task.

  It stays on disk, untouched beyond its staging, and the [repository gate](#the-repository-gate) shuts it.
- **Unseed doesn't clear it:**
  - Unseeding changes the seeding policy, not the record. While `storage/<rid>` exists, the record stays and the gate stays shut. A later seed or clone of the same repository is refused with `quarantined`.
  - **Remove** (`rad.remove_repo`) is the only way out, and only for a quarantined repository.
    - **Each record has its own `qid`,** a random 128-bit ID created with the record: 16 bytes from the operating system's cryptographic generator, never from a generator the process seeds. A new `qid` that another record holds is refused, and nothing is recorded. Every quarantine entry carries it, and main passes back the `qid` of the entry the user saw in the warning.
    - **The precondition:** when the writer starts the removal, it checks under the repository gate that the record for `rid` exists and has that `qid`. If the record is missing or has another `qid`, nothing is deleted, and the answer is `not_quarantined`. A delayed or duplicate removal can therefore never act on a repository that was cloned again after an earlier removal.
    - It then does these in order, durably, with the gate shut throughout:
      1. stops seeding it, whatever the default (heartwood's `Config::stop_seeding`): under the `block` default its policy goes, and under a permissive one it is blocked, so that the default doesn't seed it again once its record is cleared;
      2. deletes `storage/<rid>`, following no symlinks (a link or a Windows junction in its place is removed itself), then flushes the storage directory, so that the deletion is on disk before the record goes. A flush that fails keeps the record;
      3. deletes the repository's cache rows;
      4. clears the record.
    - **Partial failure or cancel:** the record, and its `qid`, stay until step 4. A retry with the same `qid` repeats the steps, each of which is idempotent.

    Main warns first that this deletes the local copy, including the user's own issues and comments in it that haven't been shared.
- **The diagnosis isn't retryable:** the repository stays quarantined until it is removed, or until a later service version clears the record.
- **Main's view:**
  - `rad.reconcile` reports the first 16 quarantined repositories, and `rad.quarantine_list` pages through all of them ([Methods](#methods)).
  - Main shows "Radicle couldn't repair <name>", with the kind, the step and **Remove**.

#### The repository gate

heartwood fetches, updates the COB cache, announces and serves on its own. So repair and quarantine are enforced inside the node, not only at the service's methods.

- **The gate** is an upstream hook ([heartwood item 14](#upstream-changes)), held by the service and consulted by heartwood for:
  - every fetch, explicit or automatic: clones, syncs, gossip-driven fetches, and the retries of seeded repositories that are missing;
  - every COB cache update;
  - refs and inventory announcements;
  - serving the repository to peers.
- **Its states, per repository:**

| State | Fetch and cache update | Announcements | Serving | COB reads | File reads and `repo_info` | Writes |
|---|---|---|---|---|---|---|
| open | yes | yes | yes | yes | yes | yes |
| repairing | deferred until publication | deferred until publication | yes | `stopped` (503) | yes | wait behind the repair |
| quarantined, `cache` | refused | refs and inventory as before | yes | `quarantined` (503) | yes; counts may lag | refused |
| quarantined, `namespace` | refused | the repository is left out | refused | `quarantined` (503) | `quarantined` (503) | refused |

- **The whole repair is fenced:** from the start of a repository's repair until its publication, every mutator of that repository waits, heartwood's included. Its staging input can't change underneath it.
- **Catching up:** fetches deferred during a repair run after publication, through the normal path, which updates the cache. A peer's update that arrives mid-repair is therefore applied after the repaired cache, never overwritten by it.
- **Other repositories** stay open throughout.

**Reads of unreconciled state:**
- Nothing is read before `RUNNING`.
- During a run, an uncertain write's repository is repaired before its COBs are read again ([Writes](#writes)).
- A read is never proof that an uncertain write is absent.

**After reconciliation:**
- a COB write that was cut off is either absent, because its ref was never committed, or present, with its ref signed and cached. Otherwise its repository is quarantined;
- an unreferenced object may remain, which is harmless.

### Crashes and restarts

0007's rules (0001's back-off) and generations, with these differences:

- **The node's own threads:**
  - heartwood's reactor and worker panics are caught by nothing, and `Handle::is_running()` always returns true (`hw/radicle-node/src/runtime/handle.rs:162`).
  - The service watches the node thread itself: an upstream change exposes it ([below](#upstream-changes)).
  - When the node thread has ended, the service answers what is in flight and exits 70 (`node_down`). That is a crash, and main restarts it.
- **Panics on the service's own threads:**
  - A startup panic hook replaces Rust's default. It writes one fixed JSON line to stderr, `{"panic": "<thread kind>"}`, never the payload, and suppresses the backtrace.
  - On a request thread, inside the request's `catch_unwind`, the panic becomes that request's `internal` error (`outcome_unknown` for a write that has started), and the service then checks the node thread.
  - On any other thread, the hook ends the process with 70.

  So no panic payload, which can contain a path or a RID, reaches a log.
- **A restart is a new generation.**
  - The node and its stored seeding policies are re-read from the home, after reconciliation. The network policy isn't stored there: it comes only from main, at spawn (`--network`), before `rad.hello`. Its key arrives again through `rad.identity`: sealed anew, so on a profile with a vault a restart waits for an unlock ([When the node can start](#when-the-node-can-start)), or a new throwaway key.
  - Requests captured by main before the restart fail with the old generation, as 0007's do.
  - There is no in-process restart, so instance epochs aren't needed.
  - There are no partition instances either, so 0007's lease and per-partition readiness don't apply: readiness is the node's ([Main's side](#mains-side)).

## The protocol

### Frames and streams

0007's frame layer, envelope and stream frames, unchanged:
- `0x02` data, `0x03` end, `0x04` abort and `0x05` credit;
- the stream ID is the request ID;
- a 128 KiB window per stream;
- data frames of at most 64 KiB.

The rules this design relies on, as 0007 specifies them:
- **Per-stream order:**
  - the head, then data, then one terminal;
  - `end` is written only after the stream's last data frame;
  - `abort` purges the stream's unwritten data, and nothing of the stream follows it.
- **Every head says whether a body follows,** in `body`, as 0007's heads do: a head that says `body: false` opens no stream. Main's service client, shared with freedom-ipfsd, opens a stream only for `body: true`, so data behind a head without it would be a protocol fault.
- **Cancel against an unwritten head:** the head is dropped and `cancelled` is the only reply.
- **Credit:** checked accounting on both sides. Data beyond the window, or credit beyond what was sent, is a protocol error. Late credit for an ended stream is ignored, which needs no table because request IDs strictly increase.
- **Allocation:**
  - main keeps each stream in **one 128 KiB ring**, so its backing storage equals the window;
  - a pull copies out into a chunk the consumer owns;
  - the decoder holds at most one partial frame (≤ 1 MiB);
  - a cancelled stream keeps only a retirement record until its terminal frame.
- **Progress under backpressure:**
  - the service's reader never waits on the writer: credit, cancel and shutdown are applied as they are read;
  - main keeps decoding while its own writes wait.

### Methods

| Method | Params | Result | Pool and deadline |
|---|---|---|---|
| `rad.hello` | `protocol`, `shell_version`, `frames` | `protocol`, `service_version`, `libradicle` build info, `recipient` (the service's X25519 public key for this start, base64), `network` (the process's policy), `confinement` ([0010](0010-service-confinement.md)) | 10 s after spawn |
| `rad.identity` | `sealed: { enc, ciphertext }` from the core's `nodes.seal_radicle_key`, or `ephemeral: true` on a profile without a vault | `{ did, nid, ephemeral }` | inline; within 30 s of `rad.hello`'s reply; once per process; on failure, the process exits ([Keys](#the-sealed-release)) |
| `rad.reconcile` | none | `{ was_dirty, repaired, quarantined: { count, first } }`: counts per step (`repaired.left_out` counts the COBs the cache rebuild left out, whole or in part, as heartwood's own load does), and up to 16 quarantine entries | 300 s ([the bound](#reconciliation)); on failure or deadline, the process exits |
| `rad.quarantine_list` | `page` | `{ entries, next_page }`: up to 64 entries `{ rid, qid, kind, step, unit, since }` per page | read pool; 60 s |
| `rad.remove_repo` | `rid`, `qid` | `{ removed }`, or `not_quarantined` when no record with that `qid` exists ([the escape](#the-escape)) | write queue; 60 s |
| `rad.start` | `alias`, `inventory` (`"announce"` or `"none"`; absent is `"announce"`) | `did`, `nid`, `alias`, `inventory` (the mode the node was started with); the node runs as the key from `rad.identity` | 30 s; on failure, the process exits |
| `rad.stats` | none | `node`, `node_alive`, `connected_peers`, the repair unit in progress and its elapsed time, `quarantined_count`, pool and budget use, and the network's NAT64 state ([below](#stats)) | inline: answered at once on the reader, in every phase from the handshake on, never waiting |
| `rad.shutdown` | none | none: the process exits | main kills after 10 s |
| `rad.read` | `op`, `args` | head `{ content_type: "application/json", bytes, body: true }`, then the JSON as a body stream | read pool; 60 s to the head |
| `rad.blob` | `rid`, `revision`, `path`, `range?`, `head_only?` | head `{ oid, size, binary?, range, body }`, then the bytes when `body` is true | read pool; 60 s to the head |
| `rad.connect_seeds` | `timeout_ms` | today's report: the text libradicle's `json::seed_report` writes, byte for byte | network pool; `timeout_ms` + 30 s |
| `rad.clone` | `rid`, `timeout_ms`, `progress` (a boolean; absent or null is `false`) | `{ ok }` or `{ cancelled }`; with `progress`, `rad.progress` events | network pool; `timeout_ms` + 30 s |
| `rad.unseed` | `rid` | `{ unseeded }` | write queue; 60 s |
| `rad.write` | `op` (`create_issue`, `comment_issue`, `edit_issue_state`, `comment_patch`), `args` | today's JSON | write queue; 60 s |
| `rad.import_repo` | `path`, `name`, `description`, `default_branch` | `{ rid }`: the text libradicle's `json::rid` writes, as the add-on's `importRepo` returns it | the import process only, once `rad.reconcile` has succeeded ([Writes](#writes)); 300 s from admission |

- <a id="inventory"></a>**`rad.start`'s `inventory`** is the user's "Don't announce what I seed" setting ([Seeding and serving](#seeding-and-serving)), which main reads before each start:
  - `"announce"`, the default, and what an absent `inventory` means, is Radicle's model: the node's signed inventory lists the repositories it seeds;
  - `"none"` is the setting on: heartwood's `InventoryMode::None` ([upstream](#upstream-changes), heartwood item 17), with no relay (libradicle item 9c);
  - any other value, `null` included, is `invalid_argument`, as any param `rad.start` doesn't take is, and the process exits;
  - the service passes the mode to libradicle at every start, so `config.json`'s `node.inventory` never decides it. A change takes a restart: main stops the service and starts it again with the new value;
  - the reply's `inventory` echoes the mode the node was started with, `"announce"` or `"none"`.
- **`rad.write`'s `args`** are today's arguments, by name, and each result is today's:
  - `create_issue`: `{ rid, title, description, labels }`, giving `{ id }`;
  - `comment_issue`: `{ rid, issue_id, body, reply_to }`, with `reply_to` optional or null, giving `{ id }`;
  - `edit_issue_state`: `{ rid, issue_id, state }`, with `state` one of `open`, `closed` and `solved`, giving `{ id, state }`;
  - `comment_patch`: `{ rid, revision_id, body }`, giving `{ id }`.

  The service checks what libradicle would refuse of them (the RID, a COB ID, a title, a label, the state) before the write starts, so each of those is `invalid_argument`, never `outcome_unknown` ([Writes](#writes)).
- <a id="stats"></a>**`rad.stats`'s result** is what the service holds in memory, each part behind a lock held only briefly. Nothing in it takes the node's lock, asks heartwood or reads the disk, so a full read pool, a repair on the writer or a busy reactor never delays it:
  - `node`, the node's phase: `waiting` before `rad.start`, `starting`, `running`, `down` once its thread ended while it should run (the process is ending), and `stopped` once the start failed or the connection ended;
  - `node_alive`: `running`, and its thread still runs, as `Embedded::node_alive` says. The node's lock is only tried: while work holds it exclusively, the node's watch, which asks once a second, hasn't found it down;
  - `connected_peers`: the node's connected sessions, as the node's watch last counted them. heartwood answers its sessions only through its reactor, so the watch asks `Embedded::connected_peers` once a second, holding the node shared outside the phase's lock, and the stop waits for a count under way, within its time, before it asks the node to stop. Null until the first count, after a count that failed, and whenever the node isn't `running`;
  - `unit`: the repair unit in progress, reconciliation's or the online repair's, `{ kind, elapsed_ms, limit_ms }`, or null ([the unit watchdog](#the-unit-watchdog));
  - `quarantined_count`: the repositories the quarantine record holds, from `rad.reconcile`'s report, then counted again from the record wherever the service changes it: after an online repair quarantines a repository, and after `rad.remove_repo`'s removal. Null before `rad.reconcile` has counted them, and after a count that failed;
  - `pools`: each pool's requests `running` and `queued`, its `threads` and its `queue`'s places, and the write queue's online `repairs` queued;
  - `budget.output`: the output budget's bytes reserved (`used`) and its total (`limit`);
  - `network`: the process's `mode`, and `nat64`: in `direct` mode, while the node runs, discovery's `state`, its `prefixes` and the names of why its last round's resolvers failed, as freedom-ipfsd reports them; otherwise null.

  Every list is cut, the prefixes to the 16 a state holds and the failures to the first 16, whatever the OS lists. They are cut as discovery's state is read, under its own locks and after the node's phase lock is let go of, so neither the work nor the copy grows with the OS's list; the result is at most 4 KiB, one frame. It reserves nothing from the output budget: it reports it, and must answer while the budget is full. Params are none, null or `{}`; anything else is `invalid_argument`, and the process goes on. `vectors/radicle-stats.json` pins the result for each state of the service (the design's cases, `source: design`), and ties `connected_peers` to the count main shows today.
- **`rad.read`'s `op`** is one of the ops below, in three classes. Each body is JSON, and its class says whose bytes it reproduces ([Parity](#parity)).
  - **Pass-through:** the exact JSON text the v0.8.0 add-on returns for that export, with today's arguments:
    - `repo_info`, `tree`, `tree_at`, `blob`, `blob_at`;
    - `commits`, `commit`, `issues`, `patches`;
    - `list_repos`, `list_seeded_repos`;
    - `seeders`, `identity`, `status`.
  - **Main's serialization:** the bytes main's `JSON.stringify` writes today for the parsed add-on result: `issue`, `patch`, `remotes` and `repo_stats`.
  - **Composed:** new ops, each reproducing what main composes today:

| Op | Params | Result | Notes |
|---|---|---|---|
| `readme_at` | `rid`, `revision` | the README blob's JSON with `"path"` spliced in, as `readmeAtRaw` builds it from `tree_at` and `blob_at` | `not_found` ("no readme") when there is none |
| `repo_meta` | `rid` | `buildRepoMeta`'s object | a `seeders` failure gives `seeding: 0`, logged without the RID; a node whose reactor doesn't answer in time, or has too many calls waiting, gives `deadline` ([the node's reactor](#deadlines)) |
| `repos_meta` | none | an array of `repo_meta`, one per `list_repos` entry, in its order | any failure fails the whole listing (500), as today |
| `issues_page`, `patches_page` | `rid`; `status`, `page` and `per_page` as the raw query strings, or null | the page main's `paginate` returns: filtered by `state.status`; `page` from `Number.parseInt`, at least 0; `per_page` clamped to 1–100, with 30 by default | JavaScript's `parseInt` rules, pinned by vectors |
| `node_info` | none | `{ connected_peers, repos_total, repos_error }`, where `repos_total` is null and `repos_error` holds the message when enumeration fails | a `status` failure fails the call; collected, at most 64 KiB |

- **The args** are the add-on's, by name, in snake case: `issue { rid, issue_id }`, `patch { rid, patch_id }`, `remotes { rid }`, `repo_stats { rid, revision }`. A COB ID is 6 to 40 lowercase hex digits, as libradicle checks it, and one that isn't is `invalid_argument` with libradicle's text. A page's `status`, `page` and `per_page` are strings or null; an absent one is null.
- **How the service composes:** each op reads the add-on's results as libradicle's serializers write them, then composes them as main's code does, on the text itself: `JSON.parse` then `JSON.stringify` drop whitespace, write numbers as JavaScript does (an integer past 2^53, such as a COB timestamp its author chose, loses its low digits), keep a repeated key's first place and last value, and move an object's array-index keys (a branch named `1`, in a remote's heads) first, in increasing order. `vectors/radicle-reads.json`, recorded from main's handlers at the reference over a scripted add-on, pins every op.
  - `repos_meta` reads each listed repository's `repo_info` and `seeders` again, in the listing's order, as main does; its first failure, in that order, fails the listing. It lists a repository quarantined for its namespace, as the listings do, though `repo_meta` of it is refused.
  - `node_info`'s `repos_total` and `repos_error` are both always there, one of them null. A listing past its bound is a failure of the listing, with libradicle's message, as main reads it today, where that can't name a filesystem path ([Errors](#errors)).
- **The repair fence:** the COB ops (`issues`, `issue`, `patches`, `patch`, `issues_page`, `patches_page`) answer `stopped` (503) for a repository under repair, and `quarantined` (503) for a quarantined one ([Reconciliation](#reconciliation)).
  - They answer `stopped` too while a COB write to the repository is past its mutation start and not yet proven, whether or not it has been answered, and from its return until its online repair is over ([Writes](#writes)): until then what it left may be partial. This includes a write that then succeeds, so a COB read that races a write may get a 503.
  - The fence is looked at once, before the read's build. A read already building when a write starts, or a repair closes its repository, finishes on what it read, as a read just before them would have: the gate has no read pass, and a repair publishes the cache at its end.
- **Why reads stream:** the 1 MiB JSON frame (0001) is smaller than many results, such as a commit's diff or a large text blob. Streaming also lets main pass a result to a handler without holding it ([JSON results](#json-results)).
- **`timeout_ms`** is the add-on's `u32`, as its `connectSeeds` and `cloneRepo` take it: an integer from 0 to 4,294,967,295, else `invalid_argument`. So a network deadline is at most about 49.7 days and 30 s from admission.
- **`rad.clone`'s refusals before its start** are definitive, in this order: the pool's (`stopped`, `busy`); params that don't parse (`invalid_argument`; a RID with the add-on's text, `invalid RID "…": …`); the node not running (`stopped`); a repository its gate doesn't hold open (`quarantined` with `data.kind` and `data.step`, or `stopped` while it is repaired); main's cancel, the deadline or the stop, or less than 50 ms of its deadline left at its start (`deadline`; [Deadlines](#deadlines)). libradicle's `Gated`, from the same check inside its seed, is answered the same way. Its `CloneBusy` is `busy` with libradicle's text, as the pool's own refusal is: the clone's step wasn't sent, as `CLONE_WAIT_LIMIT` of the clones' calls wait on the node ([the node's reactor](#deadlines)), and each step before it was answered. Any other libradicle error is `not_found` or `failed` with libradicle's text, as for reads (`no seeds found for …`, `fetching … failed: …`, `fetching … timed out`).
- **`rad.progress`** events carry `{ id, event }`, where `event` is today's progress JSON string ([Progress](#progress)).
- **Cancel:**
  - The envelope's `cancel` on a `rad.clone` flips its `CancelToken`, which replaces `cancelClone(rid)`. Main maps the RID to the request.
  - libradicle checks the token between its steps, in its handshake backoff, and every 50 ms (`CANCEL_SLICE`) while a step waits on the node (solardev-xyz/libradicle#50), so a cancel is noticed within 50 ms while any step waits. The reply comes when the clone actually stops. The step it lets go of goes on in heartwood, which can't withdraw a command: a fetch, queued or running, until it ends. Until #50 the token was checked only between candidates, and an in-flight fetch finished first (`lr:449`).
  - **The clone's start:** just before libradicle's call, the clone claims its request's commit point, as a write's start does, in one decision with the stop, the deadline and main's cancel. A cancel before it is the connection's `cancelled`, and nothing starts. From it on, main's cancel queues nothing at the connection: it flips the token alone, and the clone answers `{ cancelled }` once libradicle returns cancelled, its `cancelled` event first. The deadline answers `deadline` and the stop `stopped`, never `outcome_unknown`, and the clone keeps its slot until libradicle returns.
  - **`rad.connect_seeds`** takes no token in libradicle: main's cancel is `cancelled` at once, and its work keeps its slot until libradicle returns. Its dials end within its own `timeout_ms`, but libradicle first asks the node's reactor for its sessions with no bound, so a reactor that never answers holds that slot for good ([the node's reactor](#deadlines)).
  - Cancelling a queued read removes it before it starts. Cancelling a running read stops its stream at once, and its walk at the next check ([upstream](#upstream-changes)).
  - For writes, see [Writes](#writes).

### Deadlines

- **Reads (`rad.read`, `rad.blob`):**
  - **To the head:** the 60 s deadline runs from admission, and includes the queue and any wait for an output reservation. It ends when the head is written.
  - A read still queued at its deadline is removed before work starts, and answered `deadline`. A running read past it is cancelled, and answered `deadline` if its head hasn't been written.
  - **After the head there is no service deadline.** A stalled or paused body is main's to judge: 0006's pull-driven idle timer cancels a body that leaves a pull unanswered for 60 s. A paused reader is never timed out, except a `rad:` page's: main cancels its body once it has gone 60 s without a pull, since a paused body keeps its read thread ([Main's side](#mains-side); the 2026-12-13 [amendment](#amendments)). The service ends a stream early only with `abort`: `cancelled`, `stopped` or `internal`. Its caps are checked before the head (a JSON read's JSON is complete before it, and a blob's size comes from its header), so `too_large` is always a reply, never an abort.
- **Network operations:** `timeout_ms` + 30 s, from admission. A network operation past it gets `deadline`, but keeps its slot until libradicle returns, and its token is flipped. A clone's progress stops with that answer.
  - **A clone's budget ends with its deadline.** libradicle's budget (`FetchPolicy::from_timeout`) starts with its call, after the pool's queue. So the service passes the shorter of `timeout_ms` and what is left of the deadline at the clone's start: a clone queued more than 30 s no longer runs on past its `deadline`, up to its queue time longer. With less than 50 ms left (libradicle's `CANCEL_SLICE`), the clone answers `deadline` and doesn't start.
  - **Main's `timeout_ms` for a clone** (freedom-browser #1450, for #1448):
    - **15 minutes** for a seed or a sync the user starts, a private window's seed included;
    - **120 s** for the background clone of Freedom's repository, as [Today](#today) has it.

    libradicle uses the bound as the clone's overall budget and as each peer attempt's timeout (`FetchPolicy::from_timeout`). One seed's fetch of a repository of heartwood's size takes about 5 minutes, and heartwood's worker fetch can't be cancelled, so a shorter bound only reported a failure while the fetch went on and landed.

    **The cost:** a peer that connects and then stalls can hold a seed for the whole bound, and its pool thread with it. 8 such clones fill the network pool ([Pools and budgets](#pools-and-budgets)) for as long.
    - **Up to radicled 0.4.2,** libradicle checks the overall budget only before each attempt and hands the attempt the whole per-peer timeout. So an attempt started just before the overall deadline can run another 15 minutes. heartwood's handle also waits for a fetch's answer with no bound, and heartwood can queue a fetch behind another from the same peer, or attach it to one already running, without counting the time queued. The service answers `deadline` at 15 minutes 30 s, but the clone keeps its slot until libradicle returns: nearly 30 minutes, or longer behind another peer's fetch.
    - **solardev-xyz/libradicle#50,** pinned after radicled 0.4.2, bounds every wait in the clone path by what is left of the budget, at heartwood's boundary. So a clone holds its slot for at most its `timeout_ms`, cut to its deadline as above: a waiting step checks its token every 50 ms (`CANCEL_SLICE`), never waits past the budget, and lets go at it. Past it, it answers `fetching … timed out`, and the run is uncertain ([Reconciliation](#reconciliation)). What outlives it is heartwood's own fetch, which can't be cancelled: it ends with heartwood's timeout for it, at most what was left of the budget when it was sent, counted from when it starts, or behind the fetch it was queued after. The threads waiting on those fetches are capped at 16 (`CLONE_WAIT_LIMIT`), apart from the other calls' 8, past which a clone answers `busy` at once ([the node's reactor](#deadlines)).
- **Writes:** 60 s, and 300 s for the import in its own process, with the outcome rules in [Writes](#writes).
- **The node's reactor** (#340, #363): heartwood answers the node's sessions, a repository's seeders, an announcement of refs and an unseed only through its reactor. Every call that waits on it waits at most its request's deadline left, then lets go of the node:
  - `status` and `node_info` (sessions), and `seeders`, `repo_meta` and `repos_meta` (seeders): a read, which answers `deadline`;
  - `rad.unseed`, and `rad.remove_repo`'s first step, the node's unseed: `outcome_unknown`, as it was sent. A removal cut off there keeps its record, and a retry with the same `qid` completes it;
  - `rad.write`'s announcement, after its COB change is committed: `outcome_unknown`, never `deadline`, its repository repaired online as any COB write's unknown outcome.
  - **Still unbounded:** `rad.connect_seeds`' first call, libradicle's `sessions` before its dials. It waits on the reactor with no bound, so a reactor that never answers holds a network thread for good. (The import seeds with no node: `Import::run` writes the policy itself under the home's node lock, and the import process's own 300 s bound ([Bounds](#bounds)) applies.)

  - `rad.clone`'s steps (solardev-xyz/libradicle#50): its seed (`seed`), `seeds_for`, `sessions` and each fetch (`fetch`), each within what is left of the clone's budget, on a thread of its own. Past the budget the clone answers `failed`, timed out, whichever step it was at, and the run is uncertain: the step goes on in heartwood, a seed may still write its policy and a fetch may still change storage. A clone holds no node lock while it waits.

  While as many calls wait as libradicle allows (`NODE_WAIT_LIMIT`, 8), a call isn't sent. A read, `rad.unseed` or a removal then answers `deadline` at once, which for the last two is definitive. A COB write still answers `outcome_unknown`, its change committed and unannounced. The clones' steps have a cap of their own, `CLONE_WAIT_LIMIT` (16, twice the network pool's threads), so they never take the other calls' places: past it a clone's step isn't sent, and the clone answers `busy` at once, proven. A clone's step past its budget still counts, until heartwood answers it.

  The node's watch skips its look at the peers while a call other than a clone's waits past its bound: a clone's fetch past its budget is answered only once heartwood's fetch ends, which says nothing of the reactor. The stop's log names the calls left waiting, each with `call`, `waited_ms`, `overdue` (its caller stopped waiting, at its bound or a clone's cancel) and `clone` (a clone's step). A clone's `fetch` listed is one heartwood still holds, so storage may still change.
- **Main's watchdogs** are each deadline + 15 s, as 0001.

### Errors

| Code | When | Main |
|---|---|---|
| `invalid_argument` | a RID, revision (40 hex), COB ID (6–40 hex), op or range that doesn't parse; a path of more than 4096 components (deviation `path-depth`) | 400, today's texts |
| `not_found` | libradicle's not-found errors: the ones today's message test (`/not found\|does not exist\|NotFound/i`) matches; `message` as for `failed`, and `repository not found` for a repository the node doesn't have | 404 with `{"error": message}` |
| `failed` | any other libradicle error before a write has started; `message` is its `Display` text, as today, where that can't name a filesystem path, and otherwise a fixed text (deviation `pathless-errors`, below) | 500 with `{"error": message}` |
| `too_large` | a blob over 64 MiB, or a read whose JSON or materialized data passes its cap; a read of a repository whose identity document is over 64 KiB, before the document is parsed, with the fixed text `the repository's identity document is over 64 KiB` (deviation `identity-cap`) | 413 (new) |
| `range_not_satisfiable` | `range` outside the blob; `data.size` | 416 with `Content-Range: bytes */size` |
| `busy` | a pool's queue is full; a clone's step past libradicle's `CLONE_WAIT_LIMIT`, not sent | 503 |
| `deadline` | past the deadline, before a head or before a write starts; a clone with less than 50 ms of it left at its start | 504 for reads; the provider's existing errors otherwise |
| `cancelled` | main's cancel, before a write or a clone starts | the request is already gone |
| `outcome_unknown` | any write that has started and isn't proven ([Writes](#writes)) | provider error -32603 with new text |
| `stopped` | not yet `RUNNING`, shutting down, or a repository under online repair (COB ops, a clone) | 503 |
| `quarantined` | on a quarantined repository: COB ops; for `namespace`, every read; a write, seed, clone or sync; `data.kind`, `data.step` | 503 with `{"error": message}`; the provider's existing errors for writes |
| `not_quarantined` | `rad.remove_repo`: no record of `rid` has that `qid`, so nothing was removed ([the escape](#the-escape)) | the entry main showed is gone or was replaced: main lists the quarantine again |
| `internal` | a panic on a read's thread | 500 |
| `recovery_failed`; `deadline` | `rad.reconcile`: a failure outside any one repository, or the deadline; `message` names the step | the manager's error state; for `deadline`, "Radicle is still repairing its data" with Retry |
| `key_file_present` | `rad.identity` or `rad.start`: something exists at `keys/radicle` ([The switch](#the-switch)) | main runs the switch and starts again, once; then the manager's error state |
| `bad_sealed_key` | `rad.identity`: the ciphertext doesn't open with this process's key, or doesn't hold 32 bytes | the manager's error state |
| `no_identity` | `rad.reconcile` or `rad.start` before `rad.identity` succeeded | the manager's error state |
| `start_failed` | `rad.start`; `message` is libradicle's | the manager's error state, with that message |
| `needs_vault` | a COB write or `rad.import_repo` on a node with a throwaway key ([Profiles without a vault](#profiles-without-a-vault)) | refused in main before anything is sent; the provider's existing errors |
| `unsupported_layout` | `rad.import_repo`: the working copy's roots can't be granted: one is, contains, or lies inside a protected root, or there are more roots or depth than the bound ([0010](0010-service-confinement.md), D5) | the import's error, with its message; nothing was imported |

**No read's error names a filesystem path** (deviation `pathless-errors`). Main sends a read's `message` on to pages, and libradicle's text for a repository the node doesn't have names its storage path under the profile, `failed to resolve path '<home>/storage/<rid>' …`. So `rad.read` and `rad.blob`, and `node_info`'s `repos_error`, keep libradicle's text only where it can't name one:
- libradicle's own errors whose texts hold only what the request named (a path in the tree, a revision, a COB ID, a RID) or a bound: `NotABlob`, `NotATree`, `InvalidCobId`, `InvalidRevision`, `TooLarge`, `TooDeep` and the like;
- libgit2's errors of the classes that never wrap the OS's or name a file: a tree's (a path in it), an object's (its ID), and the object database's not-found (the ID);
- any other text with no path separator in it, `/` or `\`.

Every other text can name one: libgit2's `Os`, `Filesystem`, `Repository`, `Config`, `Index`, `Reference`, its object database past a not-found, and the rest; heartwood's storage, identity, COB, cache and node errors, SQLite's, and libradicle's `NodeThread`, which wrap them. A repository that isn't in storage (libgit2's `NotFound` from its open, of class `Os` or `Repository`) is `not_found` with `repository not found`, the text main's public route gives it; any other is `not_found` with `not found`, or `failed` with `the read failed`. The code is today's message test on libradicle's text, so main's 404 and 500 are what they are today. Main logs the same fixed texts.

Exit codes:
- 0001's: 64, 74, 75 and 76;
- 70 for `node_down`, a panic outside a request, or, in the import process, `rad.import_repo` past its 300 s (`import_deadline`);
- 71 for `out_of_memory`: a native library's out-of-memory error under the memory cap ([0010](0010-service-confinement.md#the-memory-cap)): libgit2's or SQLite's failed allocation, through libradicle's hooks, or an out-of-memory error that reaches the service ([Pools and budgets](#pools-and-budgets)). It is never a request's error. It is a crash, and main restarts the service; in the import process, once the import has started, main makes it `outcome_unknown`;
- 0 after a start step the service answered with an error (`rad.identity`, `rad.reconcile`, `rad.start`): main has read the error, and doesn't restart;
- 77 for `confinement` ([0010](0010-service-confinement.md)), before `rad.hello`. As in 0007, it is an error, not a crash: main doesn't restart it. It is also the exit, before anything else runs, when libradicle's `process_init` fails, in the service, the import process and `hold-lock`. Without it, out of memory in libgit2 or SQLite would come back as a request's error, which the memory cap's fail-stop forbids, and git configuration outside a repository would apply. Its causes are the binary's own (a libgit2 other than 1.9.8 linked, SQLite used before it, an option libgit2 refuses), so every start would fail alike: it is refused as confinement's own policy is, not restarted as a crash. Until #41 the search paths' failure alone exited 70.

### Progress

- **What libradicle emits:** clone progress, from its clone loop on a network-pool thread (`lr:454`). The reactor is never involved.
- **The service's callback never blocks.** It writes into a bounded per-clone queue and returns. One thread of the service writes every clone's queue to the connection, oldest event first, one at a time, each clone in turn; the connection holds at most one event waiting for its writer (`max_events` 1), so what a clone hasn't had written waits in its own queue, under its bounds.
- **The queue,** per clone:
  - **`resolving`, `connecting` and `fetching`:** only the latest unwritten one is kept.
  - **`peer-failed`:** up to 8 unwritten events are kept as they are. A failure past them, while 8 wait, starts one summary event, `{"phase":"peer-failed","summary":{"count":N,"reasons":[…]}}`, holding the count and the 4 most recent reasons. Every failure while the summary waits folds into it. Once it is written, a later failure is kept as it is again, while fewer than 8 wait.
  - **The terminal event** (`done`, `failed` or `cancelled`) has a reserved slot and is never dropped. It is written after everything queued before it.
  - **Order:** the others are written in the order they were last queued. A phase event that replaces the latest, and a summary a failure folds into, take their place as of then.
  - **Size:** every event is measured as encoded JSON, envelope fields and escaping included, and must be at most 4 KiB: the whole envelope the connection writes for it, `{"type":"event","event":"rad.progress","data":{"id":…,"event":"…"}}`, without the frame's header.
    - An event that would be larger is cut down before it is queued. First the summary's oldest reasons are dropped, while more than one is left. Then the one reason left, or a single event's reason, is cut to its longest prefix at a UTF-8 character boundary that, ending with `…`, lets the whole encoded event fit.
    - The phase and the count are never cut. Escaping counts: a NUL encodes to 6 bytes in the event's JSON and 7 in the envelope's, a backslash and a quote to 2 and 4. The request's ID counts too.
    - A reason longer than 4 KiB is truncated to it first, which changes no outcome. A phase event too large however it is cut (libradicle's addresses and node IDs are far shorter) is dropped.
- **So a clone holds at most 10 unwritten events of at most 4 KiB encoded:** one latest phase event, 8 failures, and the summary. Its terminal event is separate. The connection holds one more, for every clone.
- **Progress stops at the final answer.** An event is queued at the connection only while nothing of its request is (no reply, no head, no `cancelled`), in one step under the connection's lock; the writer writes every queued event before any reply. The clone waits until its queue is written before it answers, so its terminal event comes before its answer. Once it is answered otherwise (its deadline, the stop) or the connection ends, its queue is dropped, and what libradicle emits after that with it. A clone without `progress` sends none.
- `vectors/radicle-network.json` pins the queue (the design's cases, `source: design`), libradicle's event texts and main's reading of them.
- **This is a deviation** (`progress-summary`): today every event reaches the callback. `seed-status.js` accepts the summary event.

### Pools and budgets

All bounds are process-wide. The service hosts one node.

- **The read pool:** 4 threads, with **320 queued requests**: main's dweb admission of 256, plus 64 for other callers ([Main's side](#mains-side)). Beyond that, `busy`.
  - A read keeps its thread until its body is over: after the head, it waits on that thread for main's credit as long as main takes. So main divides the threads between pages: `rad:` reads take per-tab shares of at most 3 at once ([Main's side](#mains-side)).
  - Reads run concurrently, under a shared lock on the node; there is no process-wide mutex.
  - Two methods take `&mut self` and take that lock exclusively: `unseed_repo` (`lr:847`) and `import_repo` (`lr:1012`). `unseed_repo` is on the write queue. `seeders` took `&mut self` too, until libradicle #40 (freedom-core #363) made it `&self`: it is now a read under the shared lock. `import_repo` runs only in the import process, which has no running node ([Writes](#writes)).
  - A thread holds that lock at most once at a time. A new shared hold waits behind an exclusive one that waits, so a read that took the lock again under its own hold would wait behind `unseed_repo` waiting for that first hold, and neither would go on (freedom-core #338). Each step of a read takes the lock and lets go of it before the next; the service's test build panics on a second hold.
- **The network pool:** 8 threads for `connect_seeds` and `clone`, with 16 queued.
- **The write queue:** one writer, with 16 queued.
- **The output budget: 256 MiB,** enforced by reservation, as 0007's budget is. Every byte a read holds is reserved before it is allocated, and released when it is freed.
  - **What a walk is charged:** libradicle charges each commit and tree a bounded walk loads what libgit2 holds of it once parsed, an upper bound from its header size taken before it loads it, not the size alone: a tree keeps its bytes and a 32-byte entry for each entry, up to one per 24 bytes, in an array that grows by half, and while it parses, libgit2 1.9.8 also holds a set of the names it has read, to refuse a tree that names an entry twice (about 5.7 times a large tree's size at most, where libgit2 1.9.6's parse made it 4.4: under the same budget a valid wide tree is now `too_large` sooner, [item 9g](#upstream-changes)); a commit's parse copies its header and message beside its bytes (about 3 times). libgit2's object cache, which would keep every commit and tree under 4 KiB a repository handle loads until the handle closes, is off in the service, so a walk frees what it drops and holds at most what it was charged. libgit2 keeps the option in a global, so the service sets it once, before any thread: nothing in the service needs the cache, which only saves reading an object again.
  - **A path** of more than 4096 components, libradicle's `MAX_TREE_DEPTH` and git's default `core.maxTreeDepth`, is refused `invalid_argument` before the repository is opened (`rad.blob`; `rad.read`'s `tree`, `tree_at`, `blob` and `blob_at`): each component is a tree to load (deviation `path-depth`).
  - **An identity document** whose blob is over 64 KiB is refused before anything parses it (deviation `identity-cap`): `too_large`, with the fixed text `the repository's identity document is over 64 KiB`. heartwood parses the whole document, `embeds/radicle.json` in the tree of the commit `refs/rad/id` names, with `serde_json`; libradicle sizes the blob first and charges its bytes, but not what the parse holds, and a document's payloads can be any JSON. Real documents are a few KB, and 64 KiB holds about a thousand delegates or allowed DIDs. The cap was first 1 MiB; a parse's measured size (below) put it at 64 KiB, so a parse stays inside one read's 32 MiB. Each read that parses it checks the blob's size first, from its header, within the read's own bounds and token, walking to it as libradicle's `blob_header_bounded` does and loading none of it:
    - `repo_info`, `remotes`, `repo_stats` and `repo_meta`, and each of `repos_meta`'s `repo_meta`s: the repository's document;
    - `tree` and `blob` without a revision: only when the repository's `HEAD` doesn't resolve, as libradicle then computes the canonical head from the document;
    - the listings, `list_repos`, `list_seeded_repos`, and `repos_meta`'s and `node_info`'s: the document of every repository in storage the node seeds, each one the listing would read. One over the cap refuses the listing, as a repository past libradicle's bounds does; `node_info` answers it as its `repos_error`.

    The check answers only the cap. A repository that doesn't open, has no `refs/rad/id` or no document, or whose walk is past the read's bounds, is left to the read, which answers it as today. The cap bounds the parse so that it fits inside the 32 MiB build allowance each JSON read reserves before its build, where the check and heartwood's parse both run; the parse itself isn't charged or metered within that allowance ([What the service can't bound](#pools-and-budgets), below).
  - **A blob** reserves 32 MiB for its walk to the blob, the loads of `rad.read`'s walks: libradicle's walk to it charges the commit and each tree on the way, all of them within those 32 MiB, and stops at the read's token. It releases that once it has the blob's size. It then reserves twice its size and libgit2's 257 bytes beside it (its NUL and structs), never less than the walk's 32 MiB, which its load makes again within the same bounds, while libgit2's buffer and the service's copy both exist. Its range is copied out in 64 KiB chunks, each with its share of that reservation; the rest is released with the loaded copy, and each chunk once it is written. A `HEAD` reserves only the walk's.
  - **A JSON read** reserves both its materialized data and its serialized JSON ([JSON results](#json-results)). Its walk can hold what it has built and what it has loaded at once (`tree_at` keeps its tree while it builds the entries), so the 32 MiB reserved for its build gives the walk half for each: 16 MiB of items and 16 MiB of loads, the add-on's bounds.
  - **A blob read as JSON** (`blob`, `blob_at`) is loaded only up to 16 MiB, half its built data: libgit2's buffer and libradicle's copy both exist while it loads, and the size comes from the object's header first. libgit2's NUL and structs beside them, 257 bytes, are reserved with the build, as for `readme_at`'s blob; its walk, within the add-on's 16 MiB of loads, is dropped before the blob loads. Its built data is then what libradicle's serializer holds beside the JSON: the content, for text a copy of it in a JSON value, and, for text that isn't UTF-8, the lossy copy before that, 3 bytes for each invalid sequence. Past 32 MiB it is `too_large`, even when its JSON would fit.
  - **A composed read** (the composed ops, and those of main's serialization) holds the same 64 MiB: its JSON, at most 32 MiB, and, within one reservation of its 32 MiB of built data taken before it reads anything, its walks, the texts it composes from and its working set. Each walk gets the add-on's bounds, 16 MiB of JSON and as many of loaded objects, so it is `too_large` where the add-on is refused today; the text it composes from is counted, then held in a buffer of exactly its size, beside the walk's data; then the composition's working set, an object's members as they are reordered, gets the other half. In `repo_meta` and `repos_meta`, `repo_info`, which libradicle copies as it writes it, gets a quarter of each, 8 MiB: its data, the copy and its text are held together. The direct `repo_info` op gets the add-on's 16 MiB of each, as every direct JSON read does: once its walk returns its objects are dropped, so its result and the copy fit the same 32 MiB. `readme_at`'s blob is read as `blob_at`'s is.
  - **Per read:** a blob of at most 64 MiB (128 MiB and 257 bytes reserved while loading, then at most its 64 MiB); a JSON read of at most 64 MiB, of which at most 32 MiB is JSON.
  - A read that can't reserve waits, inside its deadline to the head, and is `cancelled` once its token is. Once it has waited, it gets `deadline` at its deadline, even if bytes are released then: a wait is never granted at or after it. Waiters take what fits as it is released, in no order. A reservation larger than the whole budget is `too_large` at once.
- **What the service can't bound:** heartwood's own buffers, and three of libgit2's (from libgit2 1.9.8's code, not measured):
  - fetch streams of up to 500 MiB each;
  - an identity document's parse, which the 64 KiB cap bounds but nothing charges: about 9 MB at the densest measured (19 MB for `repo_info`'s two), inside the 32 MiB build allowance the read reserves before its build. Measured with the service's `serde_json` (1.0.151, `preserve_order`): a document of nested one-element arrays holds about 143 times its blob's size once parsed, 150 MB for 1 MiB, 9.4 MB for 64 KiB; one of one-member objects about 70 times. `repo_info` holds two parses at once when `HEAD` doesn't resolve, and the copy heartwood makes of the project payload beside the first;
  - heartwood's fetch, which parses each identity document it verifies, uncapped. The cap's check resolves `refs/rad/id`, and libradicle's read resolves it again: a fetch that moves it in between has the read parse a document the check didn't size, once, a document that fetch has parsed already;
  - its reactor queues and per-peer write buffers;
  - a packed delta's base: an object's header gives the size of what the delta makes, and loading it inflates the delta chain's base, whose size the header doesn't show. The packs' delta-base cache (up to 16 MiB a pack, of bases up to 1 MiB) isn't the object cache, and stays on;
  - a commit's extra `encoding` headers: libgit2's commit parse keeps each one's copy over the last without freeing it, so a commit of many leaks an allocation for each but the last every time it is parsed;
  - its maps of pack files: on a 64-bit build, windows of up to 1 GiB of a pack, up to a soft limit of 8 GiB mapped in all, and each pack's index mapped whole. These are file-backed and read-only, so the OS can reclaim their pages, and a pack's maps go when no repository handle holds it any longer, though another handle on the same pack can keep them past a walk. They are outside the output budget, unlike the anonymous allocations above (a delta's base, the leaked headers), which only the process's memory holds.

  The service doesn't promise a total memory bound for the process. **A safety cap** ([question 10](#open-questions), decided 2026-11-25) catches a runaway instead: about 2 GiB of the process's private memory, where the operating system enforces one: a Windows job memory limit, and Linux's `RLIMIT_DATA`. `RLIMIT_DATA` counts private writable mappings, file-backed or not, and not read-only or shared maps such as the pack maps above, which libgit2 maps read-only, so it is no cap on the process's whole resident memory (`RLIMIT_AS` would count those, and isn't used). macOS has no reliable per-process cap, so it gets none. [0010](0010-service-confinement.md#the-memory-cap) sets it in the service's confinement step, before `rad.hello`, and in the import process's. **Out of memory is then fatal, from any allocation:** Rust's allocator aborts, and an out-of-memory error from libgit2 (`GIT_ERROR_NOMEMORY`), SQLite (`SQLITE_NOMEM`) or any other native library the service links ends the process with exit 71 (`out_of_memory`), never a request's error. Main restarts it as it does a crash; in the import process, once the import has started, it is `outcome_unknown`, as any crash there is.

  **The fail-stop, as built** (libradicle #41; freedom-core M3):
  - **The hooks.** `main` calls libradicle's `process_init` first, while the process has one thread, in the service and the import process alike. It installs libgit2's allocator (`GIT_OPT_SET_ALLOCATOR`, before libgit2's initialization) and wraps SQLite's (`SQLITE_CONFIG_MALLOC`), so an allocation either library can't get ends the process with 71 at once, on whichever thread it fails, with one line on stderr and no teardown. It also empties libgit2's search paths ([upstream item 9](#upstream-changes)). It accepts only libgit2 1.9.6, whose allocator's layout libradicle declares, and only an SQLite not yet used; otherwise it changes nothing and fails, and the service exits 77 ([Errors](#errors)).
  - **The backstop.** Wherever a libradicle error reaches the service's handling, libradicle's `Error::is_out_of_memory` is asked first, and for heartwood's own errors that the service meets without libradicle (reconciliation's, the online repair's state, the quarantine record) the service's own walk of the same leaves, through heartwood's transparent variants. One that counts ends the process with 71 before anything answers, logs, formats or swallows it.
    - **Nothing on the way allocates,** since the heap may be what ran out: both walk the borrowed error, and the exit is `fc_service::exit::fail_stop`, which writes one fixed line to stderr and calls `_exit(71)` (`TerminateProcess` on Windows) through `fc-sys`: no lock, no thread, no `atexit` handler, and the log queue isn't drained. A test exhausts the heap under a lowered cap before asking it, and the process still exits 71 with that line.

    It catches the out-of-memory errors that no hooked allocation failed: zlib's inside libgit2, since zlib allocates through its own default and libgit2 reports its `Z_MEM_ERROR` from a stream (`git_zstream`: pack entries, loose-object reads, the indexer, the pack builder) as `GIT_ERROR_NOMEMORY`; libgit2's size checks, which fail so with no allocation tried; and SQLite's refusal of a request of 2^31 - 256 bytes or more. With the hooks installed, only these reach it.
  - **Its limits, accepted** (the coordinator's calls on #41's findings):
    - **zlib's `deflateInit` in `git_filebuf`,** when libgit2 writes a loose object, reports any failure as `GIT_ERROR_ZLIB`, "failed to initialize zlib". A corrupt object's inflate is `GIT_ERROR_ZLIB` too, and counting the class would make corrupt data a crash loop. So that one out of memory stays the request's error: `failed`, or `outcome_unknown` past a write's start.
    - **What is already text, or wrapped out of sight,** can't be classified: a fetch's failure (heartwood's `FetchResult::Failed`, libradicle's `FetchFailed`), the node's control replies, an announcement's error, the node thread's end, a clone's progress `reason` and the seed dialer's; errors that heartwood wraps `transparent`ly in types it keeps private (radicle-surf's, the signed refs' boxed errors, radicle-cob's change errors) or in radicle-protocol's service error; and what heartwood and libradicle decide themselves on such an error: a repair unit's error quarantines its repository, and libradicle's listing leaves a repository out, or a read's head takes its fallback (libradicle #41's audit).
    - **Before Linux 4.7** the cap misses `mmap`, so a large allocation there isn't refused at all ([0010](0010-service-confinement.md#the-memory-cap)).

### JSON results

- **In the service, construction is bounded before allocation.**
  - **Materialization:** the walks that build a result (`commits`, `commit` with its diff, `repo_stats`, `list_files`, `issues`, `patches`, `list_repos`) take a byte budget and a cancel token ([upstream](#upstream-changes)).
    - Each item reserves an estimate of its size as it is built: a commit's message and fixed fields, a diff hunk's text, a COB's events.
    - The walk stops with `too_large` when the next item doesn't fit.
    - The walk charges meters of its own, one of the items it builds and one of the objects it loads (libradicle's `Bounds::loads`, what libgit2 holds of each tree and commit), and can hold both at once. So the service reserves 32 MiB from the output budget before the walk starts, gives the walk 16 MiB of items and 16 MiB of loads within it, the add-on's bounds, and releases it once the JSON is complete.
  - **Serialization:**
    - The shared serializers write into a size-limited writer. It reserves in 64 KiB steps from the output budget, and fails as soon as the output passes 32 MiB.
    - The limit counts output bytes after escaping. So lossy text and escape expansion (`\u0000` is 6 bytes for 1) can't pass it.
    - The finished JSON is then streamed, under credit, with its length in the head (`bytes`, beside `body: true`), in chunks of at most 64 KiB, one data frame each. Each chunk's reservation is released once it is written.
- **In main, handlers get streams.**
  - `serveRepoApi`'s reads become `callStream`, which returns the head and a body stream. The handler builds `new Response(body, …)` from it.
  - Main holds 0007's 128 KiB ring per stream and nothing more.
  - `HEAD` cancels the body after the head.
- **Composition moves into the service.** What main builds today from parsed results, the service builds, writing the same bytes main's `JSON.stringify` writes. Vectors recorded from main's code at the reference pin each one ([Tests first](#tests-first)).
- **Collected results** are for callers that need a parsed value, and only for a closed list of small results, each with its own cap. A body past its cap aborts the call with `too_large`.
- **Every export has a route.** None is dropped, and no caller parses a whole body outside `callScoped`:

| Export (today) | Callers today | Route |
|---|---|---|
| `treeAt`, `blobAt`, `commits`, `commit` | `serveRepoApi` (passed through) | `callStream` of the same op |
| `readmeAt` (composed in main from `treeAt` and `blobAt`) | `serveRepoApi` `/readme/` | `callStream` of `readme_at` |
| `buildRepoMeta` (`repoInfo` and `seeders`, composed in main) | `serveRepoApi`'s repository root; `radapi`'s repository list | `callStream` of `repo_meta`, and of `repos_meta` for the list. A `seeders` failure still gives `seeding: 0`, as today |
| `issues`, `patches` (filtered and paginated in main) | `serveRepoApi` | `callStream` of `issues_page` and `patches_page`, with `status`, `page` and `perPage` exactly as main's `paginate` reads them |
| `issue`, `patch`, `remotes`, `repoStats` (parsed and re-serialized in main) | `serveRepoApi` | `callStream` of the same op |
| `status` | `serveNodeApi`'s `/` | collected `status` (64 KiB), alone. It answers `{ version: status.version \|\| "embedded", mode: "embedded" }`, or 503 when `status` fails, as today |
| `status` with a `listRepos` count | `/api/v1/stats`; the manager's connection count | collected `node_info` (64 KiB). The stats endpoint requires the count: a `repos_error` answers 503 `{error}`, as today. The manager takes `repos_total` as `reposCount`, which is null when enumeration failed, as today. A `status` failure is 503 for the endpoint and `GET_CONNECTIONS_FAILED` for the manager |
| `repoInfo` | the `rad:` visibility check; the manager | collected (64 KiB) |
| `seeders`, `identity`, `status` | the manager; `cob-service.js` | collected (64 KiB each) |
| `listSeededRepos` | the manager; the provider | collected (3 MiB) |
| `listRepos` | the GitHub bridge | collected (3 MiB) |
| `tree`, `blob` (no revision) | none of the handlers today | `callStream` |
| `start`, `shutdown`, `connectSeeds`, `cloneRepo`, `cloneRepoWithProgress`, `cancelClone`, `unseedRepo`, `importRepo`, and the four COB writes | as today | their own methods ([Methods](#methods)); small results |

- **The collection budget:** 16 MiB in main, for the bytes being collected and the parsed value.
  - **The charge** is five times the result's JSON length: the decoded text and the parsed value together. The browser's B7 measured every shape the service writes, at its cap in its worst form (a listing whose text V8 holds at two bytes a character, and the densest object listings), at 4.24 times at most in Node and 4.09 in Electron, after a full collection. Five times leaves margin over that. It covers the shapes libradicle writes, not arbitrary JSON.
  - **The lists' cap is 3 MiB,** not 4, so the worst list's 15 MiB charge fits the budget alone; that is about 40,000 repositories in the densest form.
  - It is reserved when the head gives the result's length, before any of the body arrives. A call that can't reserve waits up to 5 s, then fails `busy`. Reserving piece by piece could deadlock two calls that each hold part of the budget.
  - The result is handed to a scope: `callScoped(op, args, async (value) => …)`. The reservation is released when the scope's callback settles, which is the result's lifetime.
  - A value under 4 KiB (`identity`, `status`) may be kept after its scope. It is no longer charged.
- **Cancel and ownership:**
  - **Before the handoff,** an abort cancels the call, and the bytes collected so far are released at once.
  - **After the handoff,** the scope owns the value. An abort reaches the callback as a signal, but the reservation stays until the callback settles. So a scope's allowance can't be reused while its callback may still hold the value.

### Writes

- **Serialized:**
  - COB writes and `unseed` go one at a time through the write queue. `unseed_repo` also needs the node exclusively. The import runs in a process of its own (below).
  - The executing write keeps the writer slot until its libradicle call has actually returned, even after its reply.
- **The mutation-start boundary:** a write *starts* when the writer thread calls into libradicle's mutation.
  - **Before it, failure is definitive:**
    - validation errors (`invalid_argument`), a full queue (`busy`), and a write on a node with a throwaway key (`needs_vault`);
    - a queued write that is cancelled, passes its deadline, or meets a shutdown. It is removed from the queue before it can run, and answered `cancelled`, `deadline` or `stopped`.
    - a write on the writer that one of them meets before it starts: answered so, and it doesn't start.

    None of them ran.
  - **The writer claims the start in one step with each of them,** so exactly one wins: the stop's fence and the deadline are decided under the queue's lock, and main's cancel under the connection's. Once the writer has claimed it, main's cancel queues no `cancelled` (the connection's commit point, as 0001's worker claims its own), and the service answers it `outcome_unknown`.
  - **After it, only a success is proven.** Every other result is **`outcome_unknown`**:
    - a libradicle error;
    - a panic;
    - a cancel;
    - the deadline;
    - a shutdown;
    - `node_down`;
    - a crash, which main derives for a write in flight.

    The error's text is logged with its code, never with the content.
  - **Why:** a COB write commits a git object, updates a ref, re-signs `rad/sigrefs`, updates the COB cache and announces the change. An error at a later step doesn't prove that an earlier one didn't commit.
- **What the page sees:**
  - `outcome_unknown` answers -32603 with "The Radicle node stopped before confirming this write; it may have been recorded."
  - Main never retries one, and the page must check before writing again. The write is either absent or complete once its repository's repair has run, online (below) or at the next start, unless the repository is quarantined ([Reconciliation](#reconciliation)).
- **Online repair after an uncertain write:**
  - When the executing call returns, that repository's repair is queued on the writer: validate and re-sign the node's own namespace, then rebuild the repository's COB cache in the same batches and checkpoints as reconciliation ([Work units](#work-units)).
  - It runs one unit per writer turn, interleaved with other repositories' writes, under the [unit watchdog](#the-unit-watchdog). So it never holds the writer for longer than one unit, which is at most 30 s.
  - The [repository gate](#the-repository-gate) is set to `repairing` for the whole repair. Until publication, that repository's COB ops answer `stopped` (503), its fetches are deferred, and writes to it wait behind it.
  - A unit that fails with an error quarantines the repository at once. A unit that hangs ends the process, and the next start retries the unit or quarantines. The marker stays set, so the next start checks the repository again.
  - This mirrors 0005's uncertain broadcasts.
- **Import, in a one-shot process** ([0010](0010-service-confinement.md)'s D5, decided by the user):
  - **The process:** main stops the service and runs `freedom-radicled import --home … --lock-dir … --source <path> [--protected <dir>]…`. It takes the home's gate, confines itself to the repository's checked roots, and answers `rad.hello`, `rad.identity`, `rad.reconcile` and `rad.import_repo`, in that order. It exits after the import's answer, and main starts the service again. [0010](0010-service-confinement.md) gives its roots, grant, admission rule and bounds; anything else is `unknown_method`.
  - **Before its start, every refusal is definitive,** in this order: params that aren't an object of the four strings (`invalid_argument`); a throwaway key (`needs_vault`); a `path` that isn't `--source` (`invalid_argument`); a layout that can't be granted (`unsupported_layout`); roots that changed since they were checked, found again once confined (`unsupported_layout`); what libradicle's `Import::prepare` refuses: an argument Radicle refuses or a branch the working copy lacks (`invalid_argument`), a repository already in storage (`failed`, "`<rid>` already exists in storage", which main's bridge reads as already bridged), the working copy's open (`not_found` or `failed`, by today's message test); then main's cancel (`cancelled`) or the connection's end (`stopped`). A `rad.import_repo` before `rad.reconcile` has succeeded is `stopped`, and the process goes on; a second, once one is admitted, is `invalid_argument`.
  - **The start** is claimed in one step with main's cancel (the connection's commit point) and the connection's end. Past it, main's cancel queues nothing, and only a success is proven.
  - `rad.import_repo` creates the repository in storage and fetches the working copy's default branch into the node's namespace with libgit2's local transport, then signs the refs ([upstream](#upstream-changes)). It runs on storage, without a running node; the node announces the repository with its inventory at its next start.
  - libgit2 runs no hooks, uses no helpers, and reads no configuration that could send it to the network: it has no global or system configuration ([Spawn](#spawn-and-lock)), and its source is a local path.
  - The working copy is read, never written: it gets no `rad` remote (deviation `import-in-process`).
  - **The roots are bound to the directories checked,** not to their names ([0010](0010-service-confinement.md)'s D5): each is held open from its check, Landlock's rules are made from those handles, and once confined, just before libradicle opens the working copy, the roots are found again and compared by canonical path and identity. libradicle opens the verified canonical source, never `path` as given. What remains is the limit `import-recheck` ([Limits](#limits)).
  - A kill or the deadline during an import ends the process, and with it the import, and the reply is `outcome_unknown`. libradicle builds the repository in a temporary clone and moves it into place last, so what a cut-off import leaves depends on which side of the move it stopped:
    - **before the move,** only the temporary clone (`<rid>.tmp`), which reconciliation at the service's next start removes;
    - **after it,** the whole repository, signed and seeded, with no temporary clone, which reconciliation finds valid. A later import of the same working copy is refused as already in storage.

    So storage holds a complete repository or none, and main sees `outcome_unknown` either way. A libradicle error or a panic past the start is answered `outcome_unknown` by the process itself, and the marker stays.

## The blob API

0006 requires raw, chunked and ranged bytes. libgit2 can't stream objects from packs (`Odb::reader` works only for loose objects), and fetched data lands in packs, often deltified. So **"chunked" means chunked over the pipe, from one bounded copy in memory**, not streamed from disk.

- **`rad.blob { rid, revision, path, range?, head_only? }`:**
  1. Resolve `path` at the commit, as `read_blob_at` does (`lr:1263`), refusing anything that isn't a blob (a directory, a submodule) with today's `NotABlob` message, and a path of more than 4096 components before anything is opened. The walk is libradicle's `blob_header_bounded`: each object on the way, the commit and the trees, sized from its header first and charged what libgit2 holds of it once parsed, all of them within 32 MiB reserved for the walk, the read's token checked at each ([Pools and budgets](#pools-and-budgets)).
  2. `Odb::read_header` gives the size and type without loading the content. Refuse a blob over 64 MiB with `too_large`, `head_only` too.
  3. Normalize and validate `range` against that size, before anything is loaded ([Ranges](#ranges)).
  4. With `head_only`, the head is written now, without `binary` and with `body: false`, and nothing is loaded. This serves `HEAD`.
  5. Otherwise, reserve the output budget, load the blob (libradicle's `read_blob_at_bounded`, its walk within the same bounds as step 1's), and compute `binary` with libgit2's rule (`git_blob_is_binary`, the first 8000 bytes). Copy the range out of it in 64 KiB chunks, then free it.
  6. Write the head `{ oid, size, binary, range, body }`, where `range` is the range served, `{ start, end }` inclusive, or null for the whole blob; then stream the range in 64 KiB frames under credit. A zero-length body opens no stream: a head opens one exactly when its body has bytes, and its `body` says which. The head has no content type: main's comes from the extension ([The raw endpoint](#the-raw-endpoint)).
  - `vectors/radicle-blob.json` pins the heads, `body` included, bytes and errors over a fixture: the ranges are the design's, since main has no raw route yet, checked against the browser's pending `blob-api` contract tests; each file's `/blob/` answer and libradicle's error texts are main's at the reference.
- **The JSON endpoint stays:**
  - `/blob/<rev>/<path>` on `rad:` and `radapi:` keeps returning `{ binary, name, content? }`, built by `rad.read`'s `blob_at` with v0.8.0's serializer, byte for byte;
  - that includes `from_utf8_lossy` for text and no content for binary.

  Pages and the viewer keep working unchanged.

### Ranges

- **Shape:** `range` is one of:
  - `{ start, end }`, both inclusive;
  - `{ start }`, which runs to the end;
  - `{ suffix }`, meaning the last `suffix` bytes.

  Each is of non-negative integers, a closed one's `start` at most its `end`; anything else, several ranges among them, is `invalid_argument`. Main parses a single `bytes=` range into it. A header that doesn't parse (`bytes=5-2` among them) is ignored, as HTTP allows, and so is one of several ranges: main sends no `range`.
- **Normalization against `size`:**
  - an `end` at or past `size` is clamped to `size − 1`;
  - a suffix becomes `start = max(0, size − suffix)` and `end = size − 1`;
  - a `start` at or past `size`, or a suffix of 0, is `range_not_satisfiable`;
  - for a zero-length blob, every range is unsatisfiable.
- **Answers:**
  - no range: 200 with the whole blob;
  - a satisfiable range: 206 with `Content-Range: bytes start-end/size`;
  - an unsatisfiable one: 416 with `Content-Range: bytes */size`;
  - several ranges in one header: the whole body, 200, as a server may.
- **`HEAD`** answers exactly as `GET` would, with the same status, `Content-Range` and `Content-Length`, but with no body and nothing loaded.

### The raw endpoint

`rad://<rid>/raw/<40 hex>/<path>`, and the same under `radapi://local/api/v1/repos/<rid>/raw/…` for the viewer.
- **Checks:** it passes `serveRepoApi`'s existing checks first, the public/private repository gates and the frame checks included, on every route.
- **Headers:**
  - `Content-Length` and `Accept-Ranges: bytes`;
  - `ETag: "<blob oid>"`;
  - `Cache-Control: public, max-age=31536000, immutable`, since the URL pins a commit;
  - `X-Content-Type-Options: nosniff`;
  - `Content-Security-Policy: sandbox`.
- **`Content-Type`** comes from the extension, from an allowlist of inert types:
  - PNG, JPEG, GIF, WebP, AVIF and ICO images;
  - MP4, WebM and Ogg media;
  - `text/plain; charset=utf-8` for the text extensions the viewer highlights.

  Everything else is `application/octet-stream`. It is never HTML, SVG, XML or JavaScript.
- **The viewer** gains images and a download link through it. "Binary file not shown." goes away.

## Keys

**Decided (the user, 2026-10-22): a host key with no file at rest, and a vault for a lasting identity** ([Open questions](#open-questions), 2–4). The options the user weighed are kept at the end of this section, as the reasons for that choice.

**What the service holds:**
- **One secret: the user's Radicle node key,** an Ed25519 key.
- heartwood holds it in memory for the node's lifetime, in several clones that each zeroize on drop. It needs it continuously:
  - as the Noise XK static key of every peer connection (the node ID is its public key);
  - to sign node, inventory and refs announcements, `rad/sigrefs`, COB changes, and identity documents on import.
- **It survives a vault lock.**
  - Once the core has released the key, a lock stops neither the rest of the start nor the node, which keeps running, and signing, as it does today. Only the next start needs the vault again ([When the node can start](#when-the-node-can-start)).
  - The key isn't a derived-key cache of the kind AGENTS.md rule 4 has wiped by every lock. It is a node identity with its own lifetime, like Bee's.
- **Until the key arrives,** the service also holds an X25519 key pair of its own, made for that one start ([The sealed release](#the-sealed-release)).
- The service holds no wallet key, no recovery phrase and no vault data, and has no connection to the core.

**Where the key comes from:**
- **No file holds it.** The service starts the node only with `Embedded::start_with_key` (`lr:744`), which keeps the key in memory and writes nothing secret: the profile gets the public key, in memory, and `keys/` isn't touched (`lr:615`). The service never calls `Embedded::start`, which loads `keys/radicle` or generates it (`lr:698`–`726`).
- **On a profile with a vault:** the key derived from the vault seed at `m/44'/73404'/0'/0'/0'` (SLIP-0010), which the core releases sealed, at each start ([The sealed release](#the-sealed-release)).
  - Ed25519 derivation is hardened at every level, and the release carries no chain code, so the key leads to neither the seed nor any other derived key.
  - It does let anyone holding it act as the user's Radicle identity, which is derived from the wallet and can't be rotated without a new derivation path.
- **On a profile without one:** a throwaway key, which the service makes in memory at each start ([Profiles without a vault](#profiles-without-a-vault)).
- **The core writes no Radicle key:** no derived key file, and no random device key. `nodes.write_identity`'s Radicle form writes no key file at all ([Identity changes](#identity-changes)).

### The sealed release

**`nodes.seal_radicle_key`,** a new core method:

| | |
|---|---|
| Params | `{ recipient }`: the service's X25519 public key for this start (32 bytes, base64), as `rad.hello` returned it |
| Result | `{ enc, ciphertext }`, base64: HPKE's encapsulated key (32 bytes), and the sealed key with its tag (48 bytes) |
| Plaintext | the 32-byte Ed25519 secret seed (RFC 8032) at `m/44'/73404'/0'/0'/0'`: the bytes libradicle's `HostKey` takes (`lr:654`). Never a chain code, the seed, or any other key |
| Sealing | HPKE (RFC 9180), base mode, single-shot: DHKEM(X25519, HKDF-SHA256), HKDF-SHA256 and AES-256-GCM (IDs `0x0020`, `0x0001`, `0x0002`). `info` is `freedom-radicle-node-key/1`; `aad` is empty |
| Callers | `shell` only, like 0001's other main-only methods. No renderer channel reaches it |
| Errors | `no_vault`; `vault_locked`; `invalid_argument` for a recipient that isn't 32 bytes, or that gives HPKE's all-zero shared secret; 0001's protocol errors |

- **It requires an unlocked vault, and refuses otherwise:**
  - **no vault:** `no_vault`. That is the only answer that leads main to a throwaway key;
  - **locked:** `vault_locked`;
  - **a lock while it runs:** it is admitted against the current epoch, as 0001's derivations are, so a result from a revoked epoch is wiped and answers `vault_locked`. The epoch is checked when the reply is handed to the core's writer. A reply handed over isn't recalled (0001), and that handoff is the start's boundary ([When the node can start](#when-the-node-can-start)).
- **One key only:** no parameter selects another path or another node's key.
- The core derives the key into a zeroizing buffer, seals it, and wipes it. It logs the method, never the recipient or the ciphertext.

**The service's side:**
- At spawn, after the lock, the service makes an X25519 key pair from the OS's randomness. The private half lives in zeroizing memory. `rad.hello`'s reply carries the public half as `recipient`.
- **`rad.identity { sealed: { enc, ciphertext } }`:**
  1. It checks `keys/radicle` first ([The switch](#the-switch)).
  2. It opens the ciphertext with its private half. The plaintext must be 32 bytes, and goes straight into a `HostKey`, which zeroes its input (`lr:659`).
  3. It wipes the private half after this one attempt, whether the ciphertext opened or not. So a ciphertext opens in one process, once, and one captured from an earlier start opens nowhere.
  4. It replies `{ did, nid, ephemeral: false }`.
- **Failures end the process:**
  - a ciphertext that doesn't open, or doesn't hold 32 bytes: `bad_sealed_key`;
  - a second `rad.identity`: `invalid_argument`;
  - `rad.reconcile` or `rad.start` before `rad.identity` has succeeded: `no_identity`;
  - no `rad.identity` within 30 s of `rad.hello`'s reply: the service exits.
- **The key in the service:** reconciliation signs with it ([Reconciliation](#reconciliation)). Then `rad.start` hands it to `start_with_key`, and the service keeps no copy of its own.

**A start, end to end:**
1. Main spawns the service, and `rad.hello` returns `recipient`.
2. Main asks the core for `nodes.seal_radicle_key { recipient }`, and passes the reply on in `rad.identity`.
3. `rad.reconcile`, then `rad.start` ([Start](#start-stop-and-reconciliation)).

Main sees the recipient, `enc` and the ciphertext, and never the key.

### The switch

- **The core deletes any plaintext `keys/radicle`** under the home gate, as a journaled step of `nodes.write_identity`'s Radicle form ([Identity changes](#identity-changes)). It removes `keys/radicle.pub` with it, which names an identity the node may no longer run as, and which nothing reads now ([Main's side](#mains-side)). The step writes no key, so it needs no vault.
- **The transition: the form is selected explicitly.**
  - That form is `nodes.write_identity` with `custody: "sealed"`.
  - Without `custody`, the call kept today's form, which wrote the key pair: the add-on loaded `keys/radicle`, and without it would generate a random key of its own ([Rollback](#rollback)).
  - So main sent `custody: "sealed"` only for a home the service runs on. With the add-on removed (freedom-browser #1415), main sends only the sealed form.
  - Today's form is gone from the core too (implementation step 10): a call without `custody` is refused, `invalid_argument` with `data.reason` `custody_required`, so nothing writes a Radicle key file. Recovery still finishes a journal of it that an older core left, so an upgrade strands no home.
- **Why:** `start_with_key` leaves an old key file in place (`lr:744` documents that), and a later `start` would bring that identity back. Every home from before this design has one: the derived key the core wrote, or the random key libradicle generated.
- **When:** main runs it when the service refuses with `key_file_present`, then starts again, once.
- **The old identity stays checked.** The add-on leaves no dirty marker, so nothing records whether it stopped in the middle of a write. The switch therefore adds the old identity's node ID to `node/dirty` ([the dirty marker](#reconciliation)):
  - It reads the node ID from the key file's public part (an OpenSSH private key file carries its public key in the clear), or from `keys/radicle.pub`. It never needs the secret part.
  - So the first start after the switch runs the full reconciliation once, and checks that identity's namespace in every repository, whatever key the start runs with. The core's derived key is the same identity, and re-signs. Any other key quarantines a namespace that doesn't verify ([Reconciliation](#reconciliation)).
  - If neither file yields a public key, the switch answers `node_identity_corrupt` and touches nothing. Only an identity change with `wipe`, which leaves nothing to check, removes such a file.
- **The journal:** the marker and the removals are recorded before anything is removed, and the marker is installed first. Recovery repeats each step, and a file that's already gone counts as done. So a crash at any point leaves either the key file, which the next start refuses, or no key file and a marker that names the old identity.
- **The marker's format:** `node/dirty` is JSON, `{"node_ids": [<node ID>, …]}`: each node ID in its `z6Mk…` form, sorted, each once. The switch adds to a marker already there, and never drops a name. A marker it can't read is `node_identity_corrupt`, and nothing is touched.
- **What it ends:** on a home whose key libradicle generated, the switch ends that identity. What it published stays, signed, but no Freedom node can act as it again. A key the core derived stays the profile's identity for as long as the profile keeps that vault, since the sealed key is the same key.
- **No fallback:**
  - The service starts the node only with `start_with_key`.
  - It refuses to start while anything exists at `keys/radicle`, as `lstat` sees it (a file, or a symlink, even a dangling one). `rad.identity` checks before it opens anything, and `rad.start` checks again just before `start_with_key`. Either answers `key_file_present`, and the process exits.
  - It never falls back to a file or a generated key. It makes a throwaway key only when main asks for one on a profile without a vault ([below](#profiles-without-a-vault)), never because a sealed key is missing, locked, or doesn't open.

### When the node can start

- **On a profile with a vault, every start needs it unlocked until the key is released:** the start at launch, a restart after a crash, and the restart that a policy change causes, such as Route Radicle through Tor.
- **The boundary is the key's release.** A start owns its identity from the moment the core hands its seal reply to its writer, after the epoch check ([The sealed release](#the-sealed-release)).
  - **Before it,** a lock ends the start. The core answers `vault_locked` and returns nothing, main shuts the process down, and the start waits as below.
  - **From then on,** a lock stops nothing: not the reply on its way to main, nor `rad.identity`, `rad.reconcile` (up to its 300 s), `rad.start`, or the run. Main completes the start whatever the vault does, and the node keeps the key as a running node does.
- **A start while the vault is locked waits, in main.**
  - Main doesn't spawn the service. Radicle's status says it is waiting for the unlock, and main starts it on the core's `vault.unlocked` event.
  - A crash restart that comes due while the vault is locked waits too. The wait doesn't count as a crash.
- **The service never waits for a key.** Without one, it exits. So a waiting start holds no gate on the home, and profile removal, `radicle:reset` and identity changes stay possible.
- **Once running, the node keeps running** across every lock, manual or automatic, until it stops, crashes, or its policy changes.
- **The cost, which the user accepted:** after a launch, Radicle is down until the first unlock. A crash or a policy change while the vault is locked takes it down until the next one.

### Profiles without a vault

- **Radicle needs a vault for a lasting identity.** A profile without one gets no stored key.
- **Its node runs with a throwaway Ed25519 key:**
  - on `rad.identity { ephemeral: true }`, the service checks `keys/radicle` first, then fills a `HostKey` with 32 bytes from the OS's randomness, and replies `{ did, nid, ephemeral: true }`. `rad.start` runs `start_with_key` with it, as with a sealed key;
  - the key is made in memory at each start and never written to a file. Nothing secret is stored;
  - so each start is a new node ID to peers. A new throwaway key resets no repair checkpoint, since none can sign an earlier identity's namespace ([Work units](#work-units)).
- **Main asks for it only on the core's `no_vault`,** never while the vault is locked, and never after another error. The service can't tell a profile without a vault from a main that asks for a throwaway key anyway: under 0001's threat model, main is trusted to choose.
- **Reading and browsing, with no identity of its own:**
  - reads, clones, seeding and syncing work as on any profile;
  - **a generation with a throwaway key can't publish under an identity of its own.** COB writes and the import answer `needs_vault`. Main refuses them before anything is sent, by the running generation's identity ([Main's side](#mains-side)), and the service refuses them again. A throwaway identity's writes couldn't be edited after the next start, and reconciliation, which signs only with the running key, couldn't repair them.
- **The vault changes the identity only at a start.**
  - **Creating a vault** gives the profile its derived identity at the next start. Until then, the running throwaway generation keeps its identity, and writes stay refused.
  - **Deleting the vault** leaves a node that runs as the derived identity as it is, writes included: it keeps its key, as across a lock, until it stops. Its next start uses a throwaway key.

### What sealing protects

- **Only the relay through main,** meaning main's heap and logs.
- The core and the service still hold the key in plaintext, so their swap and memory dumps are covered only by 0001's hardening.
- A compromised main can still ask for the key sealed to a key of its own.

**What having no file adds:** the key isn't on disk, so a copy of the home, a backup of it, or a program reading it carries no Radicle key. Swap, above, is the exception.

**What changes:**
- The add-on loads the key into main's process today, from a file. After this design only the service holds it, under 0001's process hardening, and no file holds it at rest. Main never holds it.

### How this fits AGENTS.md

- **Rule 3** ("No raw private key or seed leaves the core"):
  - `nodes.seal_radicle_key` releases a node key, sealed. That is a new exception, and this design is the design change it needs. AGENTS.md rule 3 is amended to match (#120): it names this release, and no other node key may be released.
  - The core no longer writes the Radicle key to a file, so rule 3 has no Radicle file exception.
- **Rule 4:**
  - Secret files are atomic and `0600`: the Radicle key has no file now.
  - The lock-wipes-caches rule doesn't cover a node identity that outlives a lock, as above. AGENTS.md says so (#120).

### The options the user weighed

1. **The key file (today's behavior):** not chosen. It needed no new release from the core, and the node started at launch without an unlock, but an unencrypted key stayed at rest.
2. **A host key with no file at rest:** chosen, as above. libradicle v0.8.0 already has `Embedded::start_with_key`, which UniFFI exposes and the add-on doesn't.
3. **Signing in the core:** rejected.
   - The Noise handshake needs the secret for every connection, and heartwood copies it into its reactor and sessions.
   - The core would have to serve network handshakes on demand.

**For profiles without a vault,** the core writing a random device key was not chosen either: a lasting identity needs a vault.

## Main's side

- **`radicle-embedded.js` keeps its exports and their shapes.** It becomes a client of the service (0007's `ServiceClient`), so its callers change only where results are collected:
  - `radicle-manager.js`;
  - `radicle-api-protocol.js`;
  - `cob-service.js`;
  - `seed-status.js`;
  - `github-bridge.js`.

  The mapping:
  - `callRaw` becomes `callStream` for handlers, and `call` becomes `callScoped` for the closed list of small results ([JSON results](#json-results));
  - `cloneRepoWithProgress` maps `rad.progress` events to its callback;
  - `cancelClone` cancels the clone's request.
- **Reads take admission and cancel:**
  - `rad:` and `radapi:` requests take main's dweb admission (256 active, 512 waiting), the same one IPFS uses;
  - the request's abort signal sends `cancel`;
  - the blob and JSON bodies are 0007's pull-driven streams, with idle bounds;
  - main holds one 128 KiB ring per stream;
  - **`rad:` reads take shares of the read pool** first, before their dweb admission (freedom-browser's `rad-read-shares.js`, the port of main's round-robin admission). Each read holds a read thread until its body is over, and the dweb admission, shared with IPFS and Swarm, doesn't divide the 4 threads between pages:
    - at most 3 `rad:` reads run at once, across every window, so the browser's own reads (`radapi:`, the manager) always have a thread;
    - a requester runs at most 2 at once. A requester is its tab in its session; without a tab, its initiator's origin; failing that, its referrer's origin, else one bucket for the session;
    - a read without a tab (a worker's, whose fetch no webRequest handler sees) can't be told apart from its page's own. So such reads run 1 at a time in all, and while one runs it counts against every tab's 2; one starts only while no tab runs 2. A page and its workers together run at most 2;
    - requesters take free slots in turn, each waiting in its own queue: at most 8 waiting per requester and 32 in all, each for at most 15 s, past which the read is refused 503;
  - **a `rad:` page's body is cancelled once it has gone 60 s without a pull,** so a page can't keep a thread by leaving a body unread. A `radapi:` body, the user's own downloads and media in the viewer, has no such bound.
- **Other callers:**
  - The manager, `cob-service.js`, the provider and the GitHub bridge aren't dweb-admitted. They share a limit of 64 outstanding service requests, with 64 more waiting in main. Beyond that a call fails `busy`.
  - Their reads use the same 60 s deadline to the head. Their parsed results take the routes in [JSON results](#json-results), and so the collection budget, with no whole-body parsing outside it.
- **Readiness:**
  - The node is up while all of these hold:
    - its generation is live;
    - `rad.start` succeeded;
    - the last `rad.stats` says `node_alive` and is under 15 s old.
  - `rad.stats` runs every 5 s while the node is `RUNNING`. Today there's no probe.
  - There is one node and no partition instances, so 0007's lease and per-partition readiness have no counterpart here.
- **Private partitions are read-only,** but for a seed the user starts there with **Allow seeding from private windows** on ([Private windows](#private-windows)):
  - main refuses `sync`, any clone but such a seed's own fetch, COB writes and `importRepo` for a private partition before anything is sent, and `seed` too while the setting is off;
  - reads go to the profile's node as today.
- **The start brings the key** ([Keys](#keys)):
  - after `rad.hello`, main asks the core for `nodes.seal_radicle_key` and passes the reply on in `rad.identity`. On the core's `no_vault` it sends `{ ephemeral: true }` instead;
  - on a profile with a vault, main spawns the service only while the vault is unlocked, and otherwise starts it on `vault.unlocked` ([When the node can start](#when-the-node-can-start));
  - a `vault_locked` answer ends the start. Once the seal reply has arrived, main completes the start whatever the vault does;
  - on `key_file_present`, main runs the [switch](#the-switch), then starts again, once.
- **The active identity belongs to the generation:**
  - `rad.identity`'s reply, `{ did, nid, ephemeral }`, is the running node's identity. Main keeps it with the generation, and drops it with the generation.
  - It alone gives the DID main shows for the node, and it alone decides write admission. While the generation is `ephemeral`, main refuses COB writes and `importRepo` before anything is sent (`needs_vault`); otherwise it admits them. Whether the profile has a vault now doesn't enter into it. Reads, seeding, cloning and syncing work in either mode.
  - **Creating, locking, unlocking or deleting the vault** changes neither while the generation runs ([Profiles without a vault](#profiles-without-a-vault)).
- **The next start's identity is a separate value:** the derived DID from `keys.addresses` while the vault is unlocked, or none. Main may show it as the identity Radicle will use at its next start, never as the running node's. With no generation running, there is no active identity.
- **Main no longer reads `keys/`:** `isRadicleIdentityInjected` (whether `keys/radicle` exists) and `readRadicleDid` (which reads `keys/radicle.pub`) go. The file never exists now, so nothing may read its absence as an identity never written.

### Identity changes

One owner holds the home gate at each step, and no step waits on a gate that its own caller holds:

1. **Main stops the service.** The process exits, and its gate is free, since it starts no child.
2. **The core takes the gate for the whole identity change.**
   - `nodes.write_identity { node: "radicle", home, alias, custody: "sealed", wipe: true }`. It extends 0001's journaled multi-file write, and writes no key file: the Radicle key is never written ([Keys](#keys)). It needs no vault.
   - It stages the config, then commits the journal, which records the wipe and the removal of `keys/radicle` and `keys/radicle.pub`. It then wipes `node/`, `cobs/` and `storage/`, removes the key files, installs the config, and finishes.
   - Recovery of such a journal repeats the wipe and the removals, which are idempotent, and then the install. All of this is under the same gate.
   - The wipe moves from main into the core, so main never holds `hold-lock` while the core needs the gate.
   - **The [switch](#the-switch)** is the same call without `wipe`. It also stages `node/dirty` with the old identity's node ID. With `wipe`, nothing is left to check, and no marker is written.
3. **Main starts the service** only on `installed` (0001: "Main starts a node only on `installed`"). The new process gets its key through `rad.identity`, then reconciles under the gate before `RUNNING`.

- **When:** an identity change is one that main starts on purpose, as onboarding's forced re-injection does today when a profile's nodes already had identities. The derived identity itself needs no write, since it arrives sealed at each start. So creating a vault on a profile whose node ran with throwaway keys needs no identity change: that node owned nothing ([Profiles without a vault](#profiles-without-a-vault)).

- **Contention:** if the gate is held, for example by a running service that main didn't stop, `nodes.write_identity` retries for 5 s, then answers `lock_held` and touches nothing.
- **The core's own recovery:** startup recovery before `core.hello`, and `recover`, take the gate per Radicle journal in the same way. If the gate is held, the journal is left in place, and the core reports `pending_recovery` for Radicle without blocking `core.hello`. Main keeps the service stopped and retries, as 0001 already requires.
- **Lock order:** the core's own lifetime lock, then the Radicle home gate. The service and `hold-lock` take only the home gate, so no cycle exists.
- **The alias rewrite** runs under `hold-lock` alone, with the service stopped. The core isn't involved.

## Private windows

- **No node of their own.** `rad:` reads touch only local storage, and a read never starts a network fetch.
- **Whatever key the node runs with:** private windows read the profile's node, whether it runs with the vault's key or, on a profile without a vault, with a throwaway key ([Keys](#profiles-without-a-vault)). A read signs nothing, so the key plays no part in it.
- **Only while the node runs:** on a profile with a vault, the node starts only after an unlock ([When the node can start](#when-the-node-can-start)). Until then, private reads answer `stopped` (503), as other windows' do.
- **The boundary:** a read from a private window causes:
  - no explicit fetch;
  - no signed announcement;
  - no write to the home;
  - no visit record;
  - no identifying log line. The service logs no RID or path for any read, and main keeps its private-window redaction.
- **Outside the guarantee:** the profile's node and files are shared. Read caches (SQLite's page cache, the OS's file cache) and the timing effects of reads are therefore shared with other windows. Isolating them would need partition-aware read state, which this design doesn't add.
- **Read-only, but for an explicit seed** ([question 11](#open-questions), decided 2026-11-25): a setting, **Allow seeding from private windows**, off by default ([Main's side](#mains-side)):
  - **off:** private partitions stay read-only: they can't seed, sync or write;
  - **on:** a seed the user explicitly starts from a private window works as a normal window's seed. The repository stays in the profile after the window closes, and is announced unless the [inventory setting](#seeding-and-serving) turned announcing off. The seed confirmation says so;
  - **either way,** sync, any clone but that seed's own fetch, COB writes and `importRepo` stay refused in private windows, and a private window never seeds anything on its own.

  The setting and the seed confirmation are main's (the browser's settings), a later implementation step. `window.radicle` isn't injected in private windows today, and that stays.

## Network policy

### What heartwood can honor

- **`node.proxy`:**
  - a SOCKS5 proxy, given as an IP and port (`hw/radicle/src/node/config.rs:618`);
  - when it is set, every peer dial goes through it (`hw/radicle-node/src/wire.rs:1125`–`1130`).
- **Per-family settings:** `node.onion`, and `node.i2p` when built with I2P. Each is `Proxy { address }`, `Forward` or `Drop` (`config.rs:418`–`435`).
  - `Forward` without a global proxy dials those names as ordinary hosts, for transparent-proxy setups (`wire.rs:1112`). This design never uses it.
- **`listen`:** empty, so the node is outbound only.
- **libradicle exposes none of these.**
  - `Options` has only `home`, `alias` and `listen` (`lr:41`).
  - The node's settings come from `config.json`, whose own `listen` is ignored (`lr:773`).

### Features and address families

- **The service's `radicle-node` features,** exactly:
  - `tor` (onion addresses);
  - `socket2` (TCP keepalive);
  - `i2p`, so that I2P addresses decode. Without it, an I2P address in a gossip message is a decode error (`hw/radicle-protocol/src/wire/message.rs:371`–`384`), and the peer that relayed it is disconnected for misbehaviour (`hw/radicle-node/src/wire.rs:801`–`810`).
- **Left out:**
  - `systemd`, whose socket activation reads and removes `LISTEN_*` at bind (`hw/radicle-node/src/runtime.rs:314`–`349`);
  - `backtrace`;
  - `structured-logger`, since the service logs through its own hook.

  The address families dialled are therefore IPv4, IPv6, DNS names and onion. I2P addresses are decoded but never dialled: `node.i2p` is `Drop`, which refuses the dial before any socket.
- **Every routing field is set in memory,** through `Options::routing`, whatever `config.json` says:
  - `proxy`;
  - `onion`;
  - `i2p` (`Drop`);
  - `externalAddresses` (empty, so the node advertises no address of its own).

  The service also passes an empty `Options::listen`, a separate option, so the node opens no listener.

  A `config.json` with a conflicting proxy, an onion `Forward`, or an I2P route has no effect. The service never rewrites the user's `config.json`.

### Modes

The service sets these through an [upstream](#upstream-changes) `Options` change.

- **`direct`, the default:**
  - `proxy` unset and `onion: Drop`, which is heartwood's default;
  - a name is resolved once, every address is checked, and the connection goes to a checked address, with no second lookup.
- **`socks5 { ip, port }`,** with 0007's SOCKS contract:
  - `proxy` and `onion: Proxy` are both set to Arti's endpoint, given as an IP literal, so reaching the proxy needs no DNS;
  - **ordinary names** are resolved through Arti's `RESOLVE`, every answer is checked, and the dial is a SOCKS `CONNECT` to a checked IP literal;
  - **a failed lookup, an empty answer, or an answer whose every address is refused** is an error. The dial fails, and the name is never sent to the proxy;
  - **only onion names** are handed to the proxy as names, through a separate, explicit route;
  - nothing falls back to a direct socket;
  - if the pinned Arti can't `RESOLVE`, the setting waits, as 0007 decides;
  - **stream isolation per remote node.** This follows the principle of 0007's decision on stream isolation (its open question 11, decided 2026-10-22), applied to Radicle.
    - Each remote node gets SOCKS5 credentials of its own (RFC 1929), so Arti keeps each peer's connections on circuits of their own, apart from every other peer's and from other users of the same Arti.
    - **The credentials:** a fixed username, and a password derived from the remote's node ID and a per-process secret: 128 random bits from the operating system, made at start, never written or logged.
    - **No fallback:** only username/password authentication is offered, so a proxy that won't take it fails the dial rather than sharing circuits silently.
    - **Built upstream:** heartwood's SOCKS5 client (`socks5-client` 0.4, through cyphernet) offers no authentication, so heartwood has an RFC 1929 state machine of its own in `Wire::dial` ([upstream](#upstream-changes)): solardev-xyz/heartwood#19, merged.
    - **Asked for by the dial gate:** in that change, heartwood isolates only for a gate whose `isolates_streams` says so, and otherwise keeps no authentication, as upstream always has. libradicle's routing says so under `socks5`, for the service's gate (solardev-xyz/libradicle#20, merged), and the service's node runs with it from `rad.start`.
    - **The Arti check:** the Arti qualification gains an `isolation` check, that distinct credentials get distinct circuits (solardev-xyz/freedom-browser#964, merged into the browser's integration branch). A proxy that ignores credentials is exceedingly unlikely to pass it by chance: at most (1/12) × (1/24)^5, under one in 90 million. That bound assumes the proxy picks each connection's exit without knowing which credentials it carries, and can't predict the order the check draws at random from the operating system's generator. Against the pinned Arti 2.7.0, on the live Tor network, three runs of three qualified. It applies to 0007's per-instance credentials too (freedom-ipfsd v0.2.1), which had never been qualified for distinct circuits.
- **`isolated`:** the node reaches no one.
  - Its peer set is static, with no `connect` peers, so it takes no bootstrap nodes and dials no one.
  - Its dial gate refuses every target, so an explicit connect, `rad.connect_seeds` included, fails before any socket.
  - It still serves `rad:` from local storage.
  - The service sets it through libradicle's `Options::isolated` ([upstream](#upstream-changes); built: solardev-xyz/libradicle#18, merged), for a node that is to reach no one.
- **The setting:** a per-profile **Route Radicle through Tor**, off by default, using `tor-manager`'s endpoint. It is a switch of its own, apart from 0007's IPFS setting; a future "everything through Tor" mode would turn both on ([Open questions](#open-questions), 9).
- **The seed book** is libradicle's: what `rad.connect_seeds` dials, and the connected seeds a clone falls back to.
  - It holds `config.json`'s `preferredSeeds` first. On the main network, with a dynamic peer set, heartwood's default, the shipped seed book comes after them: 14 DNS seeds, independents first with Iris and Rosa demoted, ranked by the device's successful dials. On another network the preferred seeds stand alone.
  - **A static peer set** (`"peers": {"type": "static"}`) is "my configured peers alone". Its book is its `preferredSeeds`, with no shipped seed dialled or installed, as heartwood gives it no bootstrap node. Its node dials only what `config.json` names, `connect` peers included. The browser's Radicle test fixtures use one.
  - **An empty or absent `preferredSeeds` takes the shipped book too,** with a dynamic peer set. heartwood writes no preferred seed into a new profile (upstream 5790e319, in the fork since its 1.10.3 sync, solardev-xyz/heartwood#29), and a new profile's peer set is dynamic. So every home the service creates gets the shipped book.
  - **Until solardev-xyz/libradicle#48,** libradicle read an empty list as a request for a node that reaches no one. So under radicled 0.1.0 to 0.4.1 a fresh home's seed book was empty, and `rad.connect_seeds` attempted no seed ("0/0 seed connections"). heartwood's own bootstrap still put Iris and Rosa into its empty address book, and the node could dial them.
  - **A seed counts as connected only once its session is** (solardev-xyz/libradicle#49). heartwood answers a connect to a peer whose session is still connecting with "connected" ([freedom-core#608](https://github.com/solardev-xyz/freedom-core/issues/608)), and the node dials its address book on its own. So before #49 a `rad.connect_seeds` right after a start could count a seed the node was still dialling, and report its target reached with no seed connected. Now an in-flight dial's outcome is awaited, within the same 5 s per dial.
  - From radicled 0.4.2 the service pins both #48 and #49.
  - Reaching no one, whatever `config.json` says, is `isolated` alone.
- **Changing the policy restarts the process.** Main passes the policy at spawn (`--network`), and a change spawns a new process with the new one, so [0010](0010-service-confinement.md)'s confinement can fix it before `rad.hello`. Nothing of the old policy survives its process, since there is no child. On a profile with a vault, the new process starts only while the vault is unlocked ([When the node can start](#when-the-node-can-start)).

### The address policy

- **Untrusted targets** are addresses learned from peers: node announcements and the address book they fill.
- **Configured targets** are the shipped seed book, `preferredSeeds` and `connect` in `config.json`, and Arti's endpoint.
- **In both modes**, untrusted targets follow 0007's rule ([Addresses](0007-ipfs-service.md#addresses)):
  - only a globally reachable unicast address passes. Loopback, private, link-local, shared (CGNAT), multicast, broadcast, documentation, benchmarking and reserved ranges are refused;
  - an IPv6 form that embeds an IPv4 address (mapped, NAT64, 6to4, ISATAP) is judged by that address, and the forms 0007 refuses whole stay refused;
  - in `direct` mode the service learns the network's NAT64 prefixes as 0007 does, refuses IPv6 outside the fixed forms while it can't, and has the same limits ([What the gate can't see](0007-ipfs-service.md#what-the-gate-cant-see));
  - one table and one classifier serve both services.
- **When the check runs:**
  - on IP literals, before the dial;
  - on DNS names, on every resolved address, locally in `direct` mode and through `RESOLVE` in `socks5` mode, before the connection. The connection goes to a checked address.

  That needs resolution moved off the reactor thread ([upstream](#upstream-changes)).
- **Configured targets** are exempt, by exact address, so a user's LAN seed keeps working. There is no LAN setting: the rule stays as it is ([question 8](#open-questions), decided 2026-11-25), as 0007's local providers have none.
- **Onion targets** are classified as in 0007: a host whose last label is `onion`, case-insensitive, with any trailing dot removed. In `direct` mode they are refused before any socket exists, as heartwood's `Drop` does.

### Privacy findings (R-12)

The source research for this design found four ways the node gives away more than it should. Where each stands:

| Part | What | Where it stands |
|---|---|---|
| 1 | An onion `Forward` without a proxy leaks onion names to DNS | **Covered.** The service sets `onion` in memory, never `Forward` ([Network policy](#network-policy)), and the dial gate refuses an onion name before any socket in `direct` mode (heartwood change 11). It stays open in the shipped add-on until libradicle `main` moves to these changes |
| 2 | Each connection gets the node's signed inventory, tied to its node ID | **Decided** ([Open questions](#open-questions), 12, 2026-11-25): a setting that announces none, off by default, so announcing stays on, as Radicle works. With it on, the node's signed inventory lists no repository it seeds: it sends an empty signed inventory (the 2026-11-25 wording, "no signed inventory", is superseded by the user's decision of 2026-11-28: an empty signed inventory, [Amendments](#amendments)) and still serves repositories to peers that ask for them by name ([Seeding and serving](#seeding-and-serving)). **Built in the service:** `rad.start`'s [`inventory`](#inventory), on libradicle item 9c and heartwood item 17, with an inventory that is signed and empty, so that peers drop the routes an earlier one gave them. Main's setting is a later implementation step |
| 3 | A node meant to reach no one still takes Iris and Rosa, and dials gossip peers | **Built upstream:** the `isolated` mode ([Modes](#modes)). Heartwood change 15 (solardev-xyz/heartwood#17) and libradicle's `Options::isolated` (solardev-xyz/libradicle#18) are both merged. The service's use of it is still to come |
| 4 | SOCKS has no stream isolation, so every peer shares Arti's circuits | **Decided, and partly built:** isolation per remote node ([Modes](#modes)). Heartwood change 16 is built upstream (solardev-xyz/heartwood#19, merged). The Arti isolation check (solardev-xyz/freedom-browser#964, merged into the browser's integration branch) qualified the pinned Arti live. libradicle's routing gate under `socks5` is built (solardev-xyz/libradicle#20, merged), and the service's node runs with it from `rad.start` |

### Seeding and serving

- **This is Radicle's model, unchanged:**
  - a seeded repository is announced in the node's signed inventory, unless the setting below turns that off, and served to peers that ask for it;
  - seeding happens only on an explicit seed, clone or sync, and on the default repository at start.
- **The default seeding policy is `block`** (decided 2026-11-04).
  - heartwood's default is `block`, but `config.json` can change it: `node.seedingPolicy.default` can be `allow`, and the deprecated `node.policy` and `node.scope` override it.
  - So the service forces `block` in memory, as it does the routing fields, through a new libradicle `Options` field ([Upstream changes](#upstream-changes), libradicle item 9b). That field is solardev-xyz/libradicle#28, merged, and `rad.start` passes it, the first step to start the node.
  - With it, no repository is seeded but by an explicit seed, clone or sync, and a repository that is unseeded, or removed from quarantine, stays unseeded until one.
- **Browsing through `rad:`** reads local storage and announces nothing.
- **What peers learn:** each connection receives the node's signed inventory of the repositories it seeds, tied to its node ID, which is derived from the vault. **A setting announces none** ([question 12](#open-questions), decided 2026-11-25), off by default, so announcing stays on, as Radicle works. With it on, the node's signed inventory lists no repository, so peers no longer find its repositories through it, and it still serves a repository to a peer that asks for it by name. The setting is main's (the browser's settings), which sends it as `rad.start`'s [`inventory`](#inventory); the service has the node announce none through libradicle item 9c and heartwood item 17, which also say what else stops naming the repositories it seeds. Main's setting is a later implementation step.
- **No listening socket:**
  - no inbound port;
  - after the upstream change, no control socket.

  The service controls the node through its in-process handle.

## Upstream changes

**libradicle** (v0.8.0):
1. **Policy in `Options`** (`lr:41`). This also adds `isolated: bool`: a static peer set, no `connect` peers, and a dial gate that refuses every target, around whatever gate `routing` gives ([Modes](#modes)):
   - add `control_socket: bool`, and `routing: Option<Routing>`, where `Routing` holds `proxy: Option<SocketAddr>`, `onion: AddressConfig` and the dial gate (heartwood change 11's `Gate`, which is both the resolver hook and the address policy);
   - with `Some`, `run` (`lr:757`–`793`) applies the routing to `profile.config.node` before `Runtime::init`, in memory only, overriding every routing field (`i2p` with `Drop`) and `externalAddresses`, and hands the gate to `Runtime::init`. Nothing is written to `config.json`;
   - with `None`, `config.json`'s routing applies as it does today, with heartwood's `Open` gate. The add-on and UniFFI pass `None`, so their behaviour doesn't change before the service replaces them;
   - the service always passes `Some`.
2. **Node health:** `Embedded::node_alive()`, from the node thread's `JoinHandle::is_finished` (`lr:684`, `lr:781`).
3. **No key generation at start: no change needed** since the custody decision ([Keys](#keys)).
   - The service calls only `start_with_key` (`lr:744`), which generates no key and writes nothing secret.
   - So it never reaches `start`'s key generation (`lr:700`–`720`) or its `expect` (`lr:706`).
4. **The JSON serializers move out of the add-on:**
   - Today they are written inline in each export (`napi:34`–`216` and every export's `json!`, for example `blob_at` at `napi:742`–`765`).
   - Move them to a library module that writes into any `io::Write`, so the add-on, UniFFI and the service emit the same bytes, and the service can bound the writer.
   - `readme_at` joins them.
5. **The blob header:**
   - `Embedded::blob_header(rid, revision, path) -> { oid, size }`, using `Odb::read_header`, without loading the blob's content;
   - `Embedded::read_blob_at_capped(rid, revision, path, limit)` takes the size cap, and checks it from the header before loading the blob's content. The service uses it;
   - `read_blob_at` (`lr:1263`) keeps its signature and stays uncapped, so the bindings don't change.
6. **Bounded, cancellable walks:**
   - `repo_stats` (`lr:1311`), `list_files` (`lr:1118`), `commits` (`lr:1161`), `commit` with its diff (`lr:1179`), `issues`, `patches` (`lr:1040`–`1085`) and `list_repos` (`lr:852`) take a `CancelToken` and a byte budget;
   - each charges every item as it is built, and stops with `TooLarge` when the next doesn't fit.
7. **A bounded shutdown:** `shutdown` (`lr:1343`) takes a timeout. The service exits after 5 s anyway.
8. **Features:** depend on `radicle-node` with `default-features = false` and exactly `tor`, `socket2` and `i2p` ([Features](#features-and-address-families)). Keep `no-spawn` on.
9. **An in-process import:**
   - `import_repo` (`lr:1012`) creates the repository in storage, fetches the working copy's branch into the node's namespace with libgit2's local transport, and signs the refs;
   - it replaces `rad::init`'s `git push` (`hw/radicle/src/rad.rs:107`–`120`);
   - **as built (step 4, item 15):** heartwood's `rad::init` already fetches in process (heartwood's R-13), but it writes to the working copy (a `rad` remote, `refs/remotes/rad/<branch>` and its configuration), and `import_repo` seeds, inventories and announces through the running node. So the service uses a new `libradicle::import::Import` (solardev-xyz/libradicle#33), which runs with no node: `prepare` checks everything and changes nothing (the arguments as `rad init` checks them, the branch, a path libgit2's transport takes, and a repository already in storage: `Error::Exists`); `run` builds the repository in a temporary clone (the identity, the fetch, the canonical and signed refs, the seeding policy written under the home's node lock) and moves it into place last. `import_repo` stays as it is for the bindings;
   - libgit2's configuration search paths are emptied, so no global or system git configuration applies: libradicle's `isolate_git_config` (solardev-xyz/libradicle#27). The service calls it through `process_init` (solardev-xyz/libradicle#41), which also installs the memory cap's hooks ([Pools and budgets](#pools-and-budgets)), first in `main`, before any thread starts. That call is the service's one `unsafe` block (AGENTS.md rule 6): libgit2's allocator and search paths, and SQLite's allocator, are process-wide settings with no sound safe setter. libradicle's starts call neither, so the add-on and UniFFI keep their host's paths and allocators.
   - **libgit2's owner validation** (`GIT_EOWNER`) is `process_init`'s argument (solardev-xyz/libradicle#45). Every process passes `On`, `serve` included: `serve` takes any absolute home, and the ACL walk adds G without removing the grants already there, so nothing proves the home private, and a repository another account planted in it must stay refused. On Windows the check refused every repository in a home an elevated process made where Administrators is the default owner, since the restricted token holds that group deny-only ([0010](0010-service-confinement.md)'s 2026-12-03 amendment), and libgit2 1.9.6 trusts an Administrators-owned path only when `CheckTokenMembership` finds the group enabled. The libgit2 fork's second patch (WSB-7d; `services/freedom-radicled/Cargo.toml`; upstream issue libgit2/libgit2#7529) trusts such a path when the token holds Administrators deny-only too, the rule #589 adopted for the core's own owner check (fc-sys `administrator`): an administrator account can elevate at will, and a deny-only membership is that account under UAC filtering or a restricted token. Any other owner is still refused.

9a. **The host's repository gate, and repairs with the host's key.** Found when the service was built (step 4): heartwood's gate (item 14) and its online repair (item 13) need a way in from the host.
- `Options` takes the host's repository gate. Without one, the node gets an always-open gate, as the add-on and UniFFI always have.
- `Embedded` steps one online repair unit (heartwood's `Repair::online`), signed with the key the node runs as. So after `rad.start` the service keeps no copy of the key ([The sealed release](#the-sealed-release)). Before the start, reconciliation signs with the key `rad.identity` delivered.
- `Embedded` removes a quarantined repository (heartwood's `remove_repo`): it unseeds it through the node, then deletes it with the profile's policy store and COB cache.

9b. **The default seeding policy in `Options`** (solardev-xyz/libradicle#28). Found when the service was built (step 4): heartwood loads the default seeding policy from `config.json`, so nothing else holds the node to `block` ([Seeding and serving](#seeding-and-serving)).
- `Options` takes `seeding_policy: Option<DefaultSeedingPolicy>`.
- With `Some`, `run` sets it on the node's configuration, in memory, just before `Runtime::init`: after the profile is loaded, with the deprecated fields' override, and after the routing. It sets it on the profile too, so that libradicle's own policy reads agree with the node. Nothing is written to `config.json`.
- With `None`, `config.json`'s policy applies, as today. The add-on and UniFFI pass `None`.
- The service passes `Some(Block)`.

9c. **The inventory mode in `Options`** (solardev-xyz/libradicle#43, merged into `integration/rust-core`). Built for the inventory setting ([Seeding and serving](#seeding-and-serving)): heartwood reads its mode (item 17) from `config.json`, so nothing else holds the node to it.
- `Options` takes `inventory: Option<InventoryMode>`.
- With `Some`, `run` sets it on the node's configuration and on the profile, in memory, as item 9b's policy is. Nothing is written to `config.json`.
- Under `None`, whether forced or `config.json`'s, `relay` is forced to `never` too, in memory: a second safeguard, since heartwood's mode relays nothing already.
- With `None` for the option, `config.json`'s mode applies, heartwood's default `Announce` unless it says otherwise. The add-on and UniFFI pass `None`.
- The service passes `Some` at every start, with `rad.start`'s [`inventory`](#inventory).

9d. **A clone bounded by its budget** (solardev-xyz/libradicle#50, merged into `integration/rust-core`; the service pins it after radicled 0.4.2). Built for main's 15-minute clones ([Deadlines](#deadlines)), whose threads heartwood's unbounded waits could hold for nearly twice that:
- `clone_repo_with`'s budget, `overall_timeout`, starts with the call. Each step that waits on the node's reactor (its seed, `seeds_for`, `sessions` and each fetch) runs on a thread of its own, and is waited for within what is left of it. Past it, the clone answers `Error::Timeout`, whichever step it was at, and sends nothing more. heartwood's fetch timeout is cut to what is left when it is sent (`FetchPolicy::attempt_timeout`).
- While a step waits, the token is checked every `CANCEL_SLICE` (50 ms).
- At most `CLONE_WAIT_LIMIT` (16) of the clones' calls wait at once, apart from `NODE_WAIT_LIMIT`'s 8. Past it a clone's step isn't sent: `Error::CloneBusy`.
- `NodeWait::clone` marks the clones' calls in `waiting_on_node`.
- heartwood is unchanged: a step the clone let go of goes on until heartwood answers it, and stays listed until then.

9e. **heartwood #36 pinned** (solardev-xyz/libradicle#51, merged into `integration/rust-core` as 1037d090; the service pins it after radicled 0.4.2). libradicle's code is unchanged. Every heartwood pin moves to 4d348eb2 ([item 18](#upstream-changes)), and a test stops a node with `shutdown_within(3 s)` during a local peer's gossip burst: it answers `Asked::ThisCall`, `ThreadEnd::Stopped` and `HomeLock::Released`. At the previous pin the node's thread was still running at the deadline.
- **Found then, fixed since** (solardev-xyz/libradicle#52, [item 9f](#upstream-changes)): during a burst, `connect_seed_book` could under-count. heartwood's event emitter silently drops a subscriber whose channel is full (8,192 events), and an inventory burst fills it. `Handle::connect` then answered `ChannelDisconnected` for a dial that had probably connected, and the report listed it as a failure (`command channel is not connected`, or `the node's events ended`). It never claimed a false success, and heartwood kept the session. Seen in 3 of 8 measured runs, each of which still reached its 4 seeds.

9f. **A dropped subscription isn't a failed dial** (solardev-xyz/libradicle#53, merged into `integration/rust-core` as f6dd07ae; the service pins it after radicled 0.4.3). It fixes libradicle#52, item 9e's under-count. libradicle#54, merged before it, bumps serde and serde_json in libradicle's own lockfile only. heartwood stays at 4d348eb2.
- **`dial_seed` takes a subscription that ends as no answer:** `connect`'s `ChannelDisconnected`, or its own wait's end. The session's state answers instead, as it already did after a `Connected` answer: connected, the dial is; disconnected or no session, it failed; connecting, it subscribes again and waits within what is left of its budget.
- **Connected only when the state says so.** Nothing else counts as success, so the report still never claims one falsely.
- **Bounded by its deadline:** each look at a connecting state checks the deadline before any new subscription, so a run of bursts that drops each new one can't hold a seed worker past its budget. A session still connecting at the deadline is a failure ("still connecting").
- **A stopped node still fails the dial,** at once, since its sessions can't be read.
- **Tests,** in libradicle (`src/seams.rs`, behind its test-only seams): a real overflow of the node's emitter during four dials, answered from the sessions; consecutive drops ending at the deadline without a third subscription; a dial failing as the node stops. The service's own tests don't reproduce the overflow: that needs a dial held between its subscription and the reactor's turn, which only libradicle's seams can do.

9g. **libgit2 1.9.8** (solardev-xyz/libradicle#55, merged into `integration/rust-core` as 612c6d90; the service pins it after radicled 0.4.4). libgit2-sys 0.18.7+1.9.6 → 0.18.9+1.9.8: libgit2's security releases 1.9.7 and 1.9.8 (checkout and `git_apply` writing through symlinks, which the service never calls; truncated pack and zlib input, which a read can reach depending on the object: a packed object through the pack's delta and inflate paths, a loose one through the loose object's inflate, and never both). libgit2-sys stays on 0.18, not 0.19 (libgit2 2.0). heartwood stays at 4d348eb2.
- **`process_init`** accepts libgit2 1.9.8 only. `git_allocator`'s headers are unchanged since 1.9.6.
- **`tree_held`** charges the set of names that 1.9.8's tree parse holds while strict object validation, libgit2's default, refuses a tree that names an entry twice. A tree's charge goes from about 4.4 to about 5.7 times its size. A read of such a tree now fails.
- **The service's own libgit2-sys patch** (`Cargo.toml`'s `[patch.crates-io]`) moves to solardev-xyz/git2-rs `freedom/libgit2-sys-0.18.9`. Its libgit2 submodule is solardev-xyz/libgit2's branch of the same name: v1.9.8 with the same two Windows commits, whose upstream issues are still open.

**heartwood** (the `freedom/embed` fork):

10. **An optional control socket:**
    - `Runtime::init` takes `Option<PathBuf>` (`runtime.rs:202`–`249`, bind at `344`–`359`);
    - `Handle::shutdown` must not need to connect to the socket (`runtime/handle.rs:355`–`374`).
11. **The dial gate:**
    - resolve names through the host's resolver hook on a resolver thread, with a deadline, rather than on the reactor (`wire.rs:1146`–`1153`). The service's hook is the system resolver in `direct` mode, and Arti's `RESOLVE` in `socks5` mode;
    - apply the address policy to every answer, and connect to a checked address. Through the proxy, that is a SOCKS `CONNECT` to the IP literal (`Wire::dial`, `wire.rs:1089`–`1172`);
    - treat a failed, empty or wholly refused answer as an error that fails the dial, never as a reason to hand the proxy the name;
    - route onion names to the proxy as names, through a separate, explicit path;
    - blame each failed dial on its side. The node's own failures count nothing against the peer: its policy refusing the address, no resolver free, or an onion or I2P name with no route. The peer's do: a name that doesn't resolve, or an address that can't be reached;
    - apply the same policy where announced addresses enter the address book.
12. **Errors, not panics:**
    - in the reactor's policy-store calls (`hw/radicle-protocol/src/service.rs:863`–`896`, `1185`, `1556`, `1641`, `2066`);
    - in start-time configuration checks (`service.rs:566`, `service/gossip.rs:12`–`16`, `runtime.rs:163`–`165`).

    A failure there should stop the node with an error the host can see.
13. **`Storage::reconcile`,** the procedure in [Reconciliation](#reconciliation). It is built as `radicle::storage::git::reconcile`:
    - `driver::run` is `Storage::reconcile`;
    - `driver::Repair::online`, stepped one unit per call, is `reconcile_repository(rid)`;
    - `driver::Watch` is the watchdog's hook;
    - `quarantine` holds the record and `remove_repo`, `state` the progress, and `cache` the rebuild.

    It does:
    - typed recognition of temporary clones (`<RID>.tmp`, legacy `<RID>.lock`) and ref lock files, with no symlinks followed;
    - validation of every namespace the marker names, and re-signing of the running identity's, with a signer the host passes in (the key from `rad.identity`), since the node isn't running yet. A namespace whose node ID isn't the signer's is never signed;
    - a COB cache rebuild in batches into a staging table, with durable checkpoints and atomic publication. Each COB loads as heartwood's own load loads it, but strictly for what the store fails to read. What heartwood leaves out as the history's is left out, never quarantined, and what it leaves out of the COB's own history is reported (`cache::LeftOut`; solardev-xyz/heartwood#35): not a commit that isn't a change, nor another COB's history among the tips;
    - progress state written in the same transactions as the work, bound to each repository's input version and to each namespace check's signing authority, with an in-progress record for every unit;
    - namespace checks in units of 1,024 refs, with checkpoints;
    - a cancel token and a deadline checked between units;
    - a `quarantine` table with its two kinds, and `remove_repo`;
    - `reconcile_repository(rid)` for the online repair, one unit per call;
    - a hook that tells the host's watchdog of each unit as it starts and ends;
    - a report of what it changed, and an error that names anything it couldn't repair.
14. **The repository gate:**
    - a per-repository state (`open`, `repairing`, `quarantined` with its kind) that the host sets;
    - heartwood consults it before every fetch, the automatic retries of seeded repositories included (`hw/radicle-protocol/src/service.rs:765`–`772`, `2486`–`2538`), and before every COB cache update;
    - before refs and inventory announcements (`service.rs:1967`–`1968`, `2131`, `2394`). That covers every one the node sends of its own: a new refs announcement, a stored one replayed to a peer that subscribes, a peer's initial inventory, and each inventory announcement;
    - before serving a repository to a peer (`hw/radicle-node/src/worker.rs:243`–`258`);
    - a deferred fetch runs once its repository reopens.
    - **Each consultation holds a pass** for its purpose (mutate, serve, announce, or inventory) until the work it admits is done or queued. Closing a repository returns once the passes its new state doesn't permit have dropped. So a close that has returned is never overtaken by work admitted before it.
15. **A static peer set takes no bootstrap nodes:** `Runtime::init` adds Iris and Rosa only for a dynamic peer set, so an `isolated` node's address book holds no one (built: solardev-xyz/heartwood#17, merged).
16. **SOCKS5 with credentials** (built: solardev-xyz/heartwood#19, merged):
    - an RFC 1929 state machine for `Wire::dial`: a greeting offering username/password (method `0x02`) only, the subnegotiation, then `CONNECT`, with strict, length-bounded reply parsing;
    - with a password derived per remote node ID from a per-process secret ([Modes](#modes), stream isolation): HMAC-SHA-256 of the node ID under a 128-bit secret;
    - asked for by the dial gate's `isolates_streams`, `false` by default, which libradicle's routing gate sets under `socks5`;
    - it replaces cyphernet's `proxy::socks5::Socks5` (`socks5-client` 0.4), which offers no authentication.
17. **The inventory mode** (built: solardev-xyz/heartwood#33, merged into `integration/rust-core`): `InventoryMode`, `announce` (the default, as Radicle works) or `none`, in the node's configuration (`node.inventory`). Under `none` the node:
    - sends an empty signed inventory, at each connection and at each change, with the timestamp the full one would have, so that peers drop the routes an earlier inventory of this node gave them (the user's decision, 2026-11-28);
    - sends a subscription filter that matches every repository, where the filter would otherwise name the ones it seeds;
    - makes no refs announcement after a fetch;
    - relays and replays no other node's announcement, whatever `relay` says. Of its own stored announcements it replays only an empty inventory, its own namespace's refs (which name the repository written to, as below) and its node announcement, each subject to the repository gate;
    - announces the refs of no namespace but its own;
    - still announces the refs of its own writes (an issue, a comment, an import), which name the repository written to, so that what the user writes reaches other nodes;
    - still serves a repository it seeds to a peer that asks for it by its RID.

    When announcements happen, as opposed to what they name, still shows: the coordinator accepted that.
18. **A stop in the first gossip window** (built: solardev-xyz/heartwood#36, merged into `integration/rust-core` as 4d348eb2; pinned through libradicle item 9e after radicled 0.4.2; freedom-core #612):
    - **No proof of work on receipt:** a received seed's node announcement is stored with work 0. heartwood hashed it (scrypt with N = 2^15, r = 8, 32 MiB, about 70 ms in release) on the reactor's thread for a value nothing reads back, and nodes solve their own announcement to target 0;
    - **a stop preempts the reactor:** `Controller::shutdown` sets a flag, which the reactor reads between events, outbox items and commands, and the wire between frames. What was taken before it is applied whole. Commands queued behind it are dropped, and their callers see their reply channel closed;
    - a fetch the worker pool doesn't take fails, with no stream left open and no `Open` sent (a bug from before #36).

## Where the code lives

**Decided (the user, 2026-10-22): the first option,** as for 0007. The others are kept as the reasons for that choice.

1. **This repository, `services/freedom-radicled`, its own Cargo workspace** (chosen):
   - it shares `fc-protocol` and 0007's service skeleton;
   - it has its own lockfile and `deny.toml`. libradicle's lockfile, which also covers its add-on and UniFFI bindings, has 453 packages, including vendored libgit2 (C; GPL-2.0 with a linking exception, which the notices must carry) and bundled SQLite;
   - heartwood comes from `solardev-xyz/heartwood`, which `deny.toml`'s organization allowlist covers.
2. **A member of the core's workspace:** rejected, for 0007's reasons.
3. **Upstream libradicle,** as a binary beside `napi/` and `uniffi/`.
   - **For:** the closest home.
   - **Against:** the frame protocol, lock and supervision contract are Freedom's, and this repository's lack of a license blocks depending on `fc-protocol`.
4. **A new repository:** not chosen. Moving later would be a new decision.

**Scope of the separation:**
- A separate workspace separates dependency resolution and advisory gates. It is not supply-chain isolation: build scripts and proc macros still run with the build host's authority.
- So each service builds in its own disposable CI job and checkout, with its own caches and artifact names, and read-only credentials.
- Publishing runs no dependency code. The service release can't supply or overwrite core artifacts.
- Changes to the shared `fc-protocol` pass the core's own review and tests.

## Migration

### Tests first

- **One contract suite over `radicle-embedded.js`'s 30 exports,** in freedom-browser. It runs against:
  - the fake add-on, as today;
  - the real v0.8.0 add-on, in CI's `radicle-addon-load` job;
  - then against the service.
- **Golden vectors:**
  - **The fixture repository** has two commits, and contains:
    - a binary file;
    - a non-UTF-8 text file;
    - a 70 MiB file;
    - an empty file;
    - a symlink;
    - issues and patches with comments.
  - Every read export's output on it is recorded from the v0.8.0 add-on, including the README composition. The service must match every byte.
  - The deliberate differences are:
    - the 70 MiB blob (`too_large`);
    - the error codes (the same message text, a code alongside).
- **The handlers:**
  - **`/raw/`:**
    - 200, and 206 for `bytes=0-9`, `bytes=5-` and `bytes=-10`;
    - an end beyond EOF, clamped;
    - 416 for a start beyond EOF;
    - a zero-length blob: 200 with no range, 416 with one;
    - `HEAD` with and without a range;
    - the inert-type headers;
  - cancel mid-body, a paused reader, and admission's 503;
  - `rad:`'s shares: a tab past its share waits while another tab's read runs; turns; a page's worker kept within its tab's share; a refused share's 503; a `rad:` body paused 60 s cancelled, a `radapi:` one kept;
  - the service exiting mid-body;
  - private partitions refused for writes, sync, and seeds while Allow seeding from private windows is off; with it on (its later step), an explicit seed from a private window works as a normal window's and stays after the window closes, while sync, other clones, COB writes and `importRepo` stay refused.
- **Composed outputs:** `readme_at`, `repo_meta`, `repos_meta`, `issues_page` and `patches_page` (with each `status` and page bound), `node_info`, and the re-serialized `issue`, `patch`, `remotes` and `repo_stats`, each recorded from main's code at the reference and matched byte for byte.
- **`node_info`'s three contracts,** with vectors from `serveNodeApi` and `getConnections` at the reference:
  - `status` succeeds and enumeration fails: `/` answers 200 with its `version` and `mode`; `/api/v1/stats` answers 503 with the error; the manager reports `reposCount: null`;
  - `status` fails: `/` and `/api/v1/stats` answer 503, and the manager reports `GET_CONNECTIONS_FAILED`.
- **Admission and routing, one test per new op** (`readme_at`, `repo_meta`, `repos_meta`, `issues_page`, `patches_page`, `node_info`):
  - it is routed from its handler path or caller;
  - it is admitted through the read pool's queue with its deadline, and refused `busy` past the queue;
  - the COB pages are fenced during a repair and under quarantine.
- **JSON results:**
  - 4 concurrent maximum-size results with slow consumers: the output budget holds, and main holds one ring per stream;
  - a blob of 6 MiB of NUL bytes, whose escaped JSON would be 36 MiB: `too_large`, stopped while it was being written;
  - a history walk past its byte budget: `too_large`, stopped while it was being built;
  - collected results over their caps, and over the 16 MiB collection budget: `too_large`, then `busy`;
  - an aborted collecting call releases its bytes;
  - a scope paused with a 3 MiB result, then aborted: its allowance stays reserved until the callback settles, and a new call can't use it;
  - the budget tests include the composed issue and patch endpoints, and the callers outside the handlers: the manager, the provider, the GitHub bridge and `cob-service.js`.
- **Deadlines:** a read queued past its deadline never starts; a read waiting for a reservation past its deadline gets `deadline`; a paused body after the head is never timed out by the service.
- **Writes:**
  - a failure injected at each durable stage of a COB write (the object, the ref, the sigrefs, the cache, the announcement), and on each terminal path (error, panic, cancel, deadline, shutdown, kill): every result after the boundary is `outcome_unknown`;
  - after a restart, the issue is either absent or complete, signed and cached;
  - queued writes that are cancelled or expired never run;
  - the writer slot stays held until the call returns.
- **Import:**
  - a kill and the deadline during an import, then the service's start: reconciliation handles the partial repository, and the import process leaves no process behind;
  - an import whose working copy has hooks and a `url.*.insteadOf` configuration: none of it runs or applies;
  - the import process's own cases, its roots, its confinement and its admission after `rad.reconcile`, as [0010](0010-service-confinement.md)'s Tests list them.
- **The dirty marker:**
  - a failure injected after a COB ref and before its sigrefs, then an ordinary `rad.shutdown` and a restart: the marker stays, and the restart repairs;
  - a shutdown while a timed-out writer is still running: the marker stays;
  - an `outcome_unknown` write, then reads of its repository: 503 until the online repair is done;
  - a unit of the online repair that fails with an error: the repository is quarantined persistently and at once. Its COB reads answer `quarantined`, and other repositories keep working;
  - a clean run: the marker is cleared, and the next start skips the full repair.
- **The bound:**
  - **one repository whose cache rebuild alone takes longer than 315 s:** each attempt advances its checkpoint, and a retry completes;
  - **a healthy unit near the cutoff:** a unit starting at 239 s and taking 29 s, then the partial batch's commit. The reply is `deadline` before 300 s, main doesn't kill, and the retry treats nothing as interrupted;
  - **removal bound to its record:** remove quarantine A, clone the same RID again and add local work, then deliver A's delayed removal. It answers `not_quarantined`, and the new data survives. A cancel or failure between each pair of removal steps keeps the record, and a retry with the same `qid` completes;
  - **a repository with a COB that never finishes loading:** after two attempts end during it, the repository is quarantined. The node reaches `RUNNING`, its COB reads answer `quarantined`, and its file reads still work;
  - **a kill between a batch's work and its commit:** the progress state doesn't claim the batch, and the retry redoes it;
  - **at `RUNNING`:** no progress state is left;
  - **an online repair:** it runs one unit at a time between other writes.
- **Units and the watchdog:**
  - **a COB that never returns during an online repair:**
    - `rad.stats` stays answered, and shows the unit's elapsed time;
    - the watchdog ends the process within 30 s;
    - the restart's reconciliation retries the unit and overruns again;
    - the next start quarantines the repository;
    - writes to another repository resume between units, and after the restarts;
  - **an oversized namespace check (100,000 refs):** it advances in units of 1,024 with checkpoints. A namespace unit that never finishes reaches quarantine after two process ends;
  - **every unit kind** leaves an in-progress record that the next start finds.
- **The repository gate:**
  - **a peer update during a repair,** both to an already-staged COB and adding a new one: the fetch is deferred, then applied after publication. The published cache keeps both changes;
  - **after a restart,** an automatic fetch of a quarantined repository is refused;
  - **unseed, then seed again:** the gate stays shut, and only Remove opens it, after the data is deleted;
  - **a `namespace` quarantine** isn't served or announced, and its reads answer `quarantined`. A `cache` quarantine keeps its file reads;
  - **other repositories** stay usable during a repair and under a quarantine.
- **Diagnostics:** `rad.reconcile` reports at most 16 entries, and `rad.quarantine_list` pages through 100 quarantined repositories, 64 at a time.
- **Reconciliation:**
  - a kill between a COB ref and its sigrefs: the namespace is re-signed;
  - between the sigrefs and the cache: the cache is rebuilt;
  - during a first clone: `<RID>.tmp` is removed;
  - a symlinked `<RID>.tmp` and an unknown extension: left alone;
  - an owned ref pointing at a missing object: the repository is quarantined (`namespace`) persistently, with nothing deleted. Its reads answer `quarantined`, it isn't served or announced, and other repositories work;
  - **a COB history heartwood leaves out,** at a dirty start, nothing quarantined, as built in heartwood's tests and `tests/reconcile.rs`. Each time the cache equals heartwood's own `write_all`:
    - another identity, not a delegate, opens an issue whose root change labels it, as heartwood's own issue `696fb92a` does. The issue is left out of the cache, logged and counted, and the node runs;
    - a later change that doesn't apply, or whose signature doesn't verify, or that doesn't parse, is left out with its branch;
    - a commit that isn't a change among a COB's tips or parents is left out unreported. A root that names one as a parent, as heartwood's older patches do, has no row;
    - another COB's tip is never applied;
  - **a COB the store doesn't read:** a commit its tips reach no longer matches its hash, or isn't there, or a revision a change names no longer matches its hash, or its commit, tree or document isn't there, for a root or for a later change, and so for a merge's commit a change names as a parent. The repository's cache is quarantined, with the evidence kept. An identity revision or a merge's commit a change names past its parents, absent, and a revision with no document, are left out as heartwood leaves them out;
  - an unreadable cache database (home-level): `recovery_failed`, with nothing deleted.
- **Identity changes:**
  - stop → wipe and key-file removal by the core → restart, including a failed write; no key file is written;
  - with an independently running service holding the gate: `lock_held`, and no file touched;
  - core recovery while the gate is held: `pending_recovery`, then completion once the service stops.
- **Keys:**
  - **a lock while the node runs,** manual and automatic: the node stays `RUNNING` and connected, and a COB write after the lock still signs;
  - **a start while the vault is locked,** at launch, as a crash restart and after a policy change: main spawns nothing until `vault.unlocked`, then the node starts. Nothing on a profile with a vault ever leads to a throwaway key;
  - **the lock boundary:**
    - a lock between `rad.hello` and the seal, and one during the derivation, before the reply is handed to the core's writer: `vault_locked`, nothing returned, the process is shut down, and the start waits;
    - a lock just after the core hands the reply to its writer, before main reads it (a test hook), and one after main reads it, before `rad.identity`: the start completes;
    - a lock during `rad.reconcile`, through a repair that runs for minutes, and one during `rad.start`: the start completes, and the node runs. A running node's behavior is unchanged;
  - **a key file present:** a file, a symlink and a dangling symlink at `keys/radicle`. `rad.identity` answers `key_file_present` before it opens the ciphertext, and the process exits. One placed between `rad.identity` and `rad.start`, through a test hook: `rad.start` refuses;
  - **ciphertext only through main:** with a test vault whose derived key is known, a recorder on both pipes and on main's log finds the key's bytes nowhere, raw, in base64 or in hex. Main sees the recipient, `enc` and the ciphertext;
  - **the seal:** RFC 9180's test vectors for the suite. A ciphertext sealed to another process's recipient, a tampered one, and one from an earlier start: `bad_sealed_key`, then the exit. A second `rad.identity`: `invalid_argument`. `nodes.seal_radicle_key` from `chrome`: `forbidden`; with no vault: `no_vault`; locked: `vault_locked`; a lock during the call: `vault_locked`, with nothing returned; a low-order recipient: `invalid_argument`;
  - **the throwaway key is never written:** on a profile without a vault, after a start, reads, a clone and a stop, no file under the home or the service's `HOME` holds the key's bytes, and `keys/` holds no key. Each start has a new node ID. COB writes and the import answer `needs_vault`, in main and in the service;
  - **vault changes without a restart:** a vault created, locked and unlocked, and deleted, each while a node runs. The DID main shows and its write admission stay the generation's: a throwaway node keeps refusing writes after a vault is created, and a derived node keeps admitting them after a lock and after a delete. The derived DID is shown only as the next start's. Then a restart: the derived identity after a create, a throwaway one after a delete;
  - **the switch:** a home with the core's derived key file, and one with libradicle's random key. `key_file_present`, the switch, then a start: with the derived key, the DID is the file's. A crash before the journal commit, after it, after the marker's install, and after each removal: recovery finishes the switch, and the next start succeeds. No start ever runs with the file present. A key file whose public key can't be read: `node_identity_corrupt`, and nothing is touched;
  - **a dirty home across an identity's loss:** identity A commits a COB ref and is killed before `rad/sigrefs`. Then:
    - A's vault is deleted, and the next start uses a throwaway key;
    - or the vault is replaced by another, without a wipe, and the next start uses its derived key;
    - or, the first switch from a generated identity: the add-on, running as libradicle's key, is killed in the same place, then the switch runs, and the next start uses the sealed key or a throwaway one.

    Each time, the reconciliation checks A's namespace, quarantines the repository as `namespace` with every byte kept, writes no key file, and signs nothing with the new key. The marker then names only the running identity, and a clean stop clears it. With A's vault kept or restored instead, or with the core's derived key file before the switch, the start runs as A and re-signs;
  - **a resumed check across a key change:** a check of A's namespace cut off by the deadline while A runs, then a start under another key. The check starts over, and doesn't sign;
  - **successive throwaway keys:** A's vault deleted, A's refs unchanged, and a namespace check of A that needs several reconciliation deadlines. Each Retry runs a fresh throwaway key, and each continues from the last checkpoint. The check completes, or quarantines the repository as `namespace`, within a bounded number of retries, and A's key is never recovered or used;
- **Progress:** more than 16 failed candidates with a paused writer, then a cancel: the summary counts every failure, the terminal `cancelled` arrives, and memory stays bounded. Also an oversized `reason`, and a summary whose reasons are NULs and backslashes: the encoded event stays within 4 KiB, cut at character boundaries.
- **Rust tests through the binary,** with test hooks behind a feature:
  - the lock and `hold-lock`;
  - parent death;
  - a failed start that exits;
  - a panic in a read (`internal`, others unaffected, no payload in the log);
  - a killed node thread (exit 70);
  - the 5 s shutdown;
  - a stop sent once a loopback peer's gossip burst, delayed past `rad.connect_seeds`' reply, has its first seed in hand, each seed slowed at the gate by a test hook: exit 0, the node stopped cleanly and the marker cleared, before the burst is handled (#612, `tests/gossip_burst.rs`);
  - 0007's stream cases;
  - the memory cap's fail-stop, as [0010's tests](0010-service-confinement.md#tests) list it: with the cap lowered, a Rust allocation and a libgit2 one past it each end the process, the libgit2 one with exit 71, and no request is answered with an out-of-memory error. As built (`tests/memory.rs`), with the cap at 256 MiB by a test hook: a Rust allocation of 512 MiB in a request's handler aborts the service, unanswered; the import process's fetch of a 512 MiB object exits 71, the import unanswered and the marker kept; on Linux, an import whose working copy's pack a sparse hole makes 768 MiB, mapped whole and read-only, is proven; and the backstop: libgit2's `GIT_ERROR_NOMEMORY` reaching a read ends the service with 71, unanswered, while `GIT_ERROR_ZLIB` is the read's `failed`; and with the heap exhausted, every block the allocator would give taken under the cap, first thing in `serve` while the process has one thread, the backstop still exits 71 with its fixed line (in `rad.identity`'s handler, a thread still starting could end the process first: freedom-core #607).
- **Network:**
  - a SOCKS recorder and canary, as 0007: in `socks5` mode no direct peer socket;
  - 0007's SOCKS fixture with `RESOLVE`:
    - a name that resolves to loopback;
    - an answer that changes between checks;
    - an empty answer, and an answer whose every address is refused. In both, no `CONNECT` carries the name;
  - `.onion` refused in `direct`;
  - a test peer announcing loopback and private addresses, and the IPv6 forms that embed them (0007's embedded-IPv4 cases), none of which is dialled;
  - I2P addresses, which decode, and are never dialled;
  - a `config.json` with a conflicting proxy, an onion `Forward` and an I2P route, which change nothing;
  - in `direct` mode, one lookup per connection, connected to the checked address;
  - the inventory setting, with a test peer (`tests/network.rs`): under `"none"`, no repository the node seeds reaches the peer, in its inventory, its routes or the refs it fetched; the peer's fetch by RID is served; the refs of the node's own write still arrive. With `inventory` absent or `"announce"`, all three are named, as before. Turned on after a start that announced, the peer drops the node's route. An unknown value is refused (`tests/start.rs`).
- **Live:** the packaged `nodes.spec.js` Radicle leg, re-pointed at the service.

### Parity

| Item | Today | The service |
|---|---|---|
| start | `Embedded::start({ home, alias: 'FreedomBrowser', listen: [] })` in main | `Embedded::start_with_key` with the same options and the key from `rad.identity`, in the service, after reconciliation |
| key | `keys/radicle`, loaded in main | no file: the derived key, sealed by the core to the service at each start; a throwaway key on a profile without a vault ([Keys](#keys)) |
| read results | the add-on's JSON text | the same bytes, from the shared serializers |
| README | composed in main from `tree_at` and `blob_at` | composed in the service; the same bytes |
| errors | `{"error": message}`; 404 by message test, else 500 | the same bodies and statuses; a code alongside |
| clone progress | JSON strings through a ThreadsafeFunction | the same strings in `rad.progress` events, with failures beyond 8 folded into a summary |
| `cancelClone` | a token found by RID | `cancel` of that clone's request; the same timing |
| start-up network | `connectSeeds(15000)`, then the default-repository clone | the same |
| alias | `config.json` `node.alias` | the same file, rewritten under `hold-lock` |
| import | `git push` from the working copy, which gains a `rad` remote | a libgit2 fetch in the import process; the working copy is untouched |

### Gates

Measured against the add-on on linux-x64, macOS arm64 and win-x64:
- the median `rad:` metadata read (`repo_info` plus `tree_at` on the fixture) may be no more than 5 ms slower;
- the median time to the last byte of a 1 MiB text blob through `/blob/` may be no more than 10 ms slower.

### Rollback

- **There is none in the build.** The add-on was removed before a stable release (freedom-browser #1415, [Amendments](#amendments)): `freedom-radicled` is the only Radicle path in every build, with no `FREEDOM_RADICLE_BACKEND` and no dev fallback.
  - Gone with it: the add-on, its fetch and build scripts, its packaging and its `check-binaries.js` rule.
  - Until then, the dev fallback ran under `hold-lock`, and only on a home that still had `keys/radicle`: on a home without one, its `start` would have generated a key file of its own (`lr:700`–`720`), so main refused it there.
- **The switch is one-way.** The home's other files keep their format, but a build from before this design finds no `keys/radicle`:
  - its add-on generates a random key file at start (`lr:700`–`720`), so the node runs as a new identity, with a key at rest again;
  - getting the derived identity back there takes a re-injection, which wipes `node/`, `cobs/` and `storage/` first, as `injectRadicleIdentityNow` in `identity-manager.js` does.

  So no release rolls back past the switch to the add-on. Once the service has shipped, fixes go forward.

## Bounds

| Budget | Bound | Exhausted |
|---|---|---|
| handshake; `rad.identity`; `rad.reconcile`; `rad.start` | 10 s; 30 s after the handshake; 300 s, checked between COBs; 30 s | kill; the process exits; error, and the process exits (Retry continues from the checkpoints) |
| a start on a profile with a vault, while it is locked | no process, so nothing to bound: main waits for `vault.unlocked` | — |
| every repair unit | its work limit, and 30 s by an independent watchdog, at startup and online | exit 70 with the record kept; a unit in progress when two processes ended quarantines its repository |
| the writer during an online repair | one unit at a time, at most 30 s | other repositories' writes run between units |
| quarantine diagnostics | 16 entries in `rad.reconcile`'s reply; 64 per page of `rad.quarantine_list` | the next page |
| shutdown | the service exits within 5 s of `rad.shutdown`; main kills at 10 s | kill |
| exit after stdin EOF | 5 s, a watchdog thread | `std::process::exit` |
| lock contention | 5 s of retries, for the service, the core and `hold-lock` | exit 75; `lock_held` |
| restarts | 0.5 s, 2 s, 10 s; three crashes in 60 s | stop, and "Restart Radicle" |
| child processes | none | — |
| read pool | 4 threads, 320 queued; 60 s to the head, queue and reservation waits included | `busy`; `deadline` |
| network pool | 8 threads, 16 queued; `timeout_ms` (a `u32`) + 30 s; a clone's budget its `timeout_ms`, cut to the deadline | `busy`; `deadline`, with the slot held until libradicle returns: a clone's for at most its budget; `rad.connect_seeds`' for good if the reactor never answers its first sessions call |
| a clone's calls on the node | 16 waiting at once (`CLONE_WAIT_LIMIT`), heartwood's fetches past their clones included | `busy` |
| write queue | 1 at a time, 16 queued; 60 s; the slot held until the call returns | `busy`; `outcome_unknown` once started |
| the import process | one import; `rad.reconcile`'s 300 s, then 300 s from the import's admission ([0010](0010-service-confinement.md)) | the process exits (70); `outcome_unknown` once started |
| the import's roots | at most 16; alternates to libgit2's depth (5); a `.git` file, `commondir` or alternates file of at most 64 KiB | `unsupported_layout` |
| output budget | 256 MiB by reservation; a blob ≤ 64 MiB (128 MiB reserved while loading); a JSON read ≤ 64 MiB with ≤ 32 MiB of JSON | the read waits within its deadline; `too_large` per read |
| progress events | per clone, ≤ 10 unwritten of ≤ 4 KiB encoded, plus the terminal; one more in the connection, shared; failures past 8 are summarized | the summary grows its count, not its size; reasons are cut |
| streams | 0007's: a 128 KiB window, 64 KiB frames, one 128 KiB ring per stream in main | the service waits for credit |
| collected results in main | per call: 64 KiB, or 3 MiB for the lists, charged at five times the JSON; 16 MiB in all, held until the scope's callback settles, even after an abort | `too_large`; `busy` after 5 s |
| other callers in main | 64 outstanding, 64 waiting | `busy` |
| admission in main | shared with dweb fetches: 256 active, 512 waiting | 503 |
| health | `rad.stats` every 5 s; main's watchdog at 20 s | kill |
| `rad.stats` | inline; one reply of at most 4 KiB; NAT64's prefixes and failures at most 16 each; the peers counted once a second | the lists are cut |
| heartwood internals | not bounded by the service ([Pools and budgets](#pools-and-budgets)) | the process's safety cap on private memory, not on read-only or shared maps: about 2 GiB on Windows (the job's limit) and Linux (`RLIMIT_DATA`), none on macOS (question 10); past it any allocation's failure ends the process (an abort, or exit 71), and main restarts it as after a crash |

## Deviations

| ID | Today | After | Effect |
|---|---|---|---|
| `crash-domain` | the node runs in main | a separate process | a Radicle fault ends Radicle only |
| `auto-restart` | none | 0.5 s, 2 s, 10 s; three in 60 s stop | brief outages heal on their own |
| `home-lock` | the control-socket bind | an OS lock, taken by every Freedom writer before it touches the home | a second owner fails at start (75); the core never writes under a running node |
| `network-fs` | any filesystem | a network filesystem is refused (74) | Radicle doesn't start there |
| `failed-start` | handled in main's process | the process exits after replying | nothing of a failed start survives |
| `reconcile` | an interrupted write stays as it was left | a dirty marker; bounded, resumable repair units under a watchdog; an online repair after an uncertain write; a repository gate inside the node; quarantine for a repository that can't be repaired, until it is removed | writes are absent or complete after any interruption; a repository's COB reads answer 503 during its repair or quarantine; a quarantined repository isn't fetched |
| `control-socket` | `node/control.sock` is bound | none | the `rad` CLI can't attach to Freedom's node |
| `import-in-process` | `git push` from the working copy, which gains a `rad` remote | a libgit2 fetch; the working copy is untouched | no child process, and no git configuration from outside the service |
| `blob-api` | text as lossy JSON; binary dropped | `/raw/` with raw bytes, Range, length, ETag and inert types; `/blob/` unchanged | images and downloads work; the JSON endpoint is the same |
| `size-caps` | no limit | blobs ≤ 64 MiB (`rad.blob`), ≤ 16 MiB as JSON (`blob`, `blob_at`), JSON ≤ 32 MiB, built data ≤ 64 MiB per read; every JSON read's walk at the add-on's 16 MiB of items and 16 MiB of loads, but `repo_meta`'s `repo_info` at 8 MiB | 413 beyond |
| `rad-admission` | no admission or abort for `rad:` and `radapi:` | dweb admission; aborts cancel; `rad:` reads in per-tab shares of the read pool, and a `rad:` body cancelled after 60 s without a pull | 503 under extreme load; aborted reads stop; one page can't hold every read thread |
| `read-deadline` | none | 60 s to the head | a read stuck before its head gets 504 |
| `read-concurrency` | reads serialized by one mutex | 4 concurrent | reads don't queue behind each other |
| `outcome-unknown` | a write that failed after starting reports its error | any started write that isn't proven is `outcome_unknown`, never retried | pages check before writing again |
| `progress-summary` | every progress event is delivered | failures beyond 8 fold into a summary; the terminal is reserved | the same outcome, fewer events in a burst |
| `key-custody` | `keys/radicle`, an unencrypted file, loaded in main | no key file: the core releases the derived key at each start, sealed to the service, and main relays only ciphertext; the switch removes the old file | no Radicle key at rest |
| `locked-start` | the node starts at launch whatever the vault's state | on a profile with a vault, every start needs an unlock until the core releases the key, restarts included; after that, the rest of the start and the running node outlive a lock | Radicle is down from launch until the first unlock, and after a crash or a policy change while locked |
| `device-key` | libradicle generates a random key on a profile without a vault, and keeps it in `keys/radicle` | a throwaway key, made in memory at each start and never written; COB writes and the import are refused (`needs_vault`) | such a profile reads and browses with no lasting identity; the switch ends an identity libradicle generated, though what it published stays |
| `locked-did` | the DID shows while the vault is locked, read from `keys/radicle.pub` | the running generation's, from `rad.identity`; with no node running, only the next start's, from `keys.addresses` while unlocked | while the vault is locked and no node runs, no Radicle DID shows |
| `stop-budget` | no Radicle budget | 10 s, then kill | quit can't wait on Radicle |
| `env` | the add-on inherits main's environment | cleared; `HOME` an empty directory; no git configuration | `RAD_*`, `SSH_AUTH_SOCK` and git configuration no longer apply |
| `proxy` | none | an optional SOCKS5 policy, names resolved through the proxy and checked, failing closed | new: Route Radicle through Tor |
| `inventory-setting` | the node's signed inventory goes to every connection | the same by default; a setting, off by default, announces none (question 12) | new: with it on, peers no longer find the node's repositories through it, and it still serves them by name; the refs of the user's own writes still name the repository written to |
| `address-policy` | none | untrusted targets refused unless globally reachable unicast, with IPv6 forms that embed IPv4 judged by their IPv4 address (0007) | configured local seeds still work |
| `address-families` | as `config.json` and the default features allow | IPv4, IPv6, DNS and onion dialled; I2P decoded, never dialled; every routing field set in memory | a conflicting `config.json` can't change routing |
| `health` | none | `rad.stats` every 5 s | a dead node is noticed and restarted |
| `memory-cap` | none: the add-on's memory is main's | about 2 GiB of private memory for the process on Windows and Linux, none on macOS; any out-of-memory ends the process (question 10) | a runaway ends the service, which restarts, before it exhausts the machine's memory |
| `path-depth` | any path is walked, a tree loaded for each component | a path of more than 4096 components (libradicle's `MAX_TREE_DEPTH`, git's default `core.maxTreeDepth`) is `invalid_argument` before the repository is opened ([Pools and budgets](#pools-and-budgets)) | a path no repository nests that deep in practice gets 400 |
| `identity-cap` | heartwood parses a repository's identity document whatever its size | a read that parses one whose blob is over 64 KiB refuses it before the parse, from the blob's header: `too_large`, with a fixed text; a listing is refused while such a repository is seeded ([Pools and budgets](#pools-and-budgets)) | real documents, a few KB, are read as today; a repository whose document is over 64 KiB gets 413, and so does the listing |
| `pathless-errors` | a read's error is the add-on's text, which for a repository the node doesn't have names its storage path under the profile, and can name other files for storage, git and node errors | libradicle's text only where it can't name a filesystem path; a missing repository is `repository not found`; any other `not found` or `the read failed`, by today's message test ([Errors](#errors)) | pages never see the profile's paths; the same 404 and 500 |
| `libradicle-text` | an unknown issue or patch (`issue`, `patch`) gets the v0.8.0 add-on's text, which names the revspec it couldn't resolve | libradicle's text at the pinned commit, `node thread: issue <id> not found` (or `patch <id>`), which `vectors/radicle-reads.json` records | the same 404 (`not_found`, by today's message test); only the message text differs |

## Limits

What the service doesn't close, by name:

| ID | What remains | Why it is accepted |
|---|---|---|
| `import-recheck` | The import process checks its roots again once confined, just before libgit2 opens the working copy, by canonical path and identity. Between that check and libgit2's own opens (`Import::prepare`'s, then the local transport's for the fetch, milliseconds later), the source's directories or its `.git` file, `commondir` or alternates could be swapped by name. libgit2 then reads what the names name: on Linux only what Landlock grants, which is the checked roots, the Radicle home and the process's own `HOME`; on macOS, whose Seatbelt rules are by path, whatever is at the checked paths; on Windows, which has no file confinement yet, anything. | Only a local process running with the user's own rights, racing the import on purpose, can use it, and such a process can already read the Radicle storage and the user's files directly. |

## Implementation steps

1. **Tests first,** in freedom-browser: the contract suite, the fixture repository and golden vectors from the v0.8.0 add-on.
2. **Upstream:**
   - libradicle items 1, 2 and 4–9 (item 3 needs nothing now), and 9a and 9b, which step 4 found it needs;
   - heartwood items 10–14, on the `freedom/embed` fork;
   - later, for the inventory setting, libradicle item 9c and heartwood item 17.

   The service can start on items 1, 2, 4, 9, 10 and 13.
3. **The shared service skeleton,** from 0007: the lock, `hold-lock`, the handshake, parent death, the panic hook, hardening and the frame I/O.
4. **`services/freedom-radicled`:**
   - the dirty marker and the identities it names, `rad.reconcile` with its bound, the repair units and their watchdog, the online repair, the repository gate, quarantine and `rad.remove_repo`;
   - the pools, the output budget and bounded JSON construction;
   - `rad.read` and `rad.blob`, with ranges;
   - network operations with bounded progress and cancel;
   - the write queue with the mutation-start boundary, and the import process ([0010](0010-service-confinement.md), D5);
   - `rad.stats`;
   - the X25519 recipient, `rad.identity` with HPKE, the key-file check and the throwaway key, and `needs_vault` for writes under a throwaway key;
   - the test hooks and the Rust tests.
5. **Release:** five targets, `SHA256SUMS`, attestations and notices (libgit2's included), on `radicled-v*` tags, in separate build jobs: `release-radicled.yml` (RELEASING.md, "Releasing freedom-radicled").
6. **freedom-core:**
   - `nodes.write_identity` for Radicle takes the home gate and gains `wipe`. It writes no key file, removes `keys/radicle` and `keys/radicle.pub` (the switch) after naming the old identity in `node/dirty`, and needs no vault;
   - the core's recovery paths take the gate;
   - `nodes.seal_radicle_key`, with HPKE.
7. **freedom-browser:**
   - `radicle-embedded.js` on the service, behind `FREEDOM_RADICLE_BACKEND` in dev (since removed, step 10), with `callStream` and `callScoped`;
   - admission and cancel for `rad:` and `radapi:`;
   - the limits for other callers;
   - private partitions read-only; later, the Allow seeding from private windows setting and its seed confirmation, and the setting that announces no inventory;
   - the start with the sealed key, the wait for an unlock, the throwaway key on `no_vault`, and the switch on `key_file_present`;
   - the active identity bound to the generation, writes refused while it is a throwaway one, and no more reads of `keys/`;
   - the identity change through the core, and `hold-lock` for the alias and profile removal;
   - the add-on refused on a home without `keys/radicle` (until its removal, step 10);
   - the contract suite against the binary, the gates;
   - then the default switches.
8. **The raw endpoint** and the viewer's images and downloads.
9. **Network policy:** the setting, Arti's endpoint and its `RESOLVE` qualification, and the SOCKS, canary, address-policy and family tests.
10. **Removal:**
    - the add-on, its scripts, packaging and CI legs: done ahead of a stable release, in freedom-browser #1415 ([Amendments](#amendments));
    - `nodes.write_identity`'s key-writing form for Radicle (no `custody`), which nothing sends any more: done in freedom-core #558. A call without `custody` is refused (`custody_required`); recovery still finishes that form's journal an older core left ([0001, *Multi-file writes*](0001-freedom-cored.md#multi-file-writes)).

## Amendments

**2026-11-25, the user's answers to questions 8, 10, 11 and 12:** the text above states each:
- **Question 8, the address policy: the rule stays as it is.** Untrusted targets must be public unicast, by 0007's table and classifier; configured seeds are exempt by exact address; there is no LAN setting. *The address policy* says so.
- **Question 10, heartwood's memory: a safety cap of about 2 GiB** for the process where the operating system enforces one: a Windows job memory limit and Linux's `RLIMIT_DATA`; none on macOS, which has no reliable per-process cap. Hitting it ends the process, which main restarts as it does a crash. That every out-of-memory is fatal, a native library's with exit 71, is the coordinator's call (from Codex's review of #503), which the user may veto. [0010](0010-service-confinement.md#the-memory-cap) sets it in the confinement step, the import process's too, a later implementation step. *Pools and budgets*, *Errors*' exit codes, *Bounds*, `memory-cap` and the Rust tests follow. 0007's question 9 has the same answer for `freedom-ipfsd`.
- **Question 11, private windows: a setting, Allow seeding from private windows, off by default.** Off, private partitions stay read-only. On, a seed the user explicitly starts from a private window works as a normal window's seed (it stays in the profile and is announced unless question 12's setting is on), and the seed confirmation says so; sync, COB writes, `importRepo` and every standalone clone stay refused, except the fetch performed as part of the explicitly approved seed, and a private window never seeds on its own. The Summary, *Main's side*, *Private windows*, the handler tests and step 7 follow; the setting and the confirmation are main's, a later step.
- **Question 12, the signed inventory: a setting that announces none, off by default.** Announcing stays on by default, as Radicle works; with the setting on, the node sends no signed inventory and still serves repositories to peers that ask for them by name. R-12's part 2, *Seeding and serving*, `inventory-setting` and step 7 follow.
- **0010,** amended in this PR: [The memory cap](0010-service-confinement.md#the-memory-cap) specifies the cap for every service process, the import process included, with its read-back, its report, its fail-stop and its tests, and *Windows*' job object takes the limit.

**2026-11-26, the fail-stop as built** (freedom-core M3, on libradicle #41): *Pools and budgets* describes `process_init`'s hooks and the backstop, with the limits the coordinator accepted: zlib's `deflateInit` for a loose-object write stays a request's error (`GIT_ERROR_ZLIB`), and errors already made text, or wrapped where libradicle can't see, can't be classified. *Errors* gives a failed `process_init` exit 77, where the search paths' failure alone was 70. [Upstream item 9](#upstream-changes) and AGENTS.md rule 6 name `process_init` as the service's one unsafe call. After Codex's review of #521, the backstop asks before it allocates, and ends the process allocating nothing: a fixed line, then `_exit(71)`.

**2026-11-29, the add-on removed before a stable release:** the user decided on 2026-11-28 that the new build ships only when everything in it works, so it carries no backend switch, dev-only gate or rollback path: the service is the only path, and problems found in testing are fixed forward. As [0007](0007-ipfs-service.md#amendments) did for IPFS, step 10 therefore didn't wait for a stable release.
- freedom-browser #1414 first moved the last three features only the add-on served onto the service: the alias rewrite (under `hold-lock`, with the service stopped, as *Identity changes* says, outside the gate's development exception above), `window.radicle.listSeededRepos()` and the GitHub bridge's lookup by description.
- freedom-browser #1415 then removes the add-on, its switch, its packaging, its CI legs and the add-on-versus-service cost comparison. A guard test fails if any comes back.
- freedom-core #558 then removes `nodes.write_identity`'s key-writing Radicle form, which nothing sends after #1415: a call without `custody` is refused, and recovery still finishes that form's journal an older core left.
- [Rollback](#rollback) and the steps follow. The [switch](#the-switch) still runs on homes the add-on left. The contract fixture and the vectors stay as recorded: recording went through the add-on, so a re-recording needs another reference.

**2026-11-29, the inventory setting in the service** (question 12): `rad.start` takes [`inventory`](#inventory), `"announce"` (the default) or `"none"`, and its reply echoes it. The service passes it to libradicle at every start (item 9c), on heartwood's inventory mode (item 17). The user decided how much "announces none" covers:
- **an empty signed inventory, not none at all** (2026-11-28): heartwood drops a node's routes that its newer inventory leaves out, so peers forget what the node announced before the setting went on. With none sent, those routes would stay for a week (`routing_max_age`);
- **what else names the repositories it seeds** (2026-11-29): the subscription filter matches every repository, and costs more gossip; no refs announcement follows a fetch; the node relays nothing. The refs announcements of the user's own writes stay, or a new issue would reach no one.

*Seeding and serving*, R-12's part 2, the upstream items, the network tests and step 2 follow. Main's setting, freedom-browser's, is a later step, and needs a radicled release, since 0.2.0 refuses the new param.

**2026-12-05, a history heartwood leaves out isn't quarantined:**
- **What happened:** on a Windows desktop, heartwood's repository was quarantined after a dirty stop, and seeding it failed until the user removed it. The stop was `rad.shutdown` during its fetch, and the 5 s watchdog's exit 70 left the marker. Reproduced on Linux with v0.4.1, both after a completed clone and a `kill -9`, and after the same interrupted fetch.
- **Why:** the cache rebuild loaded each COB strictly, and failed it for anything heartwood's own load leaves out. It quarantined the repository's `cache` for issue `696fb92a`, whose root change carries a label that its author, who isn't a delegate, may no longer give. Without that issue, it went on to fail heartwood's older patches, which name their revision's commit, a commit that isn't a change, as a parent.
- **The rule now ([Reconciliation](#reconciliation)):**
  - each COB loads as heartwood's own load loads it, and what that load leaves out as the history's is left out: a commit that isn't a change, a change that doesn't parse, a signature that doesn't verify, actions that don't apply under the COB's rules, another COB's history, and a COB with no root;
  - what heartwood reports as left out of the COB's own history (`cache::LeftOut`) is logged and counted: a change that doesn't parse, a signature that doesn't verify, actions that don't apply, and a COB with no root. A commit that isn't a change, and another COB's history among the tips, aren't of the COB's history, and are neither logged nor counted;
  - a commit the store fails to read, a read that fails while actions apply, an object missing that a change's parents reach, and a history past its limits still quarantine. After Codex's review of heartwood #35, an object the store doesn't hold counts as the history's only when it is the one whose read failed, and the change names it past its parents ([Reconciliation](#reconciliation));
  - out of memory still ends the process with exit 71 ([0010](0010-service-confinement.md#the-memory-cap)).
- **Where:** solardev-xyz/heartwood#35, through solardev-xyz/libradicle#47.

**2026-12-13, `rad:` reads share the read pool** (freedom-browser #948's port; freedom-browser [#1488](https://github.com/solardev-xyz/freedom-browser/pull/1488)):
- **What was wrong:** a read keeps its read thread until its body is over, since after the head the service waits on that thread for main's credit, with no deadline ([Deadlines](#deadlines)). A paused body asks for no credit, and was never timed out. Main's dweb admission has 256 slots, shared with IPFS and Swarm, and doesn't divide the 4 threads between pages. So one page that fetched four large files and read none of them held every thread, and every other Radicle read, the viewer's and the browser's own included, waited past its 60 s deadline, as long as the page stayed open. Main's add-on path had bounded this since #948 (R-3): two reads at once, round-robin between tabs, each read at most 30 s.
- **The rule now ([Main's side](#mains-side)):** `rad:` reads take per-tab shares of the pool before their dweb admission, 3 at once in all and 2 per tab, in turns. Reads without a tab, a worker's, run 1 at a time and count against every tab's share, so a page's workers can't add to its tab's (Codex's review of #1488). And main cancels a `rad:` page's body once it has gone 60 s without a pull, which frees its thread at once.
- **Why in main, not the service:** this document makes a stalled or paused body main's to judge, and main's cancel already ends the service's wait for credit. A bound in the service would end the stream with a new abort code, which 0007's service streams don't carry.
- **What it leaves:**
  - a page reading one chunk a minute keeps its share as long as it likes, but only its share;
  - a page with several tabs or windows gets a share in each;
  - a worker's read waits while any tab runs 2, and refuses at 15 s like any other;
  - the viewer's `radapi:` bodies aren't cut off: a user who pauses a download in the viewer still holds a thread while it is paused;
  - a media element paused for over a minute loses its body, and has to ask again with a range.

## Open questions

1. **Where the code lives:** a separate workspace here (recommended), upstream libradicle, or a new repository (the user's decision).
   - **Decided (the user, 2026-10-22): a separate workspace here,** following 0007's `services/freedom-ipfsd`.
2. **Key custody:** keep the key file (the draft's default), or move to a sealed host key with no file at rest? The latter needs a new exception to rule 3, and an unlocked vault for every start (the user's decision).
   - **Decided (the user, 2026-10-22): the sealed host key, with no file at rest.** The node starts only while the vault is unlocked, every restart included, and a later lock doesn't stop a running node. [Keys](#keys) is now that design. Its boundary is the key's release: a start that already has its key completes whatever the vault does ([When the node can start](#when-the-node-can-start)).
3. **AGENTS.md, a prerequisite to the custody choice:** should rules 3 and 4 name node identities: 0001's node identity writes (Bee and Radicle), and keys that outlive a vault lock? (The user's decision.)
   - **Decided (the user, 2026-10-22):** rule 3 names the sealed release of the Radicle node key to this service, and no other node key may be released. Bee's keystore file stays a temporary exception until Phase 5, and rule 4 says that a node keeps its key across a lock once it has been released to it. AGENTS.md is amended to match (#120).
4. **The device key:** the draft had the core write a random key on profiles without a vault. Is a device identity that isn't derived from the wallet still wanted there, or should Radicle require a vault?
   - **Decided (the user, 2026-10-22): Radicle needs a vault for a lasting identity.** A profile without one runs its node with a throwaway key, made in memory at each start and never written. It reads and browses, and can't publish under an identity of its own. Creating a vault gives it the derived identity at the next start ([Profiles without a vault](#profiles-without-a-vault)).
5. **The control socket:** is it acceptable that the `rad` CLI can no longer attach to Freedom's node, or should a developer setting keep it?
6. **The raw endpoint for pages:** is the inert-type allowlist right? Should pages get `/raw/` at all, or only the viewer?
7. **Caps:** are 64 MiB per blob, 32 MiB per JSON result and 64 MiB of built data per read right?
8. **The address policy:** are these the right ranges, and is the exact-address exemption for configured seeds enough for LAN setups?
   - **Decided (the user, 2026-11-25): keep the rule as is.** Untrusted targets must be public unicast, by 0007's table and classifier; configured seeds are exempt by exact address; no LAN setting ([The address policy](#the-address-policy)).
9. **One Tor switch:** should Route Radicle through Tor and 0007's Route IPFS through Tor be one setting?
   - **Decided (the user, 2026-10-22): separate switches now, and a future "everything through Tor" mode turns both on.** The two protocols pay different costs under Tor, so a user can take one without the other.
10. **heartwood's memory:** should the service run under an OS-level limit (`RLIMIT_AS`, or a Windows job memory limit), given that heartwood's own buffers aren't bounded by the service?
    - **Decided (the user, 2026-11-25): yes, a safety cap of about 2 GiB** where the operating system enforces one: a Windows job memory limit (on [0010](0010-service-confinement.md)'s job object, D4) and Linux's `RLIMIT_DATA`, not `RLIMIT_AS`; none on macOS, which has no reliable per-process cap. Hitting it stops the service, which main restarts as it does a crash. [0010](0010-service-confinement.md#the-memory-cap) sets it in the confinement step and makes every out-of-memory fatal, a later implementation step ([Pools and budgets](#pools-and-budgets)).
11. **Private windows:** is read-only the right rule for private partitions, or should an explicit, user-initiated seed be allowed there?
    - **Decided (the user, 2026-11-25): a setting, "Allow seeding from private windows", off by default.** Off, private partitions stay read-only. On, a seed the user explicitly starts from a private window works as a normal window's seed: the repository stays in the profile after the window closes, and is announced unless question 12's setting turned announcing off. The seed confirmation says so. Sync, COB writes, `importRepo` and every standalone clone stay refused in private windows, except the fetch performed as part of the explicitly approved seed, and a private window never seeds anything on its own ([Private windows](#private-windows)).
12. **The signed inventory** (R-12, part 2): each connection receives the node's signed inventory of the repositories it seeds, under a node ID derived from the vault. Should a setting announce none, while still serving repositories to peers that ask, at the cost that peers no longer find them through this node? (The user's decision.)
    - **Decided (the user, 2026-11-25): offer the setting, off by default.** Announcing stays on by default, as Radicle works. With the setting on, the node sends no signed inventory, and still serves repositories to peers that ask for them by name ([Seeding and serving](#seeding-and-serving)).
