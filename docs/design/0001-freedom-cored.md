# 0001: `freedom-cored`, the desktop core process

**Status:** draft, revision 6. It incorporates Codex's four reviews on PR #1. Revision 6 replaces the core's exit on a full reply queue with backpressure ([Transport and framing](#transport-and-framing)). [0012](0012-approvals.md#amendments) (decided) amends [Messages](#messages): the methods that admit `page`, the `not_authorized` and `not_moved` errors, and `core.hello`'s `grant_root` and `grant_moved`. [0019](0019-phone-wallet.md#a-phones-vault-methods): in an app the vault has methods of its own, and those that take its password aren't served there. **Scope:** Phase 1 of [freedom-browser#644](https://github.com/solardev-xyz/freedom-browser/issues/644), plus the protocol contract that Phases 2–5 extend.

## Summary

- **One `freedom-cored` process per Freedom profile.** The profile's Electron main process spawns it. It owns the identity vault, the seed, key derivation and the lock state, and in Phase 2 it takes over signing.
- **Transport and messages:**
  - The transport is stdin/stdout with length-prefixed frames. Only the parent holds the pipe, so there is no socket, port or token.
  - Messages are JSON requests, responses and events in both directions, defined in `fc-protocol`. A version handshake comes first. Every request carries a caller context that main fills in.
- **One lock file per identity directory**, held by the core for its whole life. Its rules are in [Lifetime lock](#lifetime-lock).
- **Writes:**
  - Single files are written atomically and durably, and a new vault is checked by decrypting it before it replaces the old one.
  - A write that spans several files (node identities) follows an intent-record protocol that can be redone after a crash.
- **The shell never reports a committed vault change as failed.** Every vault mutation can be reconciled from the vault file's fingerprint.
- **Phase 1 is one slice:**
  - the vault, key derivation and the Bee and Radicle identity writes all move behind the existing `identity:*` channel names;
  - the mnemonic and the derived-key cache stop living in main;
  - JS signing keeps working through a temporary, enumerated `compat.*` API, which Phase 2 deletes.
- **Fixed in the slice:**
  - **K-1:** one lock state, with revocation epochs.
  - **K-2:** durable atomic writes; Unix mode `0600`.
  - **K-4:** throttling that can't be reset from the renderer.
  - **K-3 (partly):** node key files become `0600`.
  - **The JS password-change timer bug** (see the [parity table](#parity-contract)).

**Decisions** (accepted by the user, 2026-10-11):
- the temporary `compat.*` key exports ([Migration](#migration-in-freedom-browser));
- Touch ID quick unlock stays in the shell until Phase 5 ([Quick unlock](#quick-unlock));
- packaged builds get no runtime switch back to the JS vault ([Rollback](#rollback));
- the intentional behavior changes in the [parity table](#parity-contract).

## Goals and non-goals

**Goals**

- Move the vault, seed and derivation out of Electron main. File formats stay unchanged, and user-visible behavior changes only where the parity table says so.
- Build the process, protocol, packaging and release path once.
- Keep the logic crates free of I/O, so mobile and a later Chromium build can reuse them.

**Non-goals for Phase 1**

- Signing in Rust (Phase 2).
- Naming (Phase 3), transports (Phase 4), profiles, stores and `vault-meta.json` (Phase 5).
- Format or UI changes.
- Mobile bindings. ([0018](0018-engine-in-an-app.md) brings them: the same engine in an app's own process.)
- An IPFS identity. Desktop deliberately runs IPFS with an ephemeral identity (`identity-manager.js:609`), and Phase 1 keeps that.

## Threat model

Stage 1 trusts Electron main: it holds the pipe, fills in the caller context, and runs the approval UI. The core therefore does **not** defend against a compromised main. A compromised main can ask the core to sign anything, and in Phase 1 it can call `compat.*`.

**What the core does protect against:**

| Threat | Today | With the core |
|---|---|---|
| Compromised renderer reaching the master secret | Main's sender checks (E-1) | The same checks. The mnemonic is no longer resident in main; it passes through main only during onboarding display and user-requested exports |
| Main bugs keeping keys (K-1 class) | Derived keys cached in main's heap until an explicit lock | **Core:** one lock state with revocation epochs. **Main:** holds a borrowed key only for the duration of one operation (Phase 1), then never (Phase 2). Copies already in JS strings and ethers objects can't be wiped, and Phase 1 only stops keeping them |
| Torn or exposed secret files (K-2, K-3) | `writeFileSync` with umask permissions | Durable atomic writes. **Unix:** mode `0600`; existing files are tightened in place on adoption. **Windows:** files in the default profile root inherit the per-user `%APPDATA%` ACL. Alternate roots (`--profile-dir`, `FREEDOM_IDENTITY_DATA`) get no such guarantee, and an explicit owner-only DACL is a follow-up |
| Password guessing through `identity:unlock` (K-4) | Unthrottled | Throttled in the core. Renderer-supplied input can't crash the core, so a compromised renderer can't reset the counter |
| Another same-user process reading key memory | Main: a large, unhardened process | **macOS:** the hardened runtime blocks `task_for_pid`. **Linux:** `PR_SET_DUMPABLE=0`. **Windows:** no change |

**Not covered:** root or admin malware, a compromised OS, a compromised main, physical attacks on unlocked memory. `mlock` is deferred (see [Secrets in memory](#secrets-in-memory)).

**Deliberate exceptions to "no raw secret leaves the core"** (AGENTS.md rule 3 is amended to match):
- **Permanent:** the user-requested backup exports (`vault.export_mnemonic`, `vault.export_private_key`), and the mnemonic shown during onboarding.
- **Temporary:** the `compat.*` signing exports, removed in Phase 2.
- **Node identities:**
  - **Bee's wallet:** the keystore file `nodes.write_identity` writes ([Multi-file writes](#multi-file-writes)), in the JS reference's format, with the permissions in the table above (mode `0600` on Unix). Its password goes into the profile's secrets file under the OS key store, and reaches antd only as a one-use hand-off file ([0013, 5.4c](0013-profiles.md#54c-bees-keystore-password-q16)). Where no key store keeps it, it is written into `config.yaml` beside the keystore, as JS does, the one exception to AGENTS.md rule 4 (K-3), and main keeps [freedom-browser#946](https://github.com/solardev-xyz/freedom-browser/issues/946)'s seal where Electron has a keyring;
  - **the Radicle node key,** which [0008](0008-radicle-service.md#keys) releases only to the Radicle service, sealed to a key the service makes at each start, while the vault is unlocked. 0008's switch removes the key file that Phase 1 wrote; the form that wrote it is gone (0008, step 10).

  No other node key is released. Once released to its node, a key stays there across a vault lock, for the rest of a start and while the node runs, so these keys are not the derived-key caches a lock wipes.

## Process model

```
Electron main (profile P) ──spawn──▶ freedom-cored serve --data-dir <identityDir> --lock-dir <locksDir> --parent-pid <main's pid>
                                                          --grant-root <freedomDir> [--user-data-dir <userData>]
                                                          [--node-root bee=<dir>] [--node-root radicle=<dir>]
     stdin  ──frames──▶
     stdout ◀──frames──
     stderr ◀──JSON log lines── (forwarded to main's log)
```

- **One core per profile.** Each profile process (`--profile=<id>`) spawns one core for its own `getIdentityDataDir()`.
- **Spawn:**
  - The binary comes from the app's resources. `FREEDOM_CORED_PATH` is honored only when `!app.isPackaged`.
  - The environment is cleared except for `PATH`, `HOME`/`USERPROFILE`, `LANG` and `RUST_LOG`.
  - stdin and stdout are pipes; stderr is a pipe read line by line.
  - **The grant's arguments** ([0017](0017-core-confinement.md) C1): `--grant-root <dir>` (required: without it `serve` exits 64), and optionally `--user-data-dir <dir>` and `--node-root bee=<dir>` / `--node-root radicle=<dir>`, each absolute and normalized, each node kind at most once. The hello must then name the same `grant_root`, and the same `user_data_dir` (both absent, or both equal), and `nodes.write_identity` the same node directory.
  - **The core confines itself** ([0017](0017-core-confinement.md)) before it reads a byte from the pipe: it drops inherited descriptors (one re-exec on Linux and macOS), takes its gate, makes a missing Freedom root or `--node-root`, plans a pending node record's roots, hands the profile's legacy receipts over, and confines itself to the identity directory, the Freedom root and the node roots, offline, with no process of its own; only then does its logging thread start. `core.hello`'s answer carries the report under `confinement`, and main logs it. `hold-lock` and `recover` confine themselves the same way.
  - Main spawns the core at startup and serves no `identity:*` request until the handshake has succeeded.
- **On a phone there is no process** ([0018](0018-engine-in-an-app.md)): the app links the engine and runs it on its own threads, with the same protocol and without the hardening, the parent watch and the confinement.
- **Handshake:** `core.hello` must complete within 10 s of spawn. Both sides enforce this. Main kills the core and treats it as a startup failure. The core exits by itself if no `core.hello` has arrived 10 s after start.
- **Startup recovery:** before answering `core.hello`, the core finishes any interrupted node-identity journal (see [Multi-file writes](#multi-file-writes)). Main starts no node before the handshake has succeeded.

### Lifetime lock

- **Where the lock lives:** in a stable directory that is never deleted, and that every Freedom build and profile catalog of the OS user shares: `<OS app-data dir>/Freedom/locks`, which main passes as `--lock-dir`. The same identity directory therefore gets the same gate, whichever catalog, release or dev checkout opens it. The lock file is `<lock-dir>/<sha256(canonical identity dir)>.lock`.
  - The canonical path resolves symlinks, so aliases of one identity directory share one lock.
  - Deleting, moving or recreating the identity directory can't affect a lock that lives outside it.
  - Bind mounts that give one directory several paths aren't covered, and are documented as unsupported.
- **Taking the lock:**
  - The core opens the file for read and write, creating it if needed, never truncating it, and with close-on-exec, which is Rust's default.
  - It then takes `File::try_lock` (`flock` on Unix, `LockFileEx` on Windows).
  - Every thread that writes the profile's files holds it with the loop ([0018](0018-engine-in-an-app.md#one-writer)), so in an app it outlives an engine whose last write hasn't ended.
- **The gate is private to the user (Unix).** `flock` works on a read-only handle, so anyone who can open the lock file can hold the gate, and every core start would exit 75 (#84). So:
  - the lock directory and the identity directory are created `0700`, and existing ones lose their group and other permission bits;
  - the lock file is created `0600` and never opened through a symlink, and an existing one is tightened to `0600`;
  - a lock or identity directory, or a lock file, that isn't the current user's own is refused with exit 74 (`storage`).

  **Windows:** both inherit the per-user `%APPDATA%` ACL, as the vault does ([Threat model](#threat-model)). An open handle from before an upgrade isn't revoked: the file is never replaced, since replacing a lock file breaks exclusion.
- **Outcomes:**
  - **Contention:** retry for 5 s (Windows can release a lock a little after process exit), then exit 75 (`lock_held`).
  - **Any other locking error:** exit 74 (`storage`). The core never runs without the lock.
- **Storage qualification,** independent of whether locking succeeds. `flock` can succeed on network filesystems without excluding other hosts, so before locking, the core checks both the lock directory and the identity directory:
  - **Linux:** `statfs` magic numbers for NFS, SMB/CIFS, AFS, Ceph, 9p and FUSE network filesystems.
  - **macOS:** `f_fstypename` in `nfs`, `smbfs`, `afpfs`, `webdav`, `ftp`.
  - **Windows:** `GetDriveTypeW` returning `DRIVE_REMOTE`.

  A known network type means exit 74 with `storage { kind: "network_filesystem" }`. The guarantee is exclusion between cores on local storage.
- **One gate for every core-format writer.** The same `freedom-cored` binary provides two more subcommands, both of which take the gate under the same rules:
  - **`hold-lock --data-dir … --lock-dir …`** prints `locked`, then holds the gate until its stdin closes, confined to the identity directory and its gate ([0017](0017-core-confinement.md)). Profile delete (`profile-catalog.js`) and data migrations hold it for the whole destructive operation. freedom-browser has no profile reset; one added later holds it too. The gate lives outside the directory being removed, so no core can start until the operation releases it.
  - **`recover --data-dir … --lock-dir …`** takes the gate, rolls forward any node-identity journal (see [Multi-file writes](#multi-file-writes)), prints `recovered` (or `corrupt` with details), then exits. It is confined to the identity directory, its gate, and the roots a pending record names ([0017](0017-core-confinement.md) C6).
- **The JS vault writer** (a step-1 dev build without the `FREEDOM_CORE=1` opt-in, or a hotfix that reverts to the JS vault) can't hold an OS lock itself, because Node has no `flock`. So:
  - **It runs `recover` at startup,** before it starts any node or writes any identity file. A journal that a core left behind is therefore always completed first. Such builds keep shipping the binary for this purpose.
  - **Running the JS writer and a core on the same identity directory at the same time is an unsupported configuration,** not something the design can rule out. Packaged builds have no backend switch, and one profile process runs one backend. But alternate roots (`--profile-dir`, `FREEDOM_IDENTITY_DATA`) and different release versions can still bring the two together. Release notes and the profile docs state the limitation.

### Shutdown, crashes and parent death

- **Shutdown:**
  1. Main sends `core.shutdown`, then closes stdin. The core finds it even behind requests that wait for main to read replies ([Transport](#transport-and-framing)).
  2. The core revokes the vault epoch (see [Concurrency](#concurrency-epochs-and-revocation)) and finishes or abandons in-flight work according to its commit state.
  3. It exits 0.

  After 3 s, main kills the core. Killing is safe because every write follows [Writes and durability](#writes-and-durability). The core's own exit fits inside that: work past its commit point gets 2 s to finish. The writer then gets up to 2 s more to flush, which only a main that isn't reading uses up.
- **Parent death:**
  - The core's I/O task, which is independent of vault work, exits on stdin EOF. EOF in the middle of a frame counts as EOF.
  - **Unix backstop:** main passes its PID as `--parent-pid`. At start the core exits if `getppid()` differs, which means main has already died. On Linux it then sets `PR_SET_PDEATHSIG` and re-checks `getppid()` to close the race. After that it polls `getppid()` every 2 s.
  - **Windows:** relies on EOF. libuv creates main's end of the pipe non-inheritable, so no other process can hold stdin open.
- **Crash handling in main:**
  - Pending requests are settled by the [reconciliation rules](#reconciliation), not blanket-rejected.
  - Main treats the vault as locked and restarts the core after 0.5 s, 2 s, then 10 s.
  - Three crashes within 60 s stop the restarts and show an error with **Restart core**.
- **No restart for:**
  - an intentional shutdown;
  - exit 75 (`lock_held`) or 74 (`storage`);
  - a protocol mismatch;
  - app quit.

  These are reported as errors and don't count as crashes. A restarted core must complete a new handshake before main sends it anything.

## Transport and framing

- **Frame:** `u32` big-endian length of the rest, then a `u8` kind, then the payload.
  - **Kind `0x01`:** one JSON message, at most 1 MiB.
  - **Kinds `0x02`–`0x0F`:** reserved for Phase 4 streams.
- **Writer:** each side has one serialized frame writer with a bounded queue. Control messages (`response`, `event`, `cancel`, `core.shutdown`) have reserved capacity, so bulk traffic can't starve them.
- **Backpressure, not exit.** The core's reader holds at most 256 frames and 16 MiB that aren't handled yet, and stops reading beyond them. The vault loop has its own share of the writer, 256 frames. Main can stop reading for a moment, in a GC pause or on a busy main thread, so a full share is no error:
  - **The loop's replies and events wait in the loop, and it takes no new request.** Requests wait in order, each holding its place in the reader, so the reader soon stops reading stdin: main's writes back up, not the core's memory. Freed room wakes the loop; it never polls.
  - **Everything else goes on.** The loop runs its timers, takes its worker's results, and handles lifecycle events, responses (for naming and chain) and main's events.
  - **The auto-lock fires on time.** It wipes the secrets and revokes admitted work at once. Only its event and the revoked requests' `vault_locked` replies wait, and they carry no secret. They are few: after a lock nothing can unlock until requests are taken again, so one lock event at most waits. Replies made before the lock keep their copy until written, as replies being serialized do ([Concurrency](#concurrency-epochs-and-revocation)).
  - **Control requests don't wait:**
    - **`core.shutdown`** among the waiting requests is handled at once. The requests before it are dropped unanswered: none of them was admitted, so none ran, and main is closing the core. A shutdown still in main's own backed-up writes arrives once main reads again; main's kill after 3 s covers a main that doesn't.
    - **`vault.lock`** locks at once, and is acknowledged in its turn. Until then, whatever the requests before it admit is revoked at once: they are answered as if they came after the lock, so nothing main sent before a lock outlives it.
    - **`cancel`** reaches admitted work at once. One whose request waits too waits behind it.
  - **Requests that waited go one at a time** once there is room, each as if it had just arrived: after the loop's timers, and with whatever main sends meanwhile handled between them. An auto-lock that comes due while they drain therefore locks before the next one, and a `vault.touch` among them can't postpone a lock already due. A cancel or `core.shutdown` sent meanwhile is handled within one request's time, not behind the whole backlog.
  - **Memory stays bounded:** what waits is the frames the reader holds, and for each vault request admitted before the wait (one running, 32 queued) its reply and at most one event.
  - **The core exits only on a stall.** If its frames wait while the writer writes nothing for **30 s**, main has stopped reading: the core logs "main is not reading replies" and exits 76 (`protocol`). Writer progress is any frame written, whoever made it: the 30 s count from the later of the writer's last write and the moment the frames began to wait.
    - **Why 30 s:** it is far above a healthy main's pauses, which last milliseconds to seconds, and waiting costs nothing meanwhile. It also sits between main's [hang watchdogs](#deadlines-cancellation-and-commit): 15 s for an immediate method, 45 s for a vault method. So the core never gives up on main sooner than main gives up on an immediate request, and a main that can no longer run its timers keeps it waiting no longer than main would wait for a vault reply. A session's longer deadline (120 s) bounds its work, not the writer, which the 30 s alone judge.
    - **Why not exit at once,** as the core first did: a burst of requests, then a fraction of a second without reading (about 256 small replies), killed the core and locked the vault.
  - **Main must keep reading** whatever the state of its own writes, as 0005 requires of both sides ("consumers never block on the writer"). Otherwise each side's writer could wait on the other.
- **Protocol errors** are an unknown kind, an oversized frame, invalid JSON, a response that has both or neither of `result` and `error`, or an unsolicited or duplicate response. They mean a bug in main or the core: the receiver logs it and closes the connection.
- **Renderer input never causes a protocol error.** Main validates sizes and argument bounds before sending (see [Input validation](#input-validation)).
- **Phase 4:** streams add stream IDs, open/data/end/error frames, per-stream and global credit, and an aggregate memory bound. Phase 4 negotiates them as protocol version 2. This doc doesn't claim they can be added without a version bump.

## Messages

```jsonc
{ "type": "request", "id": 7, "method": "vault.unlock",
  "params": { "password": "…" }, "context": { "caller": "chrome" } }
{ "type": "response", "id": 7, "result": { … } }
{ "type": "response", "id": 7, "error": { "code": "incorrect_password", "message": "Incorrect password" } }
{ "type": "event", "event": "vault.locked", "data": { "reason": "auto", "epoch": 12 } }
{ "type": "cancel", "id": 7 }
```

- **IDs:**
  - Positive integers below 2^53, so JS can represent them exactly. One counter per sender, never reused within a connection.
  - A side only receives responses to its own requests, so the two ID spaces can't collide.
  - Main binds its pending-request map, timers and event handlers to the child's generation, a counter local to main. A late callback from a retired child is ignored.
- **Exactly one terminal response per request:** a result, or an error such as `cancelled` or `deadline`. The core owns deadlines (see below). Main keeps every pending entry, even after its own caller has gone away, until that terminal response arrives. So a slow reply is never a protocol error; only an unsolicited or a second response is.
- **Handshake:**
  - The first message must be main's `core.hello`: `{ protocol: 1, shell_version, auto_lock_ms, node_roots?, grant_root, grant_moved? }`. Main sends `auto_lock_ms = 900000` (15 minutes), as `vault.js` does today.
  - `node_roots: { bee?, radicle? }` gives each node's root as an absolute path: Bee's `data_dir`, Radicle's `home`. The core tightens the node identity files under those roots ([Existing files](#writes-and-durability)). A root that isn't absolute is ignored, and so is the whole field in an older core.
  - `grant_root` gives the directory the four permission files are written in as an absolute path, the profile's Freedom root (its `userData` until 0013's move, `<userData>/freedom/` after it), from [0012](0012-approvals.md#the-files-q10)'s APR-3. The core opens the four permission files there, in today's format, under this design's reading rules: a regular file the user owns, no symlink, a size bound.
    - **Required from APR-3:** main starts sending it in the same browser change that pins the first APR-3 core, so no core that requires it is paired with a main that doesn't send it, and the core has no mode without it. An APR-3 core refuses a hello without it, or with a path that isn't absolute, as it refuses any malformed hello: it answers `invalid_argument` and exits, a protocol error. An older core ignores the field.
  - `grant_moved: ["dapp" | "swarm" | "radicle" | "x402"]` names the permission files main has handed to the core. Each is added by the browser change that stops main's own writes to it, 0012's move step for that file (APB-2, APB-3, X402-2). The core writes only the files listed. Until a file is listed, main is its only writer: the core reads it for its checks, and answers `not_moved` to each method that would write it. Absent, no file has moved. A name the core doesn't know makes the hello malformed.
  - The core replies `{ protocol: 1, core_version, capabilities }`, or with `protocol_mismatch`.
  - Main and core ship pinned together, so a mismatch is a packaging bug, and main fails loudly.
- **Caller context:** main fills it in and never takes it from the renderer. Kinds use shell-neutral names, so a Chromium browser process can fill them in later.
  - `"chrome"`: the browser UI.
  - `"shell"`: main-internal work with no IPC event behind it, such as the x402 client and background jobs.
  - `{ "page": { origin, top_origin, frame, navigation, agent, transport_key } }`: web content. [0011](0011-page-requests.md#pagecontext) fixes the first four fields, and [0012](0012-approvals.md#pagecontext) adds `agent` (from APR-3) and `transport_key` (from APR-5). 0012 defines how a page's approval binds to a key and an operation.

  Each method declares the caller kinds it accepts, in `fc-protocol`'s method table, and the core checks every request against it once, before dispatching anything (#101). A method the table doesn't list is `unknown_method`; a caller it doesn't list for the method gets `forbidden`. Nothing is allowed by default.
  - Most methods accept `chrome` and `shell`.
  - Main's own methods accept only `shell`: `core.hello`, `core.shutdown`, `vault.reconcile`, `nodes.op_status`, `compat.*`, `dweb.open` and `nodes.seal_radicle_key` ([0008](0008-radicle-service.md#the-sealed-release)). A main bug that forwarded a renderer's `core.shutdown` under `chrome` would otherwise wipe the vault and, through the restart, reset the in-memory throttle.
  - `page` is admitted only on the methods in [0012's PageContext](0012-approvals.md#pagecontext): `approval.discard`, `approval.spend`, `approval.end`, `approval.check`, `approval.grant`, `approval.revoke`, `approval.touch`, `approval.radicle_write` (`page` alone, freedom-core#372), `approval.remember` (`page` alone, freedom-core#373), `sign.transaction`, `sign.message`, `sign.typed_data`, `swarm.sign_soc` and `phone.job`, and `eip1193.request`. APR-7 took it off `approval.issue`, and off `approval.grant` for the dApp store. SWM-9 removed `swarm.sign_soc` altogether ([0002's amendment](0002-signing.md#amendment-swarmsign_soc-removed-swm-9)). No method accepts it before APR-3.
- **Error codes:**
  - **Request errors:** `vault_locked`, `incorrect_password`, `throttled` (with `data.retry_after_ms`), `no_vault`, `vault_exists`, `vault_changed` (a phone's, [0019](0019-phone-wallet.md#a-phones-vault-methods)), `unsupported_vault_version`, `corrupt_vault`, `invalid_mnemonic`, `invalid_argument`, `weak_password`, `storage` (with `data.kind`), `lock_held` (a node's gate held by another process: a Radicle identity write while the Radicle service runs, [0008](0008-radicle-service.md#identity-changes)), `not_authorized` (with `data.reason`: a signature or an approval without an authorization the core accepts, [0012](0012-approvals.md#api)), `not_moved` (with `data.store`: a write to a permission file main still writes, before that file's move step in [0012](0012-approvals.md#the-files-q10)).
  - **Protocol-level:** `forbidden`, `busy`, `cancelled`, `deadline`, `internal`.
  - Main maps each code to the exact JS string per method; see [Parity contract](#parity-contract).
- **Schema:**
  - `fc-protocol` defines the method table (name, caller kinds, whether it writes identity data, default deadline), each method's reply past one frame (whether it can change state, and what its bounded success names: [Deadlines, cancellation and commit](#deadlines-cancellation-and-commit)), errors, and message types; params and results are typed where each method is handled.
  - `protocol/schema.json` carries each method's `changes`: whether a success past one frame goes as its state unknown.
  - `protocol/schema.json` is rendered from the table and committed. A test fails on any difference, so CI catches a stale file.
  - freedom-browser's contract test checks its proxy table against that file.

### Concurrency, epochs and revocation

- **Epochs:** the vault state machine has an **epoch** counter. Unlock moves it to a new epoch. Lock, auto-lock, delete and shutdown **revoke** it immediately.
- **Lock is control traffic.** `vault.lock`, the auto-lock timer and `core.shutdown` run on the control path. They never wait behind KDF work or a write. Their acknowledgement means the epoch is revoked and the resident secrets are wiped.
- **The auto-lock counts time asleep** (#80). The monotonic clocks Rust's `Instant` reads on Linux and macOS stop while the machine sleeps, so a vault left unlocked with 14 minutes to go would still have 14 minutes after days asleep. The vault's clock therefore advances, at each reading, by the larger of what a monotonic clock and the wall clock say has passed since the previous one. The monotonic clock is the system's other one, which counts sleep (Linux and Android: `CLOCK_BOOTTIME`; Apple's systems: `CLOCK_MONOTONIC`; Windows' `Instant` does already):
  - a wall clock set back holds nothing back, since the monotonic reading carries the clock;
  - a wall clock set forward only locks early.

  While the auto-lock runs, the loop wakes at least once a second, since its own timed wait also sleeps through a suspend. On waking, the vault therefore locks within a second once its time has passed. The throttle uses the same clock. Request deadlines stay on the monotonic clock.
- **Secret-bearing work is tied to its epoch.** Derivations, `compat.*` and node writes are admitted against the current epoch. A worker result from a revoked epoch is wiped, never installed, and returns `vault_locked`. In particular, an unlock whose KDF finishes after a lock does not bring the secrets back.
- **Revocation versus commit:**
  - **Before its commit point,** revocation stops vault work. Every lock (manual, auto, delete, shutdown), even while already locked, revokes all admitted vault work that hasn't reached its commit point, queued or running and of any kind: nothing admitted before a lock acknowledgement runs after it. Results are wiped, nothing is installed, and the reply is `vault_locked`.
  - **After its commit point** (the worker's atomic claim immediately before the vault rename or unlink, or before the node journal write; see [Deadlines, cancellation and commit](#deadlines-cancellation-and-commit)), a transaction finishes with the material it already holds. It wipes that material, reinstalls nothing, and reports its committed public result.
  - **Replies already being serialized,** such as a `compat.private_key` reply, keep the copy they took. Lock stops new use; it can't recall bytes already handed out.
- **Mutations** (create, import, change_password, delete, node writes) are serialized through one vault task.
- **Control messages need no admission.** `vault.lock`, `core.shutdown`, `cancel` and `vault.status` are handled inline on the I/O task:
  - lock and shutdown revoke the epoch and wipe the resident secrets right away;
  - cancel marks the target request;
  - status answers from a snapshot.

  None of them takes a slot, so nothing can crowd them out. Nor can replies main hasn't read: while the loop's replies wait for main to read them, `vault.lock`, `core.shutdown` and `cancel` are still found among the waiting requests ([Transport](#transport-and-framing)). `vault.status` waits for its turn, since its reply needs the room.
- **Limits for everything else:**
  - At most 64 admitted requests; beyond that, `busy`.
  - At most 2 concurrent KDF jobs.
  - A slot is held until the underlying work actually finishes, not when its caller gives up.

### Deadlines, cancellation and commit

- **Deadlines:**
  - A deadline is a total budget on a monotonic clock, starting when the core admits the request (queue time included). Each method has one of three classes, in the method table (`fc_protocol::methods`, and `protocol/schema.json` generated from it):
    - **immediate:** answered at once, on the loop or its thread, with no deadline;
    - **vault:** 30 s, for every request on the vault queue, KDF methods included. In an app 5 minutes, since iOS asks for a face or a passcode meanwhile ([0019](0019-phone-wallet.md#prompts-and-deadlines));
    - **session:** 120 s, for naming, chain and `dweb.open` sessions, or the caller's shorter `deadline_ms` where the method takes one (0004, 0005).
  - **The core enforces deadlines and always replies.** Main doesn't settle requests on its own timer. It runs only a hang watchdog on every request: core deadline + 15 s, or 15 s for an immediate method. If the watchdog fires, main treats the core as hung, kills it, restarts it and [reconciles](#reconciliation). The process's own lifecycle has its own bounds instead: main waits 10 s for `core.hello`'s reply, and gives `core.shutdown` 3 s before it kills the process.
- **Before the commit point,** a deadline or `cancel` stops the operation and returns `deadline` or `cancelled`. Throttle attempts are reserved before a KDF starts, so concurrent guesses can't all slip past the check.
- **The commit point** is the worker's atomic claim immediately before the vault rename or unlink, or before the journal write of a multi-file operation. The loop and the worker race on one atomic: either the loop abandons the job first (cancel, deadline or revocation), and the job writes nothing, or the worker claims the commit first, and from then on cancel, deadline and revocation no longer apply.
  - **A claim comes in the first two thirds of the deadline,** 20 s of the vault class's 30 s. A later claim stops the job uncommitted, answered `deadline`. So what follows a claim has at least 10 s, plus the watchdog's 15 s, before main gives up on the core (#127). That work is a rename and a directory flush, or a node write's journal and its fsyncs.
- **After the commit point,** the reply is the real outcome of the rename or unlink, even past the deadline:
  - **If it happened,** the reply is success. A later failure, such as a directory `fsync` error, doesn't turn into an error reply. It is reported as success with `durable: false`, and logged.
  - **If the rename or unlink itself failed,** nothing changed, and the reply is that error.

  So every error reply means "not committed", and only a missing reply needs reconciliation.
- **A success too large for one frame** (#697) goes bounded, so that rule holds whatever an answer's size. Each method is classed in `fc_protocol::methods::REPLIES`, beside the method table, and a test fails on a method that isn't: one that can change state (a file, a store, a journal, the vault's lock, an approval, a session) or a read. A read that keeps its store in order as it goes (a legacy key moved to the secrets store, the first list's default, a prepared Safe transaction cached, a connected site's last use) is still a read: that maintenance isn't the effect asked for. Where a method mixes reads and changes, the request's own operation decides: an EIP-1193 read (`fc_eip1193::reads_only`), a Swarm page method that only reads (`READ_METHODS`; every known method is in it or in `CHANGE_METHODS`, and a test holds them to it), a Swarm store op that reads (`list`, `get`, the lookups) is a read. Past one frame:
  - **a change's success** is answered `{ "reply_too_large": true, "state": "unknown", "reread": { … } }`. It makes no claim either way about what the call changed: the core doesn't tell a change that stood from a call that changed nothing (an idempotent answer, a view as it stood), and no handler's word on it is trusted to. It isn't an error, so a caller doesn't retry it blindly. `reread` holds hints for reading the state back: members of the request's `params` (an index, a site, a provider, a store op and its site), of the result that didn't fit (a new account's index and address, an intent's id and hash), and those a handler knows exactly (a history row's id, as its update named it or its insert made it; one a number would round is left out), each where it is present and at most 1 KiB, and never a secret (a token, an approval's id, a session, a key: a test holds the table to it). The members each method names are its row in `REPLIES`. They are hints only: a read by them may itself be too large, or the read the caller needs may not exist (a one-time result such as a signature has none), and the outcome then stays unknown;
  - **a read's reply, or an answer that is a failure,** is refused `too_large` (`data.reason: "reply_too_large"`): asking again changes nothing. A failure is an answer whose row names its member: a page's EIP-1193 `error` (a refused chain switch, a rejected prompt), the Swarm thread's typed `error_typed`. It says what the same answer within a frame would have said. An error past one frame keeps its code with a fixed message where the vault writes it, and is refused `too_large` elsewhere;
  - **an event** is dropped and logged. A request to main past one frame is refused before it takes an id, as before.

  The final writer of each single-frame sender decides (the loop's, naming's and chain's), noting each change as its request arrives. A producer that can fragment (chain's calls, the Swarm thread) sends a reply main can take as it would, whole or fragmented, and bounds only one it can't: past the message cap, or past a frame where main offered no fragments. Dweb's heads and replies are stream frames, whose sender refuses JSON past a frame. A method may check before it changes where the check is cheap and exact (a file it would write past its bound, an answer it would measure past a frame), and refuse with nothing changed: a definite error, and its common case keeps its whole answer.
- **Shutdown** revokes everything before its commit point. Work past its commit point finishes and sends its reply before the process exits, within 2 s, inside main's 3 s grace. Work slower than that is cut off at exit, as a kill would cut it off; the next start's recovery and main's reconciliation cover it.
- **Read-only operations** can be cancelled at any time.

### Reconciliation

A reply can still go missing (core crash, hang watchdog), so every mutation can be reconciled. Main runs vault mutations one at a time, which means the state it records before a mutation belongs to exactly that operation.

- **Before a mutation,** main records `vault.status` (`exists`, `fingerprint`, where the fingerprint is the SHA-256 of the vault file). If the mutation ends without a reply (crash or hang), main restarts the core and calls **`vault.reconcile { op, fingerprint_before, password_b64, mnemonic_b64?, passphrase_b64?, install }`**. Error replies are always pre-commit (see above), so they need no reconciliation. The core checks the operation's actual effect:

  | `op` | committed when | then the core |
  |---|---|---|
  | `create` | a vault exists now, it didn't before, and it decrypts with the password, to a seed with no [passphrase](#passphrases) | returns `{ mnemonic, addresses }`; unlocks only if `install` |
  | `import` | the fingerprint changed and the vault decrypts with the password to the requested mnemonic and passphrase | returns `{ addresses }`; unlocks only if `install` |
  | `change_password` | the fingerprint changed and the vault decrypts with the **new** password | returns `{}`; the vault stays locked after the restart |
  | `delete` | a vault existed and is now absent | returns `{}` |

  Otherwise `vault.reconcile` returns `not_committed`, and main reports the original error. If the throttle applies (see below), it returns `throttled` with `retry_after_ms`; main keeps the operation pending and reconciles again later.
- **A committed result goes back to the original caller as a success.** `identity-manager.js` continues its normal success path: it writes `vault-meta.json`, and in Quick Setup the renderer stores the random password. So a core-only failure can no longer turn a written vault into a reported failure.
- **A crash of main itself** between the core's commit and main's metadata write is the same window JS has today (vault file written, then metadata). It isn't new and isn't addressed here.
- **`install` respects locks that happened since.** Main tracks every lock it requested and every `vault.locked` event, across core generations. It passes `install: true` only if no lock happened after the mutation started. Otherwise the core works out the result with temporary secrets, wipes them, and leaves the vault locked. An acknowledged lock is never undone.
- **If the core can't be restarted:**
  - **The caller waits.** Main keeps retrying the restart for up to 60 s.
  - **After that,** main reports `core_unavailable` and keeps a pending-recovery record in memory: the operation and its parameters, wiped once used. No other vault mutation is accepted until it has been reconciled. When the core is back, main reconciles first and runs the metadata continuation itself, by writing `vault-meta.json`.
  - **Quick Setup:** while the pending record exists, main finishes the operation itself. It reconciles, writes `vault-meta.json`, and keeps the random password so that onboarding can still enable quick unlock when the renderer comes back.
  - **Nothing destructive is ever inferred from metadata or a missing credential.** A Quick Setup vault without its credential may be funded, because users can remove the credential deliberately (`quick-unlock.js:295`). If the pending record is lost too, when main itself dies, the vault stays exactly as it is, as in today's JS. Onboarding shows the normal "vault exists" paths: unlock, or restore with the recovery phrase. Overwriting a vault always remains an explicit user decision.
- **No accidental rewrites:** the core never rewrites the vault file except through create, import, change_password and delete. Startup, status, unlock and verify read it and never write it, so quick unlock's content fingerprint survives. Tightening the file's mode to `0600` changes metadata, not content.
- **`vault.reconcile` shares the unlock throttle** ([parity rules](#parity-contract)) for `create`, `import` and `change_password`. It reserves an attempt as any password check does, and its decrypt settles it: a wrong password as a failure, a right one as a success. When the file doesn't have the committed shape, it decrypts nothing and the attempt costs nothing. A `delete` decrypts nothing and takes no attempt.
  - **Why:** the core can't tell main's own reconciliation from a later call with made-up pre-state, such as `create` with `fingerprint_before: null` against a vault that has existed for months (#78). Unthrottled, any path from renderer input into reconcile would be an unthrottled password oracle, and for `create` a way to the phrase, or with `install` to an unlock, around K-4.
  - **An honest reconcile loses nothing:** it runs on a restarted core, whose counter starts at zero, and it sends the password of the operation it reconciles, so its decrypt succeeds.
  - **What reconcile then returns** (the onboarding phrase for `create`, an unlock with `install`) is no more than a caller holding the same password gets from `vault.unlock` and `vault.export_mnemonic`, under the same throttle. The core doesn't also try to bound it by the vault's age: `createdAt` is wall-clock and unauthenticated, and a pending record can be reconciled long after the operation ([If the core can't be restarted](#reconciliation)).

## Writes and durability

**Single file** (the vault, the Radicle public key, configs):

1. Create a temp file in the same directory with an exclusive create (`O_EXCL`). On Unix its mode is `0600` from creation.
2. Write it, then `fsync` it. On Windows, `FlushFileBuffers`.
3. **For the vault:** read the temp file back through the handle that wrote it, decrypt it with the new password, and compare the mnemonic before going on. On any mismatch or error, delete the temp file and keep the old vault.
4. Rename it over the target, if the temp name still names the file written and checked (Unix: the same device and inode). If not, nothing changes, and the write fails before its commit. On Windows a rename refused while another program holds the file (an antivirus scan, the search indexer) is tried again for up to 385 ms (freedom-browser#939).
5. Make the rename durable. On Unix, `fsync` the directory. On Windows, flush the renamed file through a write handle (`FlushFileBuffers`).
6. Return errors from any flush; never ignore them.

- **Guarantee:** the vault survives a process crash on every OS, and power loss on local Unix filesystems.
- **Windows** (#85): durability under power loss is best effort.
  - The rename is std's.
  - The flush of the renamed file commits NTFS's journal through the rename, since NTFS journals a rename with the file's own metadata. std can't open a directory to flush it.
  - The design first named `MoveFileExW` with `REPLACE_EXISTING | WRITE_THROUGH`. Its documented guarantee covers only moves done as a copy and a delete, and it would need FFI.
  - A failed flush is reported like a failed directory flush: `durable: false` for a vault write; for node files, it is logged.
  - The renamed file is opened again by name to be flushed, and std exposes no file identity there, so the identity checks below are Unix-only.
- **Existing files:** at adoption, the core tightens existing secret files to `0600` in place with `fchmod`, which doesn't change the content. It first checks, on the open handle, that each is a regular file the current user owns; a symlink is never followed.
  - **The vault** is tightened at every start, before the snapshot.
  - **Node files** are the files of each node's journal layout (Bee's keystore and config; Radicle's config, and its key files until 0008's [switch](0008-radicle-service.md#the-switch) removes them). They are tightened under the roots main gives in `core.hello`'s `node_roots`, on a thread of their own, so slow storage can't hold up the handshake (#85).
  - **Until main sends `node_roots`,** node files that JS wrote keep their mode until the next `nodes.write_identity`.
- **Delete:** unlink, then `fsync` the directory before replying. A delete commits at the unlink.
- **Only the vault the operation started from** (freedom-browser#939): right before its commit point, and again before each retry of a rename Windows refused, a create, an import, a password change or a delete checks that the vault file still has the digest it had when the operation read it (none for a create). Checking a password and sealing a vault take a good part of a second each, and one put there meanwhile from outside (a backup restored, a sync tool's) was never checked. If it changed, nothing changes, and the answer is `storage` with `data.kind: "changed"` and the reference's message; a password checked before that counts as right. A delete of a vault already gone goes through.
- **Leftover temp files** (#81). A process killed between steps 1 and 4 leaves its temp file behind, for the vault an encrypted copy of the mnemonic. The core removes the temp files of its own atomic writes in the identity directory (the vault and the node journal's records) at startup, under the gate, before any job runs, and those the JS vault left (`identity-vault.json.<pid>.<12 hex>.tmp`). `vault.delete` also removes the vault's, once its unlink has committed.
- **Reading** (#83). The vault, the journal's records and node files are opened once, and judged on the open handle: anything but a regular file (a directory, a FIFO, a socket, a device; a symlink, except for Radicle's config, which JS follows) is refused before a byte is read, and no more than the size bound is read. The open itself can't wait: it is non-blocking on Unix. On Windows a symlink's own reparse point is opened (`FILE_FLAG_OPEN_REPARSE_POINT`) and refused. A file swapped in between a check and the read can therefore neither block the worker nor be read whole. Recovery reads the journal through a read-write handle, and flushes that same handle: it never opens the journal again by name.
- **What a same-user process can still do.** Between the identity check and `rename(2)` there are a few system calls, in which another process of the same user can still swap the file under the name. The vault and node directories are that user's own, so such a process can write the files directly anyway. What the core guarantees is what it reports: a node file is recorded as installed only if the target is the file checked, with its digest, after the rename; otherwise the target is removed and the node is corrupt.

### Multi-file writes

This covers node identities. **Bee:** `keys/swarm.key` plus `config.yaml`. **Radicle:** private key, public key and config, until design 0008 (below), which removed that form. Node directories can be outside the profile, so the journal lives in the identity directory, where startup recovery always finds it.

1. **Stage.** For each target, write `<target>.freedom-new` (exclusive create, `0600`, fsync) and compute its SHA-256.
2. **Commit.** Write `<identityDir>/node-identity-journal.json` atomically and durably. It holds `{ op_id, node, files: [{ target, staged, sha256 }] }`, with absolute paths.
3. **Install.** For each file:
   - if the target already has the journaled SHA-256, it's done;
   - otherwise rename the staged file over it, if its name still names the file just hashed (Unix: the same device and inode); if not, nothing is renamed, the journal stays, and recovery judges it again;
   - after the rename, the target must be the file hashed, with its digest (review of #114). If it isn't, it is removed, and the node is corrupt until a fresh write.

   Then `fsync` every affected directory.
4. **Finish.** Add `op_id` to `<identityDir>/node-identity-done.json` (the last 32 operations, written atomically), then delete the journal and `fsync`.

- **Recovery** runs before `core.hello` is answered, before any node write, and in `freedom-cored recover`, which JS-backend builds run at startup. For a leftover journal, repeat step 3 for each file:
  - a target with the right digest is done;
  - otherwise a staged file with the right digest is renamed into place;
  - if neither exists, the operation reports `node_identity_corrupt`, which needs a fresh write while unlocked; main shows that as a node error.

  Then do step 4. Staged files without a journal are deleted.
- **Post-commit failures are not "success" here.** A node write reports `installed` only when step 4 has completed. If an install rename or its directory flush fails after the journal commit, the core keeps the journal and replies `pending_recovery`. Main then keeps that node stopped and retries `recover` with backoff. `durable: false` exists only for the single-file vault rename, where the file is already in place.
- **Reconciliation:** `nodes.op_status { op_id }` returns `installed`, `pending_recovery`, `not_committed` or `corrupt` from the done list and the journal. A consistent node directory alone doesn't count, because it could still hold the old identity. Main starts a node only on `installed`.
- **Ordering with the shell:** main stops the node before calling `nodes.write_identity` and starts it only after an `installed` result or reconciliation, as it does today. Ant's own config rewrite at start (`ant-manager.js:815`) therefore always happens after the write.
- **Bee's keystore password** goes into the profile's secrets file, staged as `bee-keystore-password.next` before the journal commits and settled after it, and `config.yaml` is written without the line ([0013, 5.4c](0013-profiles.md#54c-bees-keystore-password-q16), "The identity write"). Where no key store keeps it, the line is written as before (K-3). The journal guarantees that the keystore and its password always match.
- **Radicle, after design 0008:** the Radicle key is never written ([0008, *Keys*](0008-radicle-service.md#keys)). The form with `custody: "sealed"`, the only one, writes only the config, plus, for 0008's switch, the dirty marker that names the old identity. It removes `keys/radicle` and `keys/radicle.pub` instead.
  - **The key-writing form is removed** (0008, implementation step 10): a call without `custody` is refused, so nothing writes a Radicle key file. Recovery still acts on its shape, the key pair and the config installed, so a journal of it, left by an older core that stopped after its commit, is finished, and its staged files are removed. An upgrade strands no home. No writer produces that shape: a write accepts only the sealed form's.
  - **A journal entry can name a target to remove** rather than a staged file: `{ target, remove: true }`. Install unlinks it, following no symlink, and flushes its directory. A target already gone is done; a directory in its place is an error, and the journal stays.
  - **A journal can name directories to wipe** before its entries (`wipe`): 0008's `node/`, `cobs/` and `storage/`, each removed whole without following a symlink.
  - **The shapes are fixed:** recovery acts only on a journal that is exactly one of what a writer produces (or, for the removed key-writing form, produced), so no record can name another file to remove or another directory to wipe. For the sealed form, those shapes are:
    - the removals, then the config;
    - for the switch, the marker, then the removals, then the config;
    - with `wipe`, the wipe, then the removals and the config, with no marker.
  - **Under the home's gate:** every Radicle write, and every recovery of a Radicle journal, holds 0008's `radicle-<sha256(home)>.lock` under main's lock directory. Startup recovery doesn't wait for it: held, the journal stays and `node_recovery` reports Radicle `pending_recovery`. `freedom-cored recover` waits 5 s, then exits 75.
  - **Its canonical path:** a Radicle write builds its plan and its journal under the gate's canonical path, never the path main named. Recovery acts on a Radicle journal only if the gate's canonical path is exactly the journal's root; a root retargeted since (to a symlink, say) is refused, and the journal stays.
- **Recovery comes first** (review of #177, rounds 2 and 3). A write finishes an outstanding journal before it takes the requested Radicle home's gate (which would make the home) and before it opens or reads anything of the node. A Radicle journal is recovered under its own home's gate. So is a Radicle intent's cleanup (round 4): its staged names are the home's fixed ones, which another core writing that home, under the gate, may be using. If the gate is held, the intent stays (`pending_recovery` at startup, `lock_held` for a write). The gate is taken without making the home, and the home must be the directory the cleanup saw (round 5): one gone or replaced since fails the recovery, and the intent stays. A home that doesn't exist has nothing of the operation's staged, so its intent goes without the gate, which would make the home. So the plan reads what recovery installed, a recovery that fails makes nothing and writes nothing, and no core's cleanup removes another's staged files.
- **The root is opened once** (every node, review of #177, round 2). A write opens the node's root before it reads anything of it: a Radicle home right after its gate is taken. Recovery opens a journal's root once, after the gate. That handle is held for the whole operation: the plan's reads, the staging, the install, the wipe and the cleanup reach everything below the root from it, never by the root's path again.
  - **A Radicle home** is opened as its gate's canonical path, following no symlink at it. The directory at that path, resolved again, must then be the one opened.
  - **On Unix it must also be the directory the gate was taken for** (round 3). The gate records the directory's device and inode once its lock is held, and the open compares them. So a home replaced between the gate and the open is refused, whether by a symlink or by another real directory moved into its path. A home renamed after the open keeps receiving the operation it was planned for. Nothing reaches another home through it.
  - **On Windows** std exposes no file identity, so the gate records none, and the open checks the path alone. A real directory moved into the home's path between the gate and the open is taken for the home there, under the same same-user limit as the other Windows checks below.
  - **Bee's data directory** is opened as main names it, and may itself be a symlink.
  - **A root that doesn't exist has nothing under it.** For an intent, nothing is staged yet: an operation that died before it made Bee's data directory leaves an intent that recovery discards, without making the directory. For a journal, removals are done and installs are corrupt. A root that is there but isn't a directory is refused, and the record stays.
- **Through no symlink below the root** (every node, review of #177): each journal operation reaches its file through directories opened from the held root without following a symlink. That covers staging, install, removals, the wipe, and the reads of the switch.
  - **On Unix,** the operation itself is relative to that directory's handle (`openat`, `renameat`, `unlinkat`, `fstatat` with `O_NOFOLLOW`), so a directory swapped for a symlink after it was opened can't redirect it. The wipe walks each tree the same way: every directory in it is opened through its parent's handle without following a symlink. Every entry is unlinked relative to its own directory's handle, and every directory is removed relative to its parent's once empty. A symlink in the tree is removed itself. The walk holds at most a few handles, however deep the tree (round 3). It keeps only the directory being emptied open. When that one is empty, it reopens the parent from the held root, level by level through no symlink, and each level must still be the directory it was when first opened. So a deep tree can't exhaust the process's descriptors partway through a wipe.
  - **On Windows,** the root and each directory below it are checked to be directories and not reparse points, then used by path. The wipe uses std's `remove_dir_all`, which removes a reparse point itself and walks the tree by handle, but reaches the tree's top by path. A same-user process swapping a directory in between is outside the guarantee there, as above.
  - So a symlinked `keys` or `node` fails the write or the recovery, and touches nothing outside the root.
- **Exactly a writer's record:** the journal and its entries refuse members no writer writes, so a record with one is set aside, as any other non-writer shape is.

## Parity contract

Main's proxy has to reproduce each JS handler: argument checks and defaults, the order of checks, exact error strings, and the state before and after. The core implements the checks below, and main maps error codes to the strings shown.

| Method | Check order and errors (JS string) | State after success | Timer |
|---|---|---|---|
| `keys.generate_mnemonic { words }` | — | none | — |
| `vault.create { password, words, user_knows_password }` | `vault_exists` "Vault already exists. Use importVault to replace." → `weak_password` "Password must be at least 8 characters" (counts UTF-16 code units, like JS `length`) | **unlocked**, as today (`identity-manager.js:155`) | starts |
| `vault.import { password, mnemonic, passphrase?, overwrite }` | `invalid_mnemonic` "Invalid mnemonic" → `invalid_argument` "Passphrase contains a character that cannot be used" ([Passphrases](#passphrases)) → `vault_exists` "Vault already exists. Set overwrite=true to replace." → `weak_password` | **unlocked** (`:191`) | starts |
| `vault.unlock { password }` | `no_vault` "No vault found. Create one first." → `unsupported_vault_version` "Unsupported vault version: N" → `throttled` → `incorrect_password` "Incorrect password" → `corrupt_vault` "Vault version N does not match its contents" → `corrupt_vault` "Decrypted data is not a valid mnemonic" | unlocked, new epoch | starts |
| `vault.lock` | — | locked, epoch revoked | stops |
| `vault.verify_password { password }` | `no_vault` "No vault found" → `unsupported_vault_version` → `throttled` → `incorrect_password` → `corrupt_vault` "Vault version N does not match its contents" | **unchanged** (doesn't mutate) | — |
| `vault.change_password { current, new }` | `no_vault` "No vault found. Create one first." → `unsupported_vault_version` → `throttled` → `incorrect_password` → `weak_password` | **lock state unchanged** ⚠ | unchanged ⚠ |
| `vault.delete { password }` | `no_vault` "No vault found. Create one first." → `unsupported_vault_version` → `throttled` → `incorrect_password` | no vault, locked | stops |
| `vault.export_mnemonic { password }` | main: "Password is required to export mnemonic" → `vault.verify_password`'s → `vault_locked` "Vault is locked" (the password is verified **before** the lock check, as today) | unchanged | — |
| `vault.export_private_key { password, account }` | main: "Password is required to export private key" → main's device and record guards ("This account has no exportable private key — the key never leaves its device") → `vault.verify_password`'s → `invalid_argument` with that same refusal, or a refused path's, once `vault_meta` is moved ([0013](0013-profiles.md#vault-metajson)) → `vault_locked` | unchanged | — |

⚠ **Intentional changes, need your OK:**
1. **Lock state after a password change.** JS `changePassword` verifies by calling `unlockVault(dataDir, current, 0)` (`vault.js:204`), and timer 0 starts no timer. What that does depends on the state before:
   - **Locked before:** JS ends **unlocked with no auto-lock timer**, while main's derived-key cache stays empty, so `get-status` disagrees with `vault.js`. The same happens when the new password is then rejected as too short. The core stays locked.
   - **Unlocked before:** JS stays unlocked and the existing timer keeps running. The core does the same.
2. **The lock event.** `vault.locked` is a new internal event. Main uses it to update its own state. The renderer keeps polling `identity:get-status` as it does today, so there is no new renderer event in Phase 1.

**Other parity rules:**
- **Mnemonic acceptance is exactly `@scure/bip39`'s.** It normalizes to NFKD, splits on single spaces, uses the case-sensitive English list and checks the checksum. The phrase is stored exactly as given.
- **`keys.generate_mnemonic`** takes `words: 12 | 15 | 18 | 21 | 24`. Main maps the JS `strength` argument (128, 160, 192, 224, 256), with 256 as the default, as in `derivation.js:40`. Any other strength gets the JS error locally.
- **Vault passwords are raw UTF-8,** with no normalization, so NFC and NFD forms are different passwords. Main produces the bytes with `Buffer.from(password, 'utf8')`, which is what passworder does, so a lone surrogate becomes U+FFFD exactly as today. The 8-character minimum is checked on the UTF-16 length in main and again in the core; replacing a lone surrogate with U+FFFD leaves that length unchanged.
- **Throttling** (new, K-4):
  - One counter is shared by failed `unlock`, `verify_password`, `change_password` (the current password), `delete`, both exports, and the decrypt of `vault.reconcile` ([Reconciliation](#reconciliation)).
  - The first 5 failures are free. After that, each attempt has to wait 2^(n−5) s since the last failure, capped at 5 min, and gets `throttled` with `retry_after_ms`.
  - A success resets the counter. So does a quick unlock or quick export whose stored password opens the vault (freedom-browser#961), though it reserves no attempt, and one that doesn't counts as no failure ([0013](0013-profiles.md)).
  - An attempt is reserved before its KDF starts. A cancelled or revoked attempt still counts if its KDF ran.
  - **While the throttle refuses** (#82), a password check still reads the file, but without the password. A missing vault, an unsupported version or a file that no password could open is reported before `throttled`, in the table's order. Only an attempt that would run the KDF gets `throttled`. `vault.reconcile` is the exception: it answers `throttled` at once, since an honest one never meets the throttle ([Reconciliation](#reconciliation)). As in JS, the version is read before anything else in the envelope, so a later format reports its version whatever its `encrypted` holds.
  - The counter lives in memory. Renderer input can't crash the core, so only main can reset it, and main is trusted.
- **Vault reading accepts both KDF settings:** `keyMetadata` with any iteration count, and a missing `keyMetadata`, which means the legacy 10,000 iterations.
- **Vault writing reproduces the JS envelope** (`{ version: 1, encrypted, createdAt }`, 2-space JSON, no trailing newline; `version` is 2 with a [passphrase](#passphrases)) with 900,000 iterations. `vectors/fixtures/vaults.json` is the reference in both directions.
- <a id="passphrases"></a>**BIP-39 passphrases** (the "25th word", [freedom-browser#1107](https://github.com/solardev-xyz/freedom-browser/pull/1107)):
  - **Part of the seed.** `vault.import` takes `passphrase_b64`; absent or empty means none. Every key comes from the words and the passphrase together, so the words alone are another wallet, and nothing says so: every string is a valid passphrase. `fc-keys` keeps both in one `Mnemonic`, so no copy, comparison or write can lose one. The exports answer both, `passphrase_b64` always, `""` for none. `vault.create` takes none: the JS offers one by generating the words and importing them.
  - **Used exactly as typed,** through NFKD as BIP-39 says. Nothing trims or lowercases it. The core refuses bytes that aren't UTF-8, and more than 64 KiB, which the JS doesn't limit: it keeps the vault under the 1 MiB the core reads. **Main** refuses one that isn't well-formed (`!isWellFormed()`) before it encodes it, with the message above: `Buffer.from` would make it another passphrase.
  - **Vault version 2.** A vault with a passphrase holds `{ mnemonic, passphrase }` and says `version: 2`; every other stays version 1, byte for byte as before. So a build that knows no passphrase refuses the vault (`unsupported_vault_version`) instead of opening another, empty wallet. A vault whose version disagrees with its contents is refused, by every method that checks a password.
  - **Stored, not typed at each unlock,** as the JS decided: unlock, Touch ID and the auto-lock work as before. It protects against the words leaking, not against someone with the vault file and its password.
- **Behavior that stays in main** for the vault and keys:
  - `identity:get-vault-meta`;
  - the composition of `identity:get-status` and `identity:inject-all` results;
  - the IPFS ephemeral-mode fields;
  - the wallet-record guards (see below).

## Phase 1 API

| Method | Params → result | Notes |
|---|---|---|
| `core.hello`, `core.shutdown` | see above | not reachable from any renderer channel |
| `vault.status` | → `{ exists, unlocked, epoch, fingerprint }` | |
| `keys.generate_mnemonic`, `keys.validate_mnemonic` | see parity table | generate returns `{ mnemonic }` |
| `vault.create`, `vault.import`, `vault.unlock`, `vault.lock`, `vault.verify_password`, `vault.change_password`, `vault.delete` | see parity table | create returns `{ mnemonic, addresses }`; import and unlock return `{ addresses }` |
| `vault.touch` | → `{}` | restarts the auto-lock timer if unlocked |
| `host.lifecycle` | `state`: `background`, with `left_at_ms` (Unix time), or `active` → `{}` | an app that runs the engine in its own process says where it is ([0018](0018-engine-in-an-app.md#suspension)): the vault locks 5 minutes after it left. Desktop never calls it |
| `vault.export_mnemonic`, `vault.export_private_key` | see parity table | permanent, user-requested backup exports |
| `keys.preview_import` | `{ mnemonic_b64, passphrase_b64?, path? }` → `{ address, path, main_wallet }` | `previewImport` (freedom-browser #1107): the address an import would give, at `path` or the main wallet's, before anything is saved. It is the only check there is on a [passphrase](#passphrases). Needs no vault and keeps nothing; its refusals are `vault.import`'s and [`accounts.add_at_path`](0013-profiles.md#vault-metajson)'s |
| `keys.addresses` | `{ accounts?: [u32], publishers?: [u32] }` → `{ user_wallets, bee_wallet, publishers, radicle: { public_key, did, node_id } }` | public data only; needs an unlocked vault |
| `keys.radicle_did` | `{ public_key }` → `{ did }` | public conversion; works while locked (`readRadicleDid`, `identity-manager.js:381`) |
| `nodes.write_identity` | `{ op_id, node: "bee", data_dir, api_port, p2p_port, run? }` → `{ address }`, or `{ op_id, node: "radicle", home, alias, custody: "sealed", wipe? }` → `{}` | [multi-file protocol](#multi-file-writes). Bee generates a fresh keystore password and writes `config.yaml` as `createBeeConfig` did, with main's per-profile ports; the password goes into the secrets file, or into `config.yaml`'s line where no key store keeps it, and `run` is main's run id for the hand-off sweep ([0013, 5.4c](0013-profiles.md#54c-bees-keystore-password-q16)). The Radicle form is [0008](0008-radicle-service.md#identity-changes)'s: it writes no key file, removes any, needs no vault, and returns no DID. It takes the home's gate, and answers `lock_held` after 5 s while another process holds it. Phase 1's Radicle form, `{ op_id, node: "radicle", home, alias }` → `{ did, node_id }`, wrote the key pair the add-on loaded. The add-on is gone (freedom-browser #1415), and so is that form (0008, step 10): a call without `custody` is refused, `invalid_argument` with `data.reason` `custody_required`, before any gate, journal or key. Recovery still finishes its journal an older core left ([Multi-file writes](#multi-file-writes)) |
| `nodes.op_status` | `{ op_id }` → `{ status: "installed" \| "pending_recovery" \| "not_committed" \| "corrupt" }` | reconciliation after a lost reply |
| `nodes.seal_radicle_key` | `{ recipient }` → `{ enc, ciphertext }`, base64 | main only; [0008](0008-radicle-service.md#the-sealed-release): the Radicle node key, sealed (HPKE) to the key the Radicle service made for one start. `no_vault` only when no vault file exists, `vault_locked`, `invalid_argument`. Implemented in `fc-seal` with the `hpke` crate |
| `vault.reconcile` | see [Reconciliation](#reconciliation) | after a lost mutation reply |

Phase 2 removed the temporary `compat.private_key`, `compat.bee_wallet_key` and `compat.publisher_key` exports ([0002](0002-signing.md)); every caller now gets `unknown_method`.

**Events from the core:** `vault.locked { reason: "manual" | "auto" | "delete" | "shutdown", epoch }` and `vault.unlocked { epoch }`.

### Input validation and secret fields

- **Secret fields travel as base64** of their UTF-8 bytes: `password_b64`, `new_password_b64`, `mnemonic_b64`, `passphrase_b64`, and on the way back `mnemonic_b64`, `passphrase_b64` and `private_key_hex`.
  - Base64 and hex contain no JSON escapes, so the core's decoder borrows them straight from the frame buffer. serde_json makes no scratch copy, and the core decodes them into `Zeroizing` buffers.
  - Main builds the bytes exactly as the JS does today:
    - **passwords:** `Buffer.from(p, 'utf8')`;
    - **mnemonics:** rejected locally with "Invalid mnemonic" when `!isWellFormed()`, as `@scure/bip39` rejects them.
- **Main validates every renderer-supplied argument before dispatch:**

  | Argument | Rule |
  |---|---|
  | Non-secret strings | must be well-formed |
  | Indices | integers in `[0, 2^31)` |
  | Aliases | ≤ 64 bytes |
  | Secret fields | ≤ 256 KiB each |

  - **Out-of-range input** gets the JS error string locally and never reaches the core.
  - **The 256 KiB limit** is a deliberate transport limit. JS has no ceiling, but no UI or generated password comes near it. A test keeps a vault with a 1,025-byte password unlockable.
- **Defense in depth:** the core applies the same rules and answers `invalid_argument`. A malformed field is never a protocol error, so renderer input can't crash the core.
- **Error replies stay small** (#86). An error message quotes at most 64 characters of any input string, an identifier included, and at most 8 names of a list. Quoted whole, a field of combining marks or quotes grows several times over, first in Rust's `{:?}` escapes and then in JSON's, and an error reply past one frame ended the core. As a backstop, a vault-loop error reply that still wouldn't fit a frame keeps its code but gets a fixed message and no data.
- **Renderer access:** `core.hello`, `core.shutdown`, `cancel`, `vault.reconcile`, `nodes.op_status` and `compat.*` aren't reachable from any renderer channel. Only main-internal code calls them.

## Migration in freedom-browser

New code goes in `src/main/core/`:

- `core-process.js`: spawn, handshake, restart and generations, log forwarding.
- `core-client.js`: framing, the pending-request map, deadlines, events, reconciliation, error-code-to-string mapping.
- `vault-backend.js`: the single module that every vault and key consumer imports.

**Every direct consumer of the JS identity stack moves to `vault-backend.js`.** A lint rule (or test) forbids importing `identity/vault`, `identity/derivation` or `identity/formats` anywhere else.

| Consumer | Today | Phase 1 route |
|---|---|---|
| `identity-manager.js` create, import, unlock, lock, status, change-password, delete, generate, validate | JS vault plus `derivedKeys` | `vault.*`, `keys.*` |
| `identity-manager.js:263` publisher key; `swarm-provider-ipc.js:1046`, `feed-store.js:549` | `getPublisherKey` | `compat.publisher_key` for signing; `keys.addresses` for owner lookups |
| `swarm-provider-ipc.js:1035`, `feed-store.js:534` (Bee identity) | `getDerivedKeys().beeWallet` | `compat.bee_wallet_key` for signing; `keys.addresses` for owner lookups |
| `swarm-provider-ipc.js:1050` (`ethereum-wallet` identity), `identity-manager.js:281` | `getUserWalletKey` | `compat.private_key`. JS keeps the "existing mnemonic wallet record required" guard. Phase 2 removes the mode instead of moving it ([0002](0002-signing.md), *Accounts as feed owners*) |
| `wallet/vault-access.js` → `signers.js`, `x402/client.js`, `wallet-ipc.js`, Safe executor | `exportPrivateKey(walletIndex)` | `compat.private_key`. JS keeps the hardware-range and record-type guards at the adapter entry; Ledger, remote and Safe never touch the core |
| `identity-manager.js:554`, `:630`, `:671` node injection | `injection.js` with `derivedKeys` | `nodes.write_identity` (Bee, Radicle). IPFS stays ephemeral, as today |
| `identity-manager.js:719`, `:751` Radicle DID for status | full key derivation | `keys.addresses` / `keys.radicle_did` |
| `identity-manager.js:987`, `:1216`, `:1407` wallet list, create, active address | `deriveUserWallet` | `keys.addresses` for mnemonic records. Stored addresses keep serving locked and device accounts |
| `identity-manager.js:1547`, `:1563`, `quick-unlock.js:256`, `:276` exports | `verifyPassword` plus `exportMnemonic` / `exportPrivateKey` | `vault.export_*`. The Touch ID path unseals the password, then unlocks and exports, as today |
| `quick-unlock.js:111`, `:174`, `:218` password checks | `vault.verifyPassword` in main | `vault.verify_password` (shares the throttle). The credential binding keeps reading the vault file's hash in main, which is public |
| `vault-timer.js`, Swarm reset points (`swarm-provider-ipc.js:374`–`:420`), `vault-access.js:82` | JS `resetAutoLockTimer` | `vault.touch`, sent without waiting for a reply. Same rule as today: only after a successful operation |

**Steps.** Each is one freedom-browser PR, landing after the matching freedom-core release.

1. **Skeleton (dev builds only).** Main spawns the core, does the handshake and supervises it. No behavior changes. This proves packaging, signing and supervision on all three OSes.
2. **The whole Phase 1 slice in one PR:**
   - every consumer in the table moves to `vault-backend.js`;
   - `derivedKeys` and the JS lock state are deleted;
   - Bee and Radicle injection moves to `nodes.write_identity`.

   This PR has to pass the e2e suite, the migration suite and both onboarding flows (password and Quick Setup) on macOS, Windows and Linux, using the real binary.
3. **Delete** `src/main/identity/{vault,derivation,formats,injection}.js`. `vectors/` keeps checking that nothing drifted.

**Phase 2 removes `compat.*`:**
- A core signer backend replaces the vault backend in `wallet/signers.js`.
- `fc-swarm` takes over SOC and feed signing for the Bee wallet and publisher identities. Main removes the `ethereum-wallet` mode, and the core refuses account keys for SOCs ([0002](0002-signing.md), *Accounts as feed owners*).
- Removal order:
  1. `compat.bee_wallet_key` and `compat.publisher_key` go once Swarm signing has moved.
  2. `compat.private_key` goes only after **both** EVM signing has moved and main has removed Swarm's `ethereum-wallet` mode.
- Each removal PR includes a check that no call sites are left.

### Rollback

- **No runtime switch.** A runtime switch would mean a release in which two writers, the JS vault and the core, share one identity directory without sharing the lock. Step 1's `FREEDOM_CORE=1` opt-in exists only in dev builds (`!app.isPackaged`), while the core does nothing yet. Step 2 removes it: from then on the core always runs, and no JS code path is left to switch back to.
- **Rollback is a hotfix release** that reverts step 2. That's safe because the JS reads everything the core writes. `vectors/` checks vault files and Bee keystores written by Rust against the pinned JS, in CI, on every change.
- **But not a bare revert.** Step 1's code never runs `recover`, but a JS writer must (see [Lifetime lock](#lifetime-lock)). The hotfix keeps shipping the binary and runs `recover` at startup, before it starts any node, so a journal the core left behind is finished first.

### Quick unlock

Quick unlock stays in the shell for Phase 1:
1. Main does the Touch ID prompt.
2. It unseals the password with `safeStorage`.
3. It sends the password to `vault.unlock` or `vault.verify_password`.

The password crosses the pipe, which is no worse than today, where it is used in main directly. Phase 5 re-wraps it into the OS keychain with biometric access control, and the core then uses it directly. That is also the long-term fix for Quick Setup users, whose only copy of the password is the `safeStorage` blob. **That blob must stay valid until the re-wrap exists.** So the core never rewrites the vault on read (see [Reconciliation](#reconciliation)).

## Crates

| Crate | Kind | Contents |
|---|---|---|
| `fc-keys` | logic | BIP-39 (`@scure/bip39` rules), BIP-32 on `k256` (every intermediate secret zeroized), SLIP-10 Ed25519, the path registry. Encoders: EIP-55, Web3 keystore v3 (scrypt; password NFKC, as ethers does), OpenSSH v1 with an injectable check integer, did:key. One deviation (`openssh-padding`, #77): the reference pads an OpenSSH private section that is already aligned with a full 8 bytes. OpenSSH's reader accepts that, but ssh-key, which Radicle reads keys with, refuses it, so a Radicle alias whose length is 5 mod 8 gave a key radicle-node can't load. The core pads it with none, as OpenSSH's writer does. The IPFS encoder is kept for the vectors only. |
| `fc-vault` | logic | The passworder v6 format (PBKDF2-SHA-256, iterations from `keyMetadata` or the legacy 10,000; AES-256-GCM, 16-byte IV, 32-byte salt), the vault envelope, the lock state machine with epochs, the throttle policy and the [separate private payment envelope](../../crates/fc-vault/src/state/payments.rs). Everything is a pure function of (state, event, now), returning the bytes to write. |
| `fc-protocol` | logic | Message types, error codes, the method table, a sans-I/O frame codec, schema generation, base64/hex secret field types decoding into `Zeroizing`. |
| `freedom-cored` | library and binary ([0018](0018-engine-in-an-app.md)) | Stdio transport and writer, control path, vault task, KDF pool, timers, durable writes, the node journal, the lifetime lock with storage qualification, logging, process hardening, and the `hold-lock` subcommand. |

## Secrets in memory

- **Types:**
  - Inside the core, the mnemonic, seed, private keys, passwords and derived AES keys live only in `Zeroizing` or `secrecy` types.
  - Those types implement no `Debug`, `Display`, `Serialize` or `Clone`.
- **Wire boundary:**
  - Secret fields are base64 or hex (see [Input validation](#input-validation-and-secret-fields)), so the JSON decoder never copies them into its scratch buffer.
  - They are decoded into `Zeroizing` buffers, never through `serde_json::Value`.
  - Raw frame buffers and response buffers are wiped once decoded or written.
  - **No buffer the core can't wipe** (#79). The reader and the writer use duplicates of the stdin and stdout descriptors (handles), never std's buffered `Stdin` and `Stdout`. std copies a write smaller than its 1 KiB `LineWriter` buffer into that buffer, and a flush resets its length but never its bytes. Each part of the chunk the reader reads into is wiped as soon as the decoder has copied it into the frames' own buffers, before any frame is handed on, since a delivery can wait for credit. So a lock leaves nothing of a password frame or a secret reply behind in the core, even while a later frame of the same read waits.
  - **Outgoing secrets go through one audited serializer that writes into a `Zeroizing` buffer:**
    - `keys.generate_mnemonic`;
    - `vault.create` and `vault.reconcile` for `create` (the onboarding phrase);
    - `vault.export_*`;
    - `compat.*`.

    A page's `swarm_deriveSharedSecrets` secrets ([0015](0015-window-swarm.md), main's #1153) are no key, but they are the page's alone and get the same care. Their typed answer has a writer of its own in the swarm thread (`wire::secrets_response`), which sizes the response first and writes each secret's hex straight into one `Zeroizing` buffer. From the vault's derivation to that buffer they stay in one wiped buffer the machine's events and outcome share, never a value or a string, so a request the guard refuses drops them wiped too. A unit test on Linux watches every block freed along the way for them (`no_unwiped_copy_of_shared_secrets`).
- **Logging:** log lines carry the method name, request ID, duration and error code. They never include a request or response body, and the core has no body-bearing diagnostics.
- **Process hardening:**
  - **Linux:** `PR_SET_DUMPABLE=0`.
  - **macOS:** `RLIMIT_CORE=0` plus the hardened runtime.
  - Both go through `rustix`'s safe wrappers.
- **What isn't guaranteed:** the core can't wipe copies in main. Passwords and mnemonics pass through JS strings, and `compat` keys through ethers objects. Phase 1 stops main from keeping them resident, and Phase 2 removes the key copies.
- **No `unsafe` in the core** (#103). `freedom-cored` inherits the workspace's `forbid(unsafe_code)`, which no `#[allow]` can lift. The OS calls std lacks are in `fc-sys`, the workspace's only crate with `unsafe` code (AGENTS.md rule 6): each is one reviewed FFI call behind a safe function, today Windows' `GetDriveTypeW` for storage qualification.
- **`mlock` is deferred.** If added, it goes into `fc-sys` too.

## Packaging and release

- **freedom-core release workflow** (`release.yml`, `RELEASING.md`), on tag `cored-vX.Y.Z`, which must match the workspace version:
  - builds `freedom-cored` with `--locked` for five assets, on a runner of each OS:
    - `darwin-arm64`;
    - `darwin-amd64`, cross-built on Apple silicon, so the one asset not smoke-tested;
    - `linux-amd64` and `linux-arm64`, static musl binaries;
    - `windows-amd64`, with the C runtime linked statically;
  - publishes the archives and `SHA256SUMS`, with build provenance (`actions/attest`, Sigstore) for each archive and for `SHA256SUMS`. It ties each file to this repository, `release.yml`, the tagged commit and the run. Releases up to 0.5.0 predate it.
  - The service binaries have release workflows and tags of their own, with the same provenance: `ipfsd-vX.Y.Z` (`release-ipfsd.yml`, design 0007), and `radicled-vX.Y.Z` (`release-radicled.yml`, design 0008).
- **freedom-browser:**
  - `scripts/fetch-freedom-cored.js` pins the release tag and the SHA-256 of that release's `SHA256SUMS`;
  - `npm run core:download` fetches the target's archive and verifies it against the pinned `SHA256SUMS`, and `extraResources` ships it. The SHA-256 pins are what a local build checks;
  - **its CI verifies the build provenance** (decided; the freedom-browser change is pending) of every pinned asset with `gh attestation verify`, against this repository's release workflow and the pinned tag: freedom-cored's, freedom-ipfsd's, and freedom-radicled's once it ships. The release workflow does it first, and a failure to verify fails the job. The download scripts take no Sigstore dependency;
  - on macOS it goes through `mac.binaries`, signed with the hardened runtime and an empty entitlements plist;
  - Windows stays unsigned until the app itself is;
  - Rust is never compiled inside freedom-browser's `release.yml`.
- **Development:** `FREEDOM_CORED_PATH=…/target/debug/freedom-cored npm start`, honored only in dev builds.

## Testing

- **Logic crates:**
  - `vectors/` as the oracle;
  - `proptest` round trips (`tests/round_trips.rs`):
    - fc-protocol's frames, fragmented responses, begin headers, message envelopes and secret fields;
    - fc-seal's seal and open;
    - fc-vault's seal and open;
    - fc-keys' mnemonics and Bee keystores.

    The stream frames' generated tests are `fc-protocol/tests/stream_properties.rs`;
  - `cargo-fuzz` targets (`fuzz/`, their own workspace), run time-boxed in CI: a minute each on every change, five on the daily run:
    - `json_parse`, fc-json;
    - `protocol_frames`: the frame codec, fragment reassembly and stream frames;
    - `protocol_message`: the message decoder and secret fields;
    - `vault_open`: the vault file;
    - `openssh_public`: fc-keys' OpenSSH readers, the streaming `PublicKeyReader` over a private key file and `public_key_of_line`, read back against the writers;
    - `seal_open`: fc-seal's `open` over a relayed seal, and `seal` to any recipient;
    - `chain_answer`: fc-chain's reading of an RPC endpoint's answer, from the HTTP status and body;
    - `naming_answer`: fc-naming's reading of a contenthash record, a CCIP-Read gateway's response and ABI data.
- **Cross-implementation,** in CI on every change: vaults and Bee keystores written by Rust must decrypt in the pinned JS, and OpenSSH files must parse.
- **`freedom-cored` integration tests,** run against the real binary:
  - **Protocol:** the handshake and its timeout, every method, every error code in parity-table order, a protocol error per malformed frame, oversized fields rejected with `invalid_argument`.
  - **Epochs:** lock during an unlock's KDF (the secrets must not come back), auto-lock during a node write.
  - **Deadlines and limits:** a deadline while queued, during the KDF, at commit and while replying; throttle reservation under concurrent guesses.
  - **Crashes:** killed at every commit point of every mutation and node write, each followed by reconciliation and roll-forward.
  - **Lifetime lock:**
    - two processes on one directory, and through a symlink alias;
    - `hold-lock` held across a delete and recreation of the identity directory while a core tries to start;
    - `recover` after a journal left at each install rename;
    - a network-filesystem refusal;
    - EOF mid-frame;
    - parent death before and after the handshake;
    - no `core.hello` within 10 s.
  - **Control path:** lock and shutdown still work with all 64 slots and a burst of status and cancel messages in flight.
  - **Backpressure:**
    - a 1,500-request burst while main reads nothing for 2 s, all answered in order once it reads, with the core taking in stdin only as main reads and its peak memory bounded;
    - the auto-lock landing on time while replies wait: it revokes an export whose job finishes before main reads again;
    - the auto-lock coming due while waiting requests drain, after main reads again: a key request among them gets `vault_locked`, and a `vault.touch` among them doesn't postpone the lock;
    - a cancel and a `core.shutdown` sent while a long backlog drains, each handled before the backlog ends;
    - `core.shutdown`, `vault.lock` and a `cancel` for queued work, each honored behind requests that wait;
    - the stall exit, with an injected clock and, in the binary, with a shortened bound.
  - **Reconciliation:**
    - a lost reply for every mutation, including create and delete, then `vault.reconcile` in each state;
    - made-up pre-state: wrong passwords through any op count toward the throttle, and once it applies the right one gets `throttled`, with no phrase and no unlock;
    - an acknowledged lock between commit and the lost reply, after which the vault stays locked;
    - a directory `fsync` failure after rename or unlink, reported as success with `durable: false`;
    - recovery unavailable, then the pending-recovery record is completed after restart.
  - **Node journal:** crashes after each install rename and before and after journal removal; then `nodes.op_status`.
  - **Input:** a 1,025-byte password vault still unlocks; lone surrogates; passwords with quotes and backslashes; the throttle and the core generation survive malformed renderer input.
- **freedom-browser:**
  - Jest tests for the client against a fake core, including generations, late responses and reconciliation;
  - the proxy contract test against `protocol/schema.json`;
  - the forbidden-import lint;
  - the parity tests from the table;
  - device and deleted-index guards;
  - e2e and migration suites on all three OSes with the real binary before step 2 merges.

## Open questions

1. **Hardware-wallet, phone and Safe accounts:** their records stay in `vault-meta.json`, owned by JS until Phase 5, and they keep working while the vault is locked. Is that acceptable? I think so.
2. **Should `keys.generate_mnemonic` keep the phrase in the core** and hand back a handle? The phrase would then reach the renderer only for display, but it changes the onboarding IPC shapes. Proposed: not in Phase 1.
3. **Windows:** code signing, and an owner-only DACL for secret files, which also matters for alternate profile roots. Tracked in #644's decisions.
4. **Should main lock the vault on suspend or screen lock** (Electron's `powerMonitor` `suspend` and `lock-screen`)? JS doesn't, so it would be a user-visible change for the parity table. The core's auto-lock already counts time asleep (#80); this would lock at the start of a sleep, not when it ends.
