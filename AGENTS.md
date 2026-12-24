# freedom-core: rules for contributors and agents

This repo is the shared Rust core for Freedom Browser: keys, vault, signing, naming, profiles. The plan is in [solardev-xyz/freedom-browser#644](https://github.com/solardev-xyz/freedom-browser/issues/644). Desktop comes first: a `freedom-cored` process under the Electron shell. Mobile links the same crates later through `freedom-mobile-ffi`.

The code holds users' keys and money. Every rule below exists for that reason.

## Hard rules

1. **Deleting is fine** for generated output, scratch files, build artifacts, and branches or worktrees whose PR has merged. Clean up when disk space runs low.
2. **Logic crates do no I/O.** No files, sockets, env vars, threads, async runtimes, or wall-clock reads. Time, randomness and storage come in as parameters or traits, so tests can inject them. The logic crates are `fc-keys`, `fc-vault`, `fc-evm`, `fc-naming` and the others marked "logic" in #644. They must compile for iOS and Android (CI checks this), and stay usable inside a Chromium build later.
3. **No raw private key or seed leaves the core.**
   - **Exceptions:**
     - user-requested backup exports (`vault.export_*`) and the onboarding display of the mnemonic, which are permanent;
     - on iOS, the user's backup copy of the wallet's phrase, which the core writes to the Keychain (iCloud's, or this phone's where it has no passcode) when the user asks for it, and only there (design 0019, "The backup copy"). It is readable without Face ID by the app, and in plain text on the user's own Mac;
     - Bee's node keystore, which `nodes.write_identity` writes for the Bee node main runs (0001, "Multi-file writes"), in the format the JS reference writes, mode `0600` on Unix (on Windows it inherits its containing directory's ACL; 0001 describes the default profile's guarantee and the limit for alternate roots). Its password is kept in the profile's secrets file under the OS key store (design 0013, 5.4c), and is released to antd at each start only as a one-use `0600` file in the hand-off directory under the profile's Freedom root, which the core removes at `nodes.bee_handoff_done`, once the node has answered or exited. Where no key store keeps it (the core has none that answers for the run, its key-store key is dead, or its forget backlog is full), the core writes it into the node's `config.yaml` (0001, K-3), and where the core has no key store at all main keeps [freedom-browser#946](https://github.com/solardev-xyz/freedom-browser/issues/946)'s path: it seals the password with Electron's keyring where there is one, and removes the line once the seal is verified;
     - the sealed release of the Radicle node key to the Radicle service, through `nodes.seal_radicle_key`: sealed (HPKE) to a key the service makes at each start, and only while the vault is unlocked (design 0008, "Keys"). Main relays only ciphertext;
     - in an app, the keys of the Swarm and Radicle nodes, handed in Rust to the node that runs in the same process (design 0020). They reach neither the protocol nor the app's own code.

       No other node key may be released.
     Any new exception needs a design change.
   - Signing APIs take a key reference, never key bytes.
   - Secret types zeroize on drop.
   - Secret types implement no `Debug`/`Display` that prints the bytes, and no `Serialize`.
   - Secret types implement `Clone` only when it's unavoidable.
4. **Key storage:**
   - One lock state: every cache of derived keys hangs off it, and any lock (auto or manual) wipes all of them. A node identity isn't such a cache: once released to its node, it stays there across a lock, for the rest of a start and while the node runs (design 0008, "Keys").
   - Secret files are written atomically (temp file, fsync, rename) with mode `0600`.
   - A password change keeps the old vault until the new one decrypts.
   - Never store a secret next to the thing it protects. The one exception is Bee's keystore password in `config.yaml`, beside `keys/swarm.key`, where no OS key store keeps it (the core has none that answers for the run, its key is dead, or its forget backlog is full) and main hasn't sealed it with Electron's keyring (design 0013, 5.4c; [freedom-browser#946](https://github.com/solardev-xyz/freedom-browser/issues/946)). No new code may add another.
   - OS key-store items hold wrapping keys only, one per profile and policy, never shared between profiles. The one exception is the backup copy on iOS (rule 3), which is an item of its own service. What the iOS app before this core kept in the Keychain, the core reads and removes, and never writes (design 0021).
   - Unlock attempts are throttled.
   These rules come from weaknesses found in the desktop JS code.
5. **The desktop JS implementation is the reference.** Anything that reads or writes user data must reproduce `vectors/` exactly. Never edit a vector to make a test pass. If a vector looks wrong, stop and raise it.
6. **No `unsafe`** (`forbid` at workspace level). One exception is `fc-sys`, which holds the few OS calls the standard library lacks, each a single reviewed FFI call with a `SAFETY` comment behind a safe function. The others are two services, each `deny`, with one `#[allow(unsafe_code)]` on one call in `main`, before any thread starts. `freedom-radicled`'s is its call to `libradicle::process_init`, because libgit2's allocator and search path, and SQLite's allocator, are process-global and have no sound safe form. `freedom-ipfsd`'s is its call to `freedom_ipfs_store::fail_stop_on_oom`, because SQLite's allocator is process-global and `sqlite3_config`, which sets it, has no sound safe form. Every other crate inherits `forbid`, which no `#[allow]` can lift. **No panics in library code:** `unwrap`, `expect` and `panic!` are linted, so return typed errors instead.
7. **Dependencies:**
   - Prefer crates that `freedom-mobile-ffi` already links: `k256`, `alloy-primitives`, `sha2`, `sha3`, `hmac`, `pbkdf2`, `aes-gcm`, `ed25519-dalek`, `zeroize`, `secrecy`, `rusqlite`.
   - Justify every new dependency in the PR description.
   - `cargo deny check` must pass.
   - When bindings arrive, pin UniFFI to exactly 0.32, the version libradicle uses.

## Workflow

- One branch and one git worktree per task, so agents don't share a checkout. Open a PR into `main`. Nothing is pushed to `main` directly.
- **freedom-browser: open PRs only. Never merge into freedom-browser `main`, under any circumstance.**
- **Merge gate:** every PR needs a review by the other model (Claude reviews Codex's work, Codex reviews Claude's), posted as a PR comment. Every finding must be fixed or explicitly answered. Once CI is green, the author squash-merges. The user is not a merge gate.
- For keys, the vault, signing and approvals, the review must be adversarial: it checks parity against the JS reference, secret hygiene and failure paths, not just style.
- Keep PRs small, one concern each. Say in the description what was verified and how.

## Commands

```sh
cargo fmt --all --check
cargo clippy --workspace --all-targets --all-features -- -D warnings
cargo test --workspace --all-features
cargo deny check
```

## Layout

- `crates/fc-*`: library crates. `freedom-cored` is the engine: a program for the desktop, and a library a phone app links (design 0018).
- `vectors/`: golden test vectors generated from freedom-browser's JS, plus their generator.
- `docs/`: design documents.
