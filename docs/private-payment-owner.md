# Private payment owner in the engine

This is an offline exercise of the engine, gated by the debug-only `testhooks` build and `FREEDOM_CORED_TEST_METHODS`. It shares the profile gate, vault, clocks, event loop and epoch-checked replies used by the app. No production method, new filesystem grant, public history row, signing, relay or network access. The only caller is test chrome. Use disposable profiles only.

## Run it

```sh
cargo test -p freedom-cored --features testhooks --test embed private_
cargo test -p freedom-cored --features testhooks --lib private_payments
cargo test -p freedom-cored --test embed no_private_fixture
```

The embedded tests import a disposable wallet, use the test phone key store and start a new engine for each cold open. The adapter has one input of 10,000 units. The wallet offers a transfer of 4,387, a fee of 10 and change of 5,603. A competing plan spends the same input. A challenge refers to the displayed terms, current head and unlock. Every private payment request admitted past the lock and busy checks consumes the outstanding challenge, even a history read, malformed request, decline or failed write. The owner creates a fresh random session for each unlock and independently samples it at approval, commit and handoff.

The fixture knows the destination, input, chain and asset. It generates a distinct packet per offer and keeps local recovery data outside the wire packet. A process-local receiver retains one packet digest across engine restarts and loses the reply. The wallet cannot settle from an exclusion or a caller-provided hash. The receiver must have seen the matching packet. The test process stands in for a chain and supports one admission per scenario. Killing the whole process loses this source of evidence. A real adapter needs independently verified observations and a trusted display.

## Storage and concurrency

The engine holds its identity gate for the entire operation, including detached writes finishing through shutdown. One flight spans the initial read, optional replacement and confirmation. A competing request is refused even across lock and unlock until the old worker returns. Nothing waits for file I/O on the vault loop. The loop borrows the unlocked state, stages with the wallet and vault libraries, and drops the decrypted snapshot before the writer starts.

The two encrypted slots sit in the identity directory. A fixed-size head in the existing Freedom root identifies one slot, its digest and a random enrollment bound into the encryption. The head name uses the identity gate name. All three files have test-only names. Both roots and the lock directory must be stable. A new enrollment requires an explicit request and three absent files. An orphaned first slot, a missing head with existing slots or an unreadable active slot stops recovery. No fallback to an older generation.

An engine killed during a write may leave temporary files containing a staged head or encrypted slot. This test owner ignores those files and never uses them for recovery. Production needs cleanup under the gate.

The head is trusted independently of the identity folder for this exercise. Restoring an old identity folder alone cannot roll back a live reservation. This does **not** detect a rollback of both roots, tampering with the trusted head, full erasure or cloning the wallet. It is unsuitable as a production freshness mechanism. Deployment needs an independent continuity policy, including backup, recovery, moves and deletion. The package does not touch the live wallet format or implement migration.

## When a lock wins

1. The writer flushes the inactive slot and stages the head. Immediately before publishing the head it asks the loop for a one-use commit claim. The loop checks the captured epoch, auto-lock, cancellation and both approval clocks. If refused, the slot alone cannot authorize a handoff.
2. Once granted, the head write may finish across a lock. A failed or uncertain write gives no dispatch permission. Subsequent reads validate the selected bytes and recheck durability. The vault authenticates them against the exact enrollment and scope.
3. Only the original flight can consume the staged approval, after a durable matching readback and another time and unlock check. A lock, cancellation or engine exit after commit can leave an uncertain reservation without a packet. Keep the input excluded in that case. No retry or release follows from absent evidence.
4. A new engine can show the history and record matching settlement. The only source of dispatch authority was the original in-memory review. Settled inputs remain excluded.

See [the owner](../crates/freedom-cored/src/vault/private_payments.rs), [the storage fault matrix](../crates/freedom-cored/src/vault/private_payments/disk.rs) and [the engine scenarios](../crates/freedom-cored/tests/embed/private_payments.rs).
