# 0020: The nodes of an app: who holds their keys

**Status:** proposed. The third step of moving the iOS app onto this core, after [0018](0018-engine-in-an-app.md) and [0019](0019-phone-wallet.md); the app's side and the user's decisions are in freedom-browser-ios's `docs/freedom-core-migration.md`. **Scope:** the keys of the Swarm node and the Radicle node where both run in the app's own process, beside the engine. **Not here:** the desktop's nodes, which keep [0001](0001-freedom-cored.md)'s keystore and [0008](0008-radicle-service.md)'s sealed release; and how an app's old wallet gets here, and what its nodes do until then, which come in a design of their own. [Amends](#amendments) 0008, 0013, 0018 and 0019, and AGENTS.md's rule 3.

**The references:** freedom-core at `720809c` (`main`) with 0018 and 0019; freedom-browser-ios at `22f7ab3` (`main`); Ant v0.5.81; libradicle v0.8.0.

## Summary

- **Both nodes start with the app,** before anyone has opened the wallet. That is so today, and stays so (the user, 2026-12-23). So their keys have to be somewhere that Face ID doesn't guard.
- **Today that is Swift's work:** it derives both keys from the phrase, writes one to a file in plain text and the other to the Keychain, and reads them again at each start.
- **From here on the core keeps them,** sealed in the profile's secrets file under a key that asks for nobody. It hands each to its node in Rust, inside the process. Swift sees an address and a DID.
- **Only the wallet's keys are the core's.** Without a wallet a node has the identity in its own folder, which the node makes and keeps, as today. Neither the core nor the app ever changes or removes that one, so it is there again when the wallet goes.
- **Ant keeps the two apart by itself.** It notes whose account the state in its folder is, and sets it aside when another key starts.

## Goals and non-goals

**Goals**
- No Swift code holds a node's key, and no file has a wallet's in plain text.
- A node never runs on the state of another identity, whatever was interrupted.
- Nobody loses a node's own key, and the money and storage that hang on it.
- What is lost of the wallet's can be made again: every key here follows from the phrase.

**Non-goals**
- Keeping a node's key from code that runs in the app. Whoever has the process has the running node too.
- Deciding when a node runs. That is the app's, as it is main's on desktop.

## Today

| | Swarm | Radicle |
|---|---|---|
| Key | `m/44'/60'/0'/0/1`, a wallet of its own with the node's money | `m/44'/73404'/0'/0'/0'` |
| Kept in | `Documents/swarm/identity.json`, in plain text, and so in the phone's backups | the Keychain, this device only |
| Written | when a wallet is made or opened, if the node's address is another | the same |
| Without a wallet | the node makes one, in the same file | the node makes one, in its folder |
| Given to the node | by the file | by `start_with_key`, through UniFFI, which leaves copies in Swift's memory |

Both can take a key that is on no disk: Ant as `identity_json` in `ant_init_with_config`, libradicle in `start_with_key`.

**Whose state Ant's folder holds** Ant has seen to since August 2026, before the first public release of the app: `account.json` names the account. If another starts, its postage, uploads, chequebook and settlement move to `accounts/<address>/`, and come back when it does (`bind_account_state`). Peers and the chunk cache are nobody's and stay. The old app removes a part of it by hand, by names Bee used, and the whole folder when a wallet is deleted.

What Ant can't tell, it can't tell today either, and this design changes nothing about it: two phones with one wallet give out the same stamps, and where `account.json` is broken, the account's state is set aside as nobody's (`accounts/unknown`) and doesn't come back by itself. Both are Ant's to solve.

## What the core keeps

Two entries in the [secrets file](0013-profiles.md#54a-the-key-store-and-the-quick-unlock-re-wrap-q13a-q13b), in an app only, under the profile's `unattended` key, whatever the wallet's own policy is:

| Name | Value |
|---|---|
| `node-key.swarm` | the 32-byte secp256k1 key |
| `node-key.radicle` | the 32-byte Ed25519 secret seed |

- **Bound to the vault,** by the fingerprint, as the vault's credential is, where RPC API keys, under the same key, are bound to nothing. An entry of another vault, or of none, isn't used. It goes at a start, in `vault.refresh`, and in the write that takes the credential off, also where there is no credential to take off.
- **Written whenever a vault job has the phrase in hand:** the unlock, the exports, and the three that make a wallet. The job compares what is kept with what the phrase gives, and writes both where one is missing, another's, or doesn't open. That comes after its own work, once the vault's journal is settled, and before the answer. If it fails, the job has worked all the same, the log says so, and the next one tries again.
- **So none is ever the only copy.** Losing one costs a node's start before the next unlock, and no more.

### A shared key that is gone

On a phone that was set up from a backup, the `unattended` key is as gone as the wallet's own, and with it all that was sealed under it. The secrets file has room for one key of a policy, and today only entries of one kind may go with a dead one: [an RPC API key that is set](0013-profiles.md#54a-the-key-store-and-the-quick-unlock-re-wrap-q13a-q13b) takes the other RPC API keys down, and nothing else. A credential staged over a dead key with any other entry under it is refused.

**In an app, node keys and RPC API keys both go with a dead key,** whoever replaces it:

| Who replaces it | What goes with it |
|---|---|
| the node keys, written after an unlock | node keys, RPC API keys |
| an RPC API key that is set | the same |
| the credential, in `vault.recover`, `vault.create` and `vault.import` | the same, and what they take down today |

- **Node keys are written again at once,** if a wallet is open. RPC API keys the user has to enter again, and `secrets.rpc_api_key_status` says so. The log names what went.
- **A credential goes only by its own paths,** as in 0013. So as long as `quick-unlock` or `quick-unlock.next` lies under the key, the first two rows change nothing and fail, also while the wallet is open.
- **One `not_found` isn't enough** for any of the three. It takes [0019's test](0019-phone-wallet.md#a-vault-whose-key-is-gone), asked of this key, under the lock the write holds: the Keychain doesn't find it, keeps an item made for the test, and still doesn't find it.

On desktop nothing changes.

## Handing a key to its node

```rust
/// A node that runs in this process.
pub enum Node { Swarm, Radicle }

/// What it starts with.
pub enum NodeStart {
    /// The wallet's key.
    Wallet(NodeKey),
    /// There is no wallet: the identity in the node's own folder.
    Own,
    /// There is one, and its key isn't kept: after the next unlock.
    AfterUnlock,
}

impl Engine {
    pub fn node_start(&self, node: Node) -> Result<NodeStart, NodeStartError>;
}
```

- **Rust only.** No method of the protocol answers a key, or takes one.
- **`NodeKey` is wiped on drop,** isn't `Clone`, and prints nothing.
- **An engine that ends hands nothing out any more,** also in a call that waited for the key store meanwhile.
- **It takes no lock,** since a vault job holds the secrets file's while iOS asks for a face. It reads the vault's fingerprint, the secrets file, which is always one whole version, and the key. Then it reads the fingerprint again, and starts over if that has changed. An entry of another vault is `AfterUnlock`.
- **From `core.hello` on,** and `not_ready` before. While a journal of the vault's stands that couldn't be settled, nobody knows which vault it will be: `storage`, and nothing starts.
- **While the phone is locked** the Keychain gives nothing out (`unavailable`). The app tries again once it is unlocked.
- **A key that isn't found** is `AfterUnlock`. Nothing is dropped on that account: the unlock looks closer.

**freedom-mobile-ffi** has the two callers, as functions of its C interface, and the two that end what they started. The first two pass the answer on and add nothing to it:

| Function | What it does |
|---|---|
| `freedom_core_start_swarm(engine, folder, config_json, own, setup, …)` | `ant_init_with_config`, for `Wallet` with `identity_json` put in here. With `own` the core isn't asked, and it is always the identity in the folder. A `config_json` that has one is refused. The nonce is 32 zero bytes, as desktop's antd has it for the wallet's key, so the overlay is the same |
| `freedom_core_start_radicle(engine, home, alias)` | `start_with_key` or `start` of libradicle's UniFFI crate, so that the calls the app has for the rest find the same node |
| `freedom_core_stop_swarm()` | ends the gateway, then the node. Afterwards the app's pointer to the node must not be used |
| `freedom_core_stop_radicle()` | libradicle's `shutdown`, and its answer |

Each start says which of the three it was, and starts nothing for the last. Neither falls back to the node's own identity.

**`setup` is the app's turn between the start and everyone else's.** Ant's chain transport, its SWAP switch and its gateway have to be set on a node before anyone uses it. So the start calls `setup` once with the node, on its own thread and still under the lock described next. Where it answers that it failed, the node ends, and the start with it.

**The library owns the node, the app borrows it.** The app never calls `ant_shutdown`, or libradicle's own `start`, `start_with_key` and `shutdown`: a node ended past the lock would leave the library with one that isn't there.

**A start is one step, and a stop waits for it.** Today a node that is stopped while it starts is marked as stopped, and ends later. Each of the two therefore has one lock in freedom-mobile-ffi, held from the key to the node that runs, and for the whole of a stop. **A stop also ends the starts that were asked for before it** and still wait for the lock: they answer `stopped`, and start nothing. Both are called off the main thread.

## The identity file of the old app

`identity.json` can hold the wallet's key, because the old app wrote it there. As a node's own identity it would outlive the wallet. So the app names Ant's folder in `core.hello` (`swarm_dir`), and the core takes that file off.

**Its form says who wrote it.** Every version of the app wrote a nonce of zeros and no key for the network. Ant, for an identity of its own, always writes a random nonce and that key. So a file of the first form holds a key that follows from a phrase. The address of the key says from which wallet. It may be another one than the wallet that is there, and then nothing here knows whether anyone still has that phrase.

- **In each job that has the phrase,** once both entries are on the disk and have been read back, the file goes if it is of this form and this wallet's. A node that runs has read it already, and goes on.
- **With `quick_unlock.delete` and `vault.discard`** it goes too, once the vault has. A deletion that fails has cost nothing.
- **Any other file stays.** It is the node's own, or another wallet's. So does one whose content is broken, which Ant can't use either.

**Whose the file is, a deletion has to know.** `quick_unlock.delete` has the phrase, and with it the address. `vault.discard` can't open the vault. It takes the address of the metadata, if that names this vault and has a valid one, else that of the key that is [kept](#what-the-core-keeps) for this vault's node, if it still opens. Where neither says, and there is a file of this form, `vault.discard` changes nothing and answers `other_wallet` with `data.identity`, the file's address. The app asks the user, and calls again with `identity: { address, delete }`. With `delete: false` the file stays, and is the node's own identity from then on, also where something says by now that it was this wallet's.

**A note joins the two.** Before the vault's deletion, `leaving-node.json` beside the vault gets the vault's fingerprint and the file's address, flushed. If that fails, or the file can't be read, nothing is deleted: `storage`. Afterwards, at each start of the engine and in `vault.refresh`, the note is settled:

- The vault it names is gone: the file goes, if it is still that address's, and then the note.
- The vault is there: only the note goes.

A deletion settles a note from before it first, and goes on only if that works: the older one would otherwise take effect with this vault's end, whatever the user says now. And no wallet is made beside a note that can't be settled.

Until it is settled, `node_start` answers `storage` for Swarm where there is no vault, for Ant's own identity would be the deleted wallet's. The deletion then answers `durable: false`, for which the app calls `vault.refresh` as it always does.

## When the identity changes

**`nodes.identities {}`** (the chrome, in an app only; a job of the vault) says what each node should be: `{ swarm: { from, address? }, radicle: { from, did? } }`, with `from` as `own`, `after_unlock` or `wallet`.

The app asks after it has made, opened, recovered or deleted a wallet, and compares with what its nodes say they are, as it does today. Where one differs, it stops the node and starts it. **It clears nothing.** Ant sets aside what is another account's, and Radicle's folder holds repositories, which belong to nobody.

**A node's own identity can have money and storage.** The user can't reach them while the node runs as the wallet. So before the first switch away from one, the app asks the node for its balances and its storage. Where there is any, or the node can't tell, the app asks the user, and until they agree it starts Ant with `own`.

The app writes down what was agreed, with the node address of the wallet it was agreed for, and reads it at every start. While Ant's folder has an `identity.json` and nothing is written down for this wallet, the node's own identity runs, and the question is still open. So a restart never decides it. Nothing is lost either way.

**Deleting a wallet:**
1. The app stops both nodes, and starts none until 3.
2. `quick_unlock.delete`, or `vault.discard`.
3. It starts both again. After an answer that never came, or `durable: false`, it calls `vault.refresh` first.

The state of the wallet's account stays in `accounts/<address>/`. It holds no key. If the wallet comes back, its batches go on where they were, which matters: a stamp that is given out twice is worthless.

**A start between 1 and 2,** against this rule, would leave a node that runs under the wallet's key until it ends. The comparison after 3 finds it.

**Not in an app:** `nodes.write_identity`, `nodes.seal_radicle_key`, and the hand-off of Bee's password. They are for nodes that run in processes of their own.

## What it costs

- **Code in the app reads both keys without Face ID** while the phone is unlocked, as today. The Swarm node's wallet holds what the user has paid in for storage.
- **They no longer lie in backups.** A phone set up from one starts its nodes after `vault.recover`, or the first unlock.
- **A node with an identity of its own keeps its key in its folder,** in plain text, as Ant and libradicle write it. It is no key of the wallet's.
- **The app offers no address of such a node,** for a payment or to copy. It shows one only where `nodes.identities` says `wallet` and the running node has it.

## Tests

- **Every way a wallet comes and goes,** over the stores in memory: made, imported, opened, recovered, deleted, discarded. A key is only ever the present wallet's. A crash at every write of an import, of an unlock that replaces the shared key, and of a deletion: exactly what that step left is there, and the next job finishes the rest.
- **A shared key that is gone:** each row of the table above, under both policies of the wallet, with node keys and an RPC API key beside each other. For the node keys' own write, a single `not_found`, and a store that keeps nothing, drop nothing.
- **A write that fails** leaves the wallet open, and the next unlock writes it.
- **`node_start` against each vault job** that runs at the same time, one that waits for a face included: it answers at once, and never with a key of a wallet that isn't there.
- **`identity.json`:** the wallet's, another wallet's, the same key with another nonce, the node's own, broken, unreadable, and none, before each job that removes it, and a folder it can't be removed from. A deletion that fails leaves it. For a discard after a restore: with metadata, with none or one without an address, with the kept key, and with each answer of the user.
- **The keys are desktop's:** `vectors/` for both derivations, and the address and DID the nodes then report.
- **No key** in an answer, an event or a log line.
- **In freedom-mobile-ffi,** with a real Ant: own identity, wallet, own identity again. Each reports its address, the chequebook and the batches of each are back, and nobody's `identity.json` has changed. A stop during a start leaves nothing running, also with a second start that waits. The same for Radicle's DID.
- **A folder of the old app** keeps its address, overlay and batches across the change.

## Amendments

- **AGENTS.md, rule 3:** one more exception: in an app, the Swarm and Radicle nodes' keys, handed in Rust to the node that runs in the same process.
- **0008:** [Keys](0008-radicle-service.md#keys) describes the service. In an app there is none, and Radicle starts without an unlock.
- **0013:** the names `node-key.swarm` and `node-key.radicle`. In an app, what may go with a dead key is wider, as above.
- **0018, `embed`:** `Engine::node_start`, and `swarm_dir` in an app's `core.hello`.
- **0019:** `vault.discard` takes `identity`, and can answer `other_wallet` with `data.identity`. "Other secrets under a dead key" in [Later](0019-phone-wallet.md#later) is answered here.

## Steps

1. **NOD-1:** the entries, the dropped key, `node_start`, `identity.json`, `nodes.identities`.
2. **NOD-2,** in freedom-mobile-ffi: the four functions.

## Options weighed

- **The keys derived at each start.** It needs the unlock, so no node would run before it. The user decided otherwise for the phone.
- **Each key as a Keychain item,** as Radicle's is today. Key-store items hold wrapping keys only (AGENTS.md, rule 4), and one rule for all secrets is easier to keep right than two.
- **The core keeps every node's key,** also one the node made. Then it would have to take over `identity.json` and Radicle's key file, exactly and without a gap, for keys that guard nothing of the user's.
- **A sealed release over the protocol,** as 0008 has it. It protects a relay through another process's memory. Here is only one process.
- **A folder for each identity.** Ant does that inside one folder, and shares the cache, which can be a gigabyte.
- **The core notes whose state the folder holds,** and the app clears it at a switch. That was the first draft. Ant has done the first for months, and the second could throw away a node's only key.
