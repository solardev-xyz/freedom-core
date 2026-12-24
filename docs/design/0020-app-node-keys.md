# 0020: The nodes of an app: who holds their keys

**Status:** proposed. The third step of moving the iOS app onto this core, after [0018](0018-engine-in-an-app.md) and [0019](0019-phone-wallet.md); the app's side and the user's decisions are in freedom-browser-ios's `docs/freedom-core-migration.md`. **Scope:** the keys of the Swarm node and the Radicle node where both run in the app's own process, beside the engine. **Not here:** the desktop's nodes, which keep [0001](0001-freedom-cored.md)'s keystore and [0008](0008-radicle-service.md)'s sealed release; and how an app's old wallet gets here, and what its nodes do until then, which come in a design of their own. [Amends](#amendments) 0008, 0013, 0018 and 0019, and AGENTS.md's rule 3.

**The references:** freedom-core at `720809c` (`main`) with 0018 and 0019; freedom-browser-ios at `22f7ab3` (`main`); Ant v0.5.81; libradicle v0.8.0.

## Summary

- **Both nodes start with the app,** before anyone has opened the wallet. That is so today, and stays so (the user, 2026-12-23). So their keys have to be somewhere that Face ID doesn't guard.
- **Today that is Swift's work:** it derives both keys from the phrase, writes one to a file in plain text and the other to the Keychain, and reads them again at each start.
- **From here on the core keeps them,** sealed in the profile's secrets file under a key that asks for nobody. It hands each to its node in Rust, inside the process. Swift sees an address and a DID.
- **Only the wallet's keys are the core's.** Without a wallet a node has the identity in its own folder, which the node makes and keeps, as today.
- **The node's folder says whose state it holds,** so no start puts one identity on another's.

## Goals and non-goals

**Goals**
- No Swift code holds a node's key, and no file has one in plain text.
- A node never runs on the state of another identity, whatever was interrupted.
- Nobody loses a node's own key, and the money and storage that hang on it, without having agreed.
- What is lost can be made again: every key here follows from the phrase.

**Non-goals**
- Keeping a node's key from code that runs in the app. Whoever has the process has the running node too.
- Deciding when a node runs, and what of its state goes when its identity changes. That is the app's, as it is main's on desktop.

## Today

| | Swarm | Radicle |
|---|---|---|
| Key | `m/44'/60'/0'/0/1`, a wallet of its own with the node's money | `m/44'/73404'/0'/0'/0'` |
| Kept in | `Documents/swarm/identity.json`, in plain text, and so in the phone's backups | the Keychain, this device only |
| Written | when a wallet is made or opened, if the node's address is another | the same |
| Without a wallet | the node makes one, in the same file | the node makes one, in its folder |
| Given to the node | by the file | by `start_with_key`, through UniFFI, which leaves copies in Swift's memory |

Both can take a key that is on no disk: Ant as `identity_json` in `ant_init_with_config`, libradicle in `start_with_key`.

## What the core keeps

Two entries in the [secrets file](0013-profiles.md#54a-the-key-store-and-the-quick-unlock-re-wrap-q13a-q13b), in an app only, under the profile's `unattended` key, whatever the wallet's own policy is:

| Name | Value |
|---|---|
| `node-key.swarm` | the 32-byte secp256k1 key |
| `node-key.radicle` | the 32-byte Ed25519 secret seed |

- **Bound to the vault,** by the fingerprint, as the vault's credential is. RPC API keys, under the same key, are bound to nothing and stay when a wallet goes. An entry of another vault, or of none, isn't used, and goes with the credential: at a start, in `vault.refresh`, and when the wallet is deleted.
- **Written whenever the vault opens or is made:** `quick_unlock.unlock`, `vault.create`, `vault.import` and `vault.recover` have the phrase, so they compare what is kept with what it gives, and write both where one is missing, another's, or doesn't open. That comes after the vault's own work and before the answer. If it fails, the wallet is open all the same, the log says so, and the next unlock tries again.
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
- **A credential goes only by its own paths,** as in 0013. Where one lies under the dead key, no wallet opens, so there are no node keys to write.
- **The node keys' own write is nobody's request,** so one `not_found` isn't enough for it. It takes [0019's test](0019-phone-wallet.md#a-vault-whose-key-is-gone): the Keychain doesn't find the key, keeps an item made for the test, and still doesn't find it.

On desktop nothing changes.

## Handing a key to its node

```rust
/// A node that runs in this process.
pub enum Node<'a> {
    /// Ant, with its data in `folder`.
    Swarm { folder: &'a Path },
    Radicle,
}

/// What it starts with.
pub enum NodeStart {
    /// The wallet's key.
    Wallet(NodeKey),
    /// The identity in the node's own folder, which the node makes if there
    /// is none.
    Own,
    /// Nothing yet: there is a wallet, and its keys aren't kept.
    AfterUnlock,
    /// Nothing yet: the folder holds another identity's state.
    OtherIdentity,
}

impl Engine {
    pub fn node_start(&self, node: Node<'_>) -> Result<NodeStart, NodeStartError>;
}
```

- **Rust only.** No method of the protocol answers a key, or takes one.
- **`NodeKey` is wiped on drop,** isn't `Clone`, and prints nothing.
- **It is read under the secrets file's lock,** once a journal that was left is settled. So a start never gets the key of a wallet that has just been deleted, or none for one that has just been made.
- **From `core.hello` on,** and `not_ready` before.
- **While the phone is locked** the Keychain gives nothing out (`unavailable`). The app tries again once it is unlocked.
- **A key that isn't found** is `AfterUnlock`. Nothing is dropped on that account: the unlock looks closer.

**freedom-mobile-ffi** has the two callers, as functions of its C interface. They pass the answer on and add nothing to it:

| Function | What it does |
|---|---|
| `freedom_core_start_swarm(engine, folder, config_json, …)` | `ant_init_with_config`, for `Wallet` with `identity_json` put in here. A `config_json` that has one is refused. The nonce is 32 zero bytes, as desktop's antd has it for the wallet's key, so the overlay is the same |
| `freedom_core_start_radicle(engine, home, alias)` | libradicle's `start_with_key` or `start` |

Each says which of the four it was, and starts nothing for the last two.

### Whose state the folder holds

Ant's folder is full of what belongs to one identity: its peers, its storage, its chequebook. With `identity.json` in it, that was plain. A wallet's key leaves no such file, so **the core writes one that names it:** `wallet-identity.json`, `{"version":1,"address":"0x…"}`, atomically and before it answers `Wallet`.

| In the folder | The core keeps this wallet's key | There is no wallet | The key isn't kept |
|---|---|---|---|
| nothing of either | `Wallet` | `Own` | `AfterUnlock` |
| `wallet-identity.json`, this address | `Wallet` | `OtherIdentity` | `AfterUnlock` |
| `wallet-identity.json`, another address | `OtherIdentity` | `OtherIdentity` | `AfterUnlock` |
| `identity.json`, with the wallet's key and the zero nonce | `Wallet`, and the file goes | `Own` | `Own` |
| `identity.json`, any other | `Own` | `Own` | `Own` |

- **So whatever was interrupted, a start never puts one identity on another's state.**
- **The fourth row is a phone that comes from the app before.** Its node runs on as it was. Once the wallet is open, the next start takes the key from the core and removes the file, in this order: `wallet-identity.json` written, `identity.json` removed, both flushed. With both there, `identity.json` counts. The app restarts the node right after that unlock, and offers to delete the wallet only then: once a wallet is gone, nothing tells its key in `identity.json` from the node's own.
- **A file that doesn't read** is an error, and nothing starts or goes.

Radicle's folder needs none of this. Its state is repositories, which belong to nobody, and `start_with_key` leaves the folder's own key alone.

## When the identity changes

**`nodes.identities {}`** (the chrome, in an app only; a job of the vault) says what the nodes should be: `{ from: "own" }`, `{ from: "after_unlock" }`, or `{ from: "wallet", swarm: { address }, radicle: { did } }`.

The app asks after it has made, opened, recovered or deleted a wallet, and compares with what its nodes say they are, as it does today. Where one differs, it switches: it stops the node, removes the state that belongs to the old identity with the file that names it, and starts it.

**A node's own identity can have money and storage,** and both are lost with its key. So before a switch away from one, the app asks the node for its balances and its storage. Where there is any, or the node can't tell, the node stays as it is until the user has agreed, having seen what stays behind. The file then isn't removed but renamed, to `identity.own.json`.

**Deleting a wallet:**
1. The app stops both nodes, and starts none.
2. `quick_unlock.delete`, or `vault.discard`. The entries go in the write that takes the credential off.
3. The app clears Ant's folder, and starts both. If it didn't get that far, the start answers `OtherIdentity`, and it does so then.

A node the app didn't stop keeps its key until it ends. It couldn't have been given back.

## What it costs

- **Code in the app reads both keys without Face ID** while the phone is unlocked, as today. The Swarm node's wallet holds what the user has paid in for storage.
- **They no longer lie in backups.** A phone set up from one starts its nodes after `vault.recover`, or the first unlock.
- **A node with an identity of its own keeps its key in its folder,** in plain text, as Ant and libradicle write it. It is no key of the wallet's.
- **The app offers no address of such a node,** for a payment or to copy. It shows one only where `nodes.identities` says `wallet` and the running node has it.

## Tests

- **Every way a wallet comes and goes,** over the stores in memory: made, imported, opened, recovered, deleted, discarded, each with a crash at every write. A key is only ever the present wallet's.
- **A shared key that is gone:** each row of the table above, under both policies of the wallet, with node keys and an RPC API key beside each other. For the node keys' own write, a single `not_found`, and a store that keeps nothing, drop nothing.
- **A write that fails** leaves the wallet open, and the next unlock writes it.
- **`node_start` against a delete** that runs at the same time: the key before it, or what the table says without a wallet.
- **The table above,** each cell, and a crash at each step of the fourth row.
- **The keys are desktop's:** `vectors/` for both derivations, and the address and DID the nodes then report.
- **No key** in an answer, an event or a log line.
- **In freedom-mobile-ffi:** a node started from a wallet's key reports `nodes.identities`' address, writes no `identity.json` and no `keys/radicle`, and a node without a wallet starts as before. A folder from the app before keeps its overlay across the change.

## Amendments

- **AGENTS.md, rule 3:** one more exception: in an app, the Swarm and Radicle nodes' keys, handed in Rust to the node that runs in the same process.
- **0008:** [Keys](0008-radicle-service.md#keys) describes the service. In an app there is none, and Radicle starts without an unlock.
- **0013:** the names `node-key.swarm` and `node-key.radicle`. In an app, what may go with a dead key is wider, as above.
- **0018, `embed`:** `Engine::node_start`.
- **0019, [Later](0019-phone-wallet.md#later):** "Other secrets under a dead key" is answered here.

## Steps

1. **NOD-1:** the entries, the dropped key, `node_start` with its table, `nodes.identities`.
2. **NOD-2,** in freedom-mobile-ffi: the two functions.

## Options weighed

- **The keys derived at each start.** It needs the unlock, so no node would run before it. The user decided otherwise for the phone.
- **Each key as a Keychain item,** as Radicle's is today. Key-store items hold wrapping keys only (AGENTS.md, rule 4), and one rule for all secrets is easier to keep right than two.
- **The core keeps every node's key,** also one the node made. Then it would have to take over `identity.json` and Radicle's key file, exactly and without a gap, for keys that guard nothing of the user's.
- **A sealed release over the protocol,** as 0008 has it. It protects a relay through another process's memory. Here is only one process.
