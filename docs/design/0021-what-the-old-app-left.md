# 0021: What the old app left on a phone

**Status:** proposed. The fourth step of moving the iOS app onto this core, after [0018](0018-engine-in-an-app.md), [0019](0019-phone-wallet.md) and [0020](0020-app-node-keys.md); the app's side and the user's decisions are in freedom-browser-ios's `docs/freedom-core-migration.md`. **Scope:** how a phone that comes from the app without the core keeps its wallet, its accounts, what its sites were allowed, its feeds and its history. **Not here:** tabs, bookmarks and settings, which stay the app's own. [Amends](#amendments) 0018, 0019 and 0020, and AGENTS.md's rule 3.

**The references:** freedom-core at `720809c` (`main`) with 0018 to 0020; the old app is freedom-browser-ios at `22f7ab3` (`main`).

## Summary

- **The old wallet is one more place a wallet can come from,** beside a phrase and a [backup copy](0019-phone-wallet.md#the-backup-copy). The core reads it out of the Keychain, so no Swift code sees the phrase. Making the new wallet is 0019's import, with all it checks.
- **Everything else holds no secret.** Swift reads its old rows and hands them over, one request for each store. The core checks each row, derives and compares what follows from the wallet, and writes its own file.
- **A file of the core says what has been taken.** Until all of it has, nothing new is written to those stores. So a crash at any point only means that the step is done again.
- **Nothing old goes before that.** What iCloud holds of the old wallet goes only if the user asks for it.

## Goals and non-goals

**Goals**
- No interrupted step, lost answer or second device costs a wallet, a feed's owner or a paid batch.
- A row that can't be right isn't taken, and the user can be told so.
- Once it is done, the code for it is small and out of the way. It has to stay: a user may skip this version, or not open the wallet for months.

**Non-goals**
- A way back to the old app's stores. The user decided against a second path.
- "Always allow" rules. The user agreed to have them asked again.

## The old wallet

Three generic-password items of the service `com.freedom.wallet`:

| Account | Data |
|---|---|
| `blob` | AES-256-GCM, as nonce, ciphertext and tag, of `{"version":1,"mnemonic":"…"}`. No additional data |
| `dek` | its key, 32 bytes |
| `level` | `cloud-synced` or `device-bound` |

- **All three are in one place,** `icloud` (synchronized) or `device`. The core looks at each place by itself. The old app took whatever it found first, and so could mix them.
- **There is no passphrase.** The old app had none.
- **A third level, `protected`,** wrapped the key by the Secure Enclave. No released app used it.

**`old_wallet.list {}`** (the chrome; needs no vault) answers `{ wallets: [{ place, address }], failed: [{ place, reason }] }`. A place without any of the three isn't mentioned. Reasons: `incomplete` (one or two of them, which iCloud may still bring), `form` (the seal doesn't open, or what is in it is no phrase), `level`, or the key store's.

**`from_old: { place, address }`** stands on `vault.import` and `vault.recover` in place of the phrase and of `from_copy`. The three are read again, and must give that address (`copy_changed`), for another phone may have written its wallet there since.

- **The policy** follows 0019: one from `icloud` needs `user_presence`. One from `device` takes what the phone has now.
- **`copy: true | false`** is required beside it, since the old items aren't the new wallet's copy. For a wallet from `icloud` the app says that it stays in iCloud Keychain, and sends `true`. For one from `device`, where the phone has a passcode by now, a copy would be the first that leaves the phone. So the app asks.
- **Two phones that each take the same wallet** end up with one copy: the second finds the first's by its address.

**`old_wallet.delete { place, address }`** removes the three of one place, read again right before. The app calls it by itself for `device`, once [all is taken](#in-which-order) and the vault has a copy. For `icloud` it is a question of its own, which names the address and says that phones with the old app lose their wallet.

## What has been taken

`old-app.json`, beside the secrets file, atomic like the rest:

```json
{ "version": 1, "wallet": "0x…" , "taken": ["accounts", "dapp"], "done": false }
```

- **`wallet`** is the address of the wallet that came by `from_old`, or `null`. It is written before the vault's journal commits. So where a vault is there, it counts only if it is that vault's address.
- **`done`** ends it for good. Nothing below can be called after that, and the old wallet is then one the user may restore, like a copy, and no longer one the app is waiting for.
- **Without `done`, the stores are closed.** Each method that would write to one of them answers `old_app_pending`: a new account, a site that connects, a feed, a claim, a payment. Reading works. So nobody can write what the taking would write over, and the app needn't be trusted to keep the order.
- **A new install** has nothing to take and calls `old_app.done {}` at its first start.
- **A file that doesn't read** closes the stores as well, with `storage`.

## The stores

**`old_app.take { store, … }`** (the chrome) writes one store whole, over whatever is there, then adds its name to `taken`. A crash in between means that it is asked for again, and comes to the same. A store that is in `taken` isn't written again, and answers what it is: `{ already: true }`.

It answers `{ taken: n, left: [{ row, reason }] }`, with `row` the number in the request. The core logs the counts and the reasons, and no row.

| Store | Rows | Written to |
|---|---|---|
| `accounts` | `index`, `name`, `hidden`, in the user's order, and the active one's index | `vault-meta.json` |
| `dapp` | `origin`, `account`, `granted_at_ms`, `last_used_at_ms`, and the chain that is selected | `dapp-permissions.json` |
| `swarm` | `origin`, `connected_at_ms`, `last_used_at_ms`, and when messaging, feeds and storage were granted | `swarm-permissions.json` |
| `storage_claims` | `batch`, `origin`, `relay`, `added_at_ms` | `swarm-permissions.json` for a site that is connected, `swarm-storage-claims.json` for any other |
| `feeds` | per site: which of its keys it uses, when granted, and each feed | `swarm-feeds.json` |
| `radicle` | `origin`, `connected_at_ms`, `last_used_at_ms` | `radicle-permissions.json` |
| `published` | the old history's rows | `publish-history.sqlite`, in one transaction |
| `payments` | the old history's rows | `payment-history.sqlite`, in one transaction |

**For all of them:**
- **An origin** must be what [`permission_key`](0012-connections-and-approvals.md) gives for it, or the row is left (`origin`). So no grant ends up under a key no page has, or another page has.
- **No rule** ("Always allow") is taken.
- **A row that doesn't have its form** is left (`form`). Two rows for one key are the app's mistake: `invalid_argument`, and nothing is written.

**Accounts.** Only for the wallet that came by `from_old`, since the old list doesn't say which phrase it goes with; for another wallet the answer is `other_wallet`, and the app goes on without. The core derives each address, which needs the wallet open. All indices are kept, hidden ones too, or a new account would get the address of an old one. A name is cut to 32 characters. `hidden` and the order are new in the file:
- `accounts.set_hidden { index, hidden }` and `accounts.reorder { indices }` write them. The first account can't be hidden, nor the active one.
- **Hiding an account disconnects its sites,** as removing one does.
- **An index is never used again.** Desktop gives the highest one out again once its account is removed. On a phone accounts are hidden and not removed, so `accounts.remove` isn't there.

**`dapp`.** `account` must be the address of one of the wallet's accounts, by which the core finds its index. If not, it is left (`account`), and the site asks again. If the account is hidden, too (`hidden`).

**`swarm` and `storage_claims`.** A claim binds a batch the user has paid for to one site. So here **nothing is left out:** one bad row refuses the request, and an old file that doesn't read is an error the app shows, never an empty list. `swarm` comes first.

**`feeds`.** This one can go wrong without anyone noticing: a feed under another key has another owner, and the site's readers never see an update again.
- A site's key is one of three: the node's (`bee-wallet`), the site's own number (`app-scoped:site:<n>`), or the old counter's (`app-scoped:<n>`). The core derives each one's address, and compares it with the owner that is written beside each feed. A feed with another owner is left (`owner`): it is from an earlier wallet, and this one can't sign for it.
- The counter goes past every number that is in the request, also one that was left.

**`payments`.** Kinds and states have the same names in both. The token goes to `asset` by its contract, its symbol and decimals to the row's metadata, with the reason of a failure. A payment that is `pending` is looked for on its chain like any other. One the old app wasn't sure about is `pending` too, and never `failed`. Payments of an earlier wallet are taken: they are history.

## The nodes until then

- **Swarm** starts with `Own` on its old `identity.json`, whosever key that is. If it is the wallet's, the import [removes it](0020-app-node-keys.md#the-identity-file-of-the-old-app), and the node runs on. Ant's folder stays where it is.
- **Radicle's old key** is a Keychain item, service `freedom.radicle`, account `radicle.node-key`, on this device only. It was the wallet's. While there is no vault and `old-app.json` isn't `done`, `node_start` answers `Wallet` with it. Once the core keeps the wallet's own, it removes the item.

## In which order

1. The app starts, and `old_wallet.list` finds a wallet. It says that the wallet has to be opened once for the new version. Sites, pages and nodes work meanwhile, and what needs a store that is closed says why.
2. `vault.import` with `from_old`. iOS asks for Face ID, as it does for an unlock.
3. `old_app.take` for each store, `accounts` first, for the rest go by them.
4. `old_app.done`. It checks that each store is in `taken` or named in `skipped: […]`, so none is forgotten.
5. The app removes its old rows, and the `device` place of the old wallet.

- **Without an old wallet** it goes straight to 3, and `accounts` is skipped.
- **A wallet that can't be read** doesn't lock the user out. The app shows the reason, offers to look again, and to type the phrase in. With the same phrase nothing is lost but the accounts' names: their addresses come back by adding them. To go on without the wallet is the last choice, after a warning, and deletes nothing.
- **The old app wiped Ant's folder** where the Keychain item of a password was missing that Bee once needed. That goes with the item: a phone set up from a backup has the folder and not the item.
- **After `durable: false`** in any answer, the app removes nothing old until a `quick_unlock.unlock` after its next start has worked.
- **Step 5 can be repeated.** It is done at each start after `done`, until nothing is left.

## Tests

- **Old items as the old app writes them,** made by CryptoKit and recorded, with every way to be broken: each one missing, in different places, another key, a bad tag, no phrase, `protected`.
- **Two phones and an old one** on one iCloud Keychain in memory: the old one writes another wallet between the list and the import, before the delete, and after everything.
- **A crash after every write** of steps 2 to 4, and the whole run once more. The files then equal those of a run without one, byte for byte.
- **Each store:** every reason a row is left, and that a closed store takes no write by any method that has one.
- **Feeds of all three kinds,** with owners from the old app's own derivation.
- **Desktop reads the files:** its own loaders over what `take` wrote, `hidden` and the order included.
- **In the app:** its real stores of a phone with the old version, taken over in the simulator, with a test phrase.

## Amendments

- **AGENTS.md, rule 3:** the core reads the old app's items on iOS and never writes them. Radicle's old key goes the way of 0020's.
- **0018, `embed::Stores`:** an `OldApp` beside the others, on iOS only.
- **0019:** `from_old` beside `from_copy`. The non-goal about the old stores is answered here.
- **0020, `node_start`:** Radicle's old key.
- **0013, the vault's metadata:** `hidden` and the order.

## Steps

1. **OLD-1:** `old_wallet.*`, `from_old`, `old-app.json`, the closed stores, Radicle's old key.
2. **OLD-2:** accounts, with `hidden` and the order.
3. **OLD-3:** `dapp`, `swarm`, `storage_claims`, `radicle`.
4. **OLD-4:** `feeds`, `published`, `payments`.

## Options weighed

- **Swift reads the old wallet and sends the phrase.** The import takes one anyway, from a user who types it. But this one would come from the Keychain into Swift's memory on every phone, which is what this whole move is to end.
- **The core reads the old app's database.** It would have to know SwiftData's tables, which Apple may change.
- **One request with everything.** One bad row would hold up the wallet, and the answer to a crash would be to do it all again.
- **Everything at the next use of each store.** Then old and new are there side by side for months, and each store has two ways to be read. The user decided against that.
