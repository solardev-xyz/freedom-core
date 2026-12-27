# 0021: What the old app left on a phone

**Status:** proposed. The fourth step of moving the iOS app onto this core, after [0018](0018-engine-in-an-app.md), [0019](0019-phone-wallet.md) and [0020](0020-app-node-keys.md); the app's side and the user's decisions are in freedom-browser-ios's `docs/freedom-core-migration.md`. **Scope:** how a phone that comes from the app without the core keeps its wallet, its accounts, what its sites were allowed, its feeds and its history. **Not here:** tabs, bookmarks and settings, which stay the app's own. [Amends](#amendments) 0018, 0019 and 0020, and AGENTS.md's rule 3.

**The references:** freedom-core at `720809c` (`main`) with 0018 to 0020; the old app is freedom-browser-ios at `22f7ab3` (`main`).

## Summary

- **The old wallet is one more place a wallet can come from,** beside a phrase and a [backup copy](0019-phone-wallet.md#the-backup-copy). The core reads it out of the Keychain, so no Swift code sees the phrase. Making the new wallet is 0019's import, with all it checks.
- **Everything else holds no secret.** Swift reads its old rows and hands them over, one request for each store. The core checks each row, derives and compares what follows from the wallet, and writes its own file.
- **A file of the core says what has been taken.** Until all of it has, the engine runs without those stores, and refuses what needs them. A new start of the engine loads them, and that ends the import. So a crash at any point only means that a step is done again.
- **Nothing old goes before a later start has read the new.** What iCloud holds of the old wallet goes only if the user asks for it.

## Goals and non-goals

**Goals**
- No interrupted step, lost answer or second device costs a wallet, a node's identity, a feed's owner or a paid batch.
- A row that can't be right isn't taken, and the user is told which.
- Once it is done, the code for it is small and out of the way. It has to stay: a user may skip this version, or not open the wallet for months.

**Non-goals**
- A way back to the old app's stores. The user decided against a second path.
- "Always allow" rules. The user agreed to have them asked again.

## The old wallet

Three generic-password items of the service `com.freedom.wallet`:

| Account | Data |
|---|---|
| `level` | `cloud-synced` or `device-bound` |
| `blob` | AES-256-GCM, as nonce, ciphertext and tag, of `{"version":1,"mnemonic":"…"}`. No additional data |
| `dek` | its key, 32 bytes |

- **All three are in one place,** `icloud` (synchronized) or `device`. The core looks at each place by itself. The old app took whatever it found first, and so could mix them.
- **There is no passphrase.** The old app had none.
- **A third level, `protected`,** wrapped the key by the Secure Enclave. No released app used it.

**`old_wallet.list {}`** (the chrome; needs no vault) answers `{ wallets: [{ place, address }], failed: [{ place, reason }] }`. A place without any of the three isn't mentioned. Reasons: `incomplete` (one or two of them, which iCloud may still bring), `form` (the seal doesn't open, or what is in it is no phrase), `level`, or the key store's. Both places can have a wallet, and not the same one. The user picks.

**`from_old: { place, address }`** stands on `vault.import` and `vault.recover` in place of the phrase and of `from_copy`. The three are read again, and must give that address (`copy_changed`), for another phone may have written its wallet there since.

- **The policy** follows 0019: one from `icloud` needs `user_presence`. One from `device` takes what the phone has now.
- **`copy: true | false`** is required beside it, since the old items aren't the new wallet's copy. For a wallet from `icloud` the app says that it stays in iCloud Keychain, and sends `true`. For one from `device`, where the phone has a passcode by now, a copy would be the first that leaves the phone. So the app asks.
- **Two phones that each take the same wallet** end up with one copy, or with two if neither has seen the other's yet. Both have the same address and phrase, and the app shows them as one.

**`old_wallet.delete { place, address }`** removes the three of one place, read again right before, in the order of the table: so until `blob` goes, what is left still says whose it is. A `dek` alone opens nothing. On `device`, where nothing is synchronized, it can only be the rest of such a deletion, and the next call takes it off. Only the items that were there are removed, and where there are none, nothing is: another phone may write a wallet of its own to iCloud meanwhile. A `level` nobody knows is no wallet of the old app's, and stays.

- **`device`:** the app calls it by itself, but only for the wallet it has now, and [last of all](#in-which-order). If it is another wallet, that is a question of its own, which names the address.
- **`icloud`:** always a question of its own. It says that phones with the old app lose their wallet. The Keychain can't delete on a condition: an old phone that writes another wallet there in the same moment would lose that one. So the app never offers it by itself. It stands beside the copies, for a user who wants everything gone. Leaving it costs nothing, since the new copy lies in the same place under the same guard.

## What has been taken

`old-app.json`, beside the secrets file, atomic like the rest:

```json
{ "version": 1, "state": "open", "wallet": "0x…",
  "taken": { "accounts": { "taken": 3, "left": [] } }, "without": [] }
```

An app's `core.hello` says in `old_app` whether there is anything of the old app's on the phone, and the answer's `old_app` has the state:

| State | What it means |
|---|---|
| `open` | The old rows aren't all taken. The first hello writes it. A hello that finds it loads none of [the stores](#the-stores), and starts nothing that works on them. The methods for the vault, the old wallet, the copies, names and chain data work. Each other method answers `old_app_pending`. The table of methods says which is which, and a test lists them |
| `taken` | All are. Written by `old_app.finish`. The engine stays as it is, and the app closes it and opens the next. A hello answers it only where the disk was in the way, as when `done` couldn't be written: then too the stores wait, and the app opens the next engine |
| `done` | The next hello has read each store that was taken, with the reader `take` used, which moves nothing aside, and found the vault's metadata still to be of `wallet` if one of the wallet's stores was, with as many accounts as were taken. Only then does it write `done`, and load them all as at any start. If one can't be read, the state is `open` again, and that one is no longer in `taken` |

- **So the memory never has to follow a file that is written under it,** and the start that ends the import is the proof that the files are there and can be read.
- **Without the file,** at the first start, the hello writes `open` if the app said `old_app: true`, and otherwise `done`: it is a new install then.
- **A file that was lost,** or that isn't one of these, is made anew the same way. But if there is a vault, or any of the stores, the hello writes `done`, whatever the app says. They are the core's own then, and it goes on with them. To take over once more would write over them with what the old app still has, which is nothing. If it was lost while the import was open, what wasn't taken stays with the old app's files. The file may have said that claims were lost, so the new one does. An engine that runs makes none: without the file, `old_app.*`, `nodes.use_wallet` and the deletion of a wallet answer `storage`.
- **`wallet`** is the address of the wallet whose data is taken, or `null` as long as none was there. The first `old_app.take` that finds a vault writes it down. A vault made just before a crash needs no record: the old wallet is still there to compare it with.
- **One wallet all the way.** From when `wallet` is there until `done`, `quick_unlock.delete` and `vault.discard` answer `old_app_pending`, or the rows of one wallet could end up beside another. If the vault is another's all the same, as after files were moved, each store that depends on it answers `other_wallet`. A vault whose key is lost meanwhile can be recovered, from the old wallet too. And `old_app.finish` needs no vault, so the user can always go on.
- **`taken`** has the answer each store gave. The same rows again, from the first, get that answer, and write nothing. An app that didn't hear one asks `old_app.status`, which works with the wallet locked too. When a store is open again, `without` is emptied, and the user is asked anew.
- **`done` is for good,** over a restored backup too. An old wallet that is still in the Keychain is then one the user may restore, like a copy, and no longer one the app is waiting for.
- **A file that can't be read,** for whatever the disk has, is left alone, and the hello answers `taken`.

**`old_app.status {}`** answers the file.

## The stores

**`old_app.take { store, from, rows, last }`** (the chrome) takes one store. A request can't be longer than 1 MiB, so its rows come in as many as it needs, in order, and `from` is the number of its first row. The core keeps them in memory until `last`, up to 32 MiB, one store at a time, and answers `{}` until then. `from: 0` begins anew. What doesn't follow on what is there is `invalid_argument`, and drops it.

With `last` the core writes the store whole, over whatever is there. It reads it back, compares, and adds its answer to `taken`. A crash before that means that it is asked for again from its first row, and comes to the same.

It then answers `{ taken: n, left: [{ row, reason }] }`, with `row` its number, counted over all the requests. After 4,096 of a store's the last is `{ row: null, reason: "more" }`. The core logs the counts and the reasons, and no row.

| Store | Rows | Written to |
|---|---|---|
| `accounts` | `index`, `name`, `hidden` and `active`, in the user's order | `vault-meta.json` |
| `dapp` | `origin`, `account`, `chain_id`, `granted_at_ms`, `last_used_at_ms` | `dapp-permissions.json` |
| `swarm` | `{ site: { origin, connected_at_ms, last_used_at_ms, messaging_at_ms?, storage_at_ms? } }`, the last two where that is granted, and `{ claim: { batch, origin, relay, added_at_ms } }` | `swarm-permissions.json`, and `swarm-storage-claims.json` for the claims of a site that isn't connected |
| `manifests` | `origin`, and `record` as the old file has it | `swarm-manifest-grants.json` |
| `feeds` | `{ site: { origin, key, granted_at_ms, may_write } }`, with `key` the id the core has for it, and `{ feed: { origin, name, topic, owner, manifest, created_at_ms, updated_at_ms, reference } }`, the last two `null` where it was never updated | `swarm-feeds.json` |
| `radicle` | `origin`, `connected_at_ms`, `last_used_at_ms` | `radicle-permissions.json` |
| `published` | `kind`, `name`, `status`, `reference`, `tag`, `batch`, `origin`, `bytes`, `started_at_ms`, `completed_at_ms`, `error` | `publish-history.sqlite`, made anew, in one transaction |
| `payments` | `kind`, `chain_id`, `tx_hash`, `from`, `to`, `asset`, `symbol`, `decimals`, `amount`, `origin`, `status`, `created_at_ms`, `confirmed_at_ms`, `gas_used`, `gas_price`, `failure_reason` | `payment-history.sqlite`, made anew, in one transaction |

**For all of them:**
- **An origin** must be what [`permission_key`](0012-connections-and-approvals.md) gives for it, or the row is left (`origin`). So no grant ends up under a key no page has, or another page has.
- **No rule** ("Always allow") is taken. That a site may sign with the user's Radicle identity is one, since it answers every signature after the first. The app doesn't send them, and a row that has one is left (`form`).
- **A row that doesn't have its form** is left (`form`). Two rows for one key are the app's mistake: `invalid_argument`, and nothing is written.
- **The app reads its old stores strictly.** In several places the old code makes an empty or a default list out of one that can't be read. Here that is an error, which the app shows, and offers to try again.
- **The old files stay where a row was left,** or the whole store was. No code reads them again.

**Accounts.** All indices are kept, hidden ones too, or a new account would get the address of an old one. The core derives each address, which needs the wallet open.
- **So none is left out here.** A row without its form, a number that is there twice, or a list without its main account first and one account active refuses the request.
- The old list doesn't say which phrase it goes with. An old wallet with this vault's address does. If there is none that reads, the app has asked the user whether it is the same phrase, and says `same_phrase: true`, in any of the requests. Otherwise `other_wallet`, and the app goes on without the list.
- A name is cut to 32 characters. `hidden` and the order are new in the file. `accounts.set_hidden { index, hidden }` and `accounts.reorder { indices }` write them. The first account can't be hidden, nor the active one, and a hidden one can't be made active. The order has each account once, the hidden ones too, with the first in its place.
- **A page sees no hidden account:** it isn't among those a site can be connected to.
- **Hiding an account disconnects its sites,** as removing one does.
- **An index is never used again.** Desktop gives the highest one out again once its account is removed. On a phone accounts are hidden and not removed, so `accounts.remove` isn't there.

**`dapp`.** `account` must be the address of one of the wallet's accounts, by which the core finds its index. If not, it is left (`account`), and the site asks again. If the account is hidden, too (`hidden`).
- **A connection goes with its wallet.** The old app tied it to an address, the core's file to the account's number. So after a wallet was deleted and another made, a site would see the new one's address without having asked. In an app, therefore:
  - No wallet is made, whichever way, before the file is without connections. If it can't be written, the request answers `storage`. So the file is always the core's in an app, and a `core.hello` without `dapp` in `grant_moved` is refused.
  - A deletion takes them along as well, and so does each start that finds no vault. Neither fails if the file can't be written, since the first rule still holds.
  - Without a wallet no site can connect to one.
- The old app kept no chain for a site: `chain_id` is the site's own where it lives in a contract, and otherwise the one that is selected.

**`swarm`.** A claim binds a batch the user has paid for to one site. So **no claim is left out:** a bad one refuses the request, and `old_app.finish` can't go on without this store. Sites and claims come together, since the core has both in one record. A claim is taken under whatever origin it has, even one no page can have: all it does is to keep the other sites from the batch. It grants no storage, not even to its own site. A bad row of a site is left as elsewhere. Of more sites than the file holds, 4,096 with origins of 1 MiB together, those used last are taken, and the others are left (`limit`), for this store has no "go on without". For the same reason more claims than fit are taken for claims that don't read. Where the old file with the claims doesn't read, and the user has tried again, the request says `claims: "unknown"`. Nobody can say then which batch is whose. So from then on the question whether a site may add a batch says so too, for each batch no claim is known of: another site of the user's may be using it. [`swarm.describe`](0015-window-swarm.md) has `mayBeClaimed: true` then, and otherwise no such member. `old-app.json` keeps it (`claims_lost`), for good. It is the same when one of the core's own two files doesn't read at a later start: the copy it is moved aside to says so to each start after that. A file that can't be opened for a while stays where it is, and the next start that reads it doesn't warn any more. But a site that is disconnected meanwhile leaves its claims nowhere, and so does one whose claims can't be written: then an empty file, `swarm-storage-claims.json.lost`, says so from then on. The site's entry stays on disk until that file is there. In all these cases `left` has `{ row: null, reason: "claims" }`, in the answer or in `old_app.status`, so the app keeps the old files.

**`manifests`.** What a manifest manages for a site, what the user has changed by hand, and the receipts. Without them the core couldn't take a grant back when the site's manifest no longer asks for it. What a manifest has set to "Always allow" isn't taken here either. The old file has the reason a manifest gives for a capability as a string, where desktop has `{ why }`: the core writes desktop's.

**`feeds`.** This one can go wrong without anyone noticing: a feed under another key has another owner, and the site's readers never see an update again.
- A site's key is one of three: the node's (`bee-wallet`), the site's own number (`app-scoped:site:<n>`), or the old counter's (`app-scoped:<n>`). Where the old row has two, the app sends the one the old app signs with, which is the site's own number. The core derives each one's address, and compares it with the owner that is written beside each feed. A feed with another owner is left (`owner`): it is from an earlier wallet, and this one can't sign for it. So is one whose site isn't there or was left (`site`). The topic has to be the one that its site and its name give (`form`), since no other is ever written to.
- **Whether a site may write feeds** is what its permission in the old app says now. That a site has a key isn't a grant: it outlives one that was taken back.
- The counter goes past every number that is in the request, also one that was left.

**`published`.** The core keeps the newest 10,000 rows. Older ones are left (`limit`). A row that was still uploading is `failed` from the next start on, as after any end of the app. What the user published on the browser's own page has the same origin in both, `freedom://publish`. Only what opens as a page has a `bzz://` link, as on desktop: `data`, `files` and `feed-create`.

**`payments`.** Kinds and states have the same names in both. The token goes to `asset` by its contract, its symbol and decimals to the row's metadata, with the reason of a failure (`failureReason`). Gas and its price are decimal there, and hex in the old rows. A payment that is `pending` is looked for on its chain like any other. One the old app wasn't sure about is `pending` too, and never `failed`. Payments of an earlier wallet are taken: they are history.

## The nodes until then

- **Swarm** starts with `Own` on its old `identity.json`, whosever key that is. If it is the wallet's, the import [removes it](0020-app-node-keys.md#the-identity-file-of-the-old-app), and the node runs on. Ant's folder stays where it is.
- **Radicle's old key** is a Keychain item, service `freedom.radicle`, account `radicle.node-key`, on this device only. It is an identity others know, and can be from another wallet than the one the user picks, where a change was interrupted. So:
  - As long as the item is there and isn't the wallet's own, `node_start` answers a fourth thing: `Kept(NodeKey)`, with a vault and without. `nodes.identities` says `{ from: "old_app", did }`.
  - A job that has the phrase removes the item if its key is the wallet's own, once the core keeps that one.
  - If it is another's, the item stays, and the node goes on with it. `nodes.identities` has the wallet's own DID beside it (`wallet`), and the app asks before it changes to that, as for [a Swarm node with money](0020-app-node-keys.md#when-the-identity-changes). `nodes.use_wallet {}` is the answer, and `old-app.json` has it from then on (`radicle_left`), also over a deletion of the wallet. The item stays even then, for whoever wants it back.
  - **It goes with its wallet, too.** `quick_unlock.delete` and `vault.discard` first take the item off if it is the wallet's, or the node would go on as the deleted one's. The core has the key then, so nothing is lost if the deletion fails, and a deletion that can't take it off doesn't happen. Where a discard has no key to compare it with, the item stays: nothing says whose it is.

## In which order

1. The app starts and says `old_app: true`. If `old_wallet.list` finds a wallet, it says that the wallet has to be opened once for the new version. Pages and nodes work meanwhile, and what needs a store that isn't there yet says why.
2. `vault.import` with `from_old`. iOS asks for Face ID, as it does for an unlock.
3. `old_app.take` for each store: `accounts` first, for the rest go by them, and `swarm` before `manifests` and `feeds`.
4. `old_app.finish { without: […] }`. Each store is in `taken` or named in `without`, so none is forgotten. `swarm` can't be named. The core removes what a `take` may have written for one that is, where a crash kept it from saying so.
5. The app closes the engine and opens the next, which says `done`. It is locked, and asks for Face ID when the wallet is next used.
6. The app removes its old rows of the stores in `taken`, and nothing of those in `without`.
7. Once `quick_unlock.unlock` has worked in an engine after the one that imported, the `device` place of this wallet goes. If the user had asked for a copy, the app first looks whether it is there, and makes it again if not.

- **No old wallet in the Keychain** doesn't mean that there was none: iCloud may bring it later than the phone's backup brought the rows. So where there are rows that need one (more than one account, a connection to a wallet, a feed), it is as with a wallet that can't be read.
- **A wallet that can't be read** doesn't lock the user out. The app shows the reason, offers to look again, and to type the phrase in. To go on without the wallet is the last choice, after a warning that names what is lost with it: the hidden accounts, and which key a site's feeds are signed with. It deletes nothing, and goes on at 3 with `accounts`, `dapp` and `feeds` in `without`.
- **The old app wiped Ant's folder** where the Keychain item of a password was missing that Bee once needed. That goes with the item: a phone set up from a backup has the folder and not the item.
- **Steps 6 and 7 can be repeated.** They are done at each start until nothing is left.

## Tests

- **Old items as the old app writes them,** made by CryptoKit and recorded, with every way to be broken: each one missing, in different places, another key, a bad tag, no phrase, `protected`. Two different wallets in the two places.
- **Two phones and an old one** on one iCloud Keychain in memory: the old one writes another wallet between the list and the import, before the delete, and after everything.
- **A crash after every write** of steps 2 to 5, and the whole run once more. The files then equal those of a run without one, byte for byte, the histories row for row, and every answer comes a second time.
- **Each store:** every reason a row is left, rows in one request and in many, and a request of another store in between. While `open`, each method that isn't on the list answers `old_app_pending`, and no file of a store is read or written. After `done` each method sees what was taken.
- **A store that can't be read** when the import is to end: for a moment, and for good. The state is `open` again, and nothing was moved or removed. The same for a list of accounts that was lost and begun anew.
- **`old-app.json` lost, empty, or of a later version,** beside each of the stores and beside none.
- **A wallet deleted and another one made:** no site sees its address unasked, also with a crash in between, and with a disk that doesn't let go of the connections.
- **A right that was taken back stays so:** feeds, storage, messaging, with a key, a claim and a manifest left behind.
- **Feeds of all three kinds,** and of a row with two, with owners from the old app's own derivation.
- **Radicle's key** of this wallet, and of another, with and without a vault.
- **Desktop reads the files:** its own loaders over what `take` wrote, `hidden` and the order included.
- **In the app:** its real stores of a phone with the old version, taken over in the simulator, with a test phrase.

## Amendments

- **AGENTS.md, rule 3:** the core reads the old app's items on iOS, removes them, and never writes them. Radicle's old key goes the way of 0020's.
- **0018:** `old_app` in an app's `core.hello`. `embed::Stores` has an `OldApp` beside the others, on iOS only.
- **0012 and 0019:** in an app, a site's connection goes with the wallet, no wallet is made beside one, and none is made without a wallet.
- **0015:** `mayBeClaimed` in the answer of `swarm.describe`, only on a phone where claims are lost.
- **0019:** `from_old` beside `from_copy`. The non-goal about the old stores is answered here.
- **0020:** `Kept` in `NodeStart`, and `nodes.use_wallet`.
- **0013, the vault's metadata:** `hidden` and the order.

## Steps

1. **OLD-1:** `old_wallet.*`, `from_old`, `old-app.json` and the engine without its stores, Radicle's old key.
2. **OLD-2:** accounts, with `hidden` and the order.
3. **OLD-3:** `dapp`, with connections that go with their wallet, `swarm`, `manifests`, `radicle`.
4. **OLD-4:** `feeds`, `published`, `payments`.

## Options weighed

- **Swift reads the old wallet and sends the phrase.** The import takes one anyway, from a user who types it. But this one would come from the Keychain into Swift's memory on every phone, which is what this whole move is to end.
- **The core reads the old app's database.** It would have to know SwiftData's tables, which Apple may change.
- **One request with everything.** One bad row would hold up the wallet, and the answer to a crash would be to do it all again.
- **The stores loaded and only closed to writes,** or loaded in the same engine at the end. Then the memory would have to follow each file that is written under it, in eight ways and on two threads. One more start does what every start does, and costs no question: the wallet is locked after it, and asks when it is next used.
- **Everything at the next use of each store.** Then old and new are there side by side for months, and each store has two ways to be read. The user decided against that.
