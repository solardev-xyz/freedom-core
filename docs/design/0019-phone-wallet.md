# 0019: A phone's wallet: its key store and its backup copy

**Status:** proposed. The second step of moving the iOS app onto this core ([0018](0018-engine-in-an-app.md) is the first); the app's side and the user's decisions are in freedom-browser-ios's `docs/freedom-core-migration.md`. **Scope:** how the engine keeps the vault's password on an iPhone, how a wallet is made, opened, recovered and deleted there, and the copy of the recovery phrase in iCloud Keychain. **Not here:** the nodes' keys ([0020](0020-app-node-keys.md)), and reading the app's old stores, several wallets' order and names, and server keys, which come in a design of their own. Builds on [0001](0001-freedom-cored.md) and [0013](0013-profiles.md) ([5.4a](0013-profiles.md#54a-the-key-store-and-the-quick-unlock-re-wrap-q13a-q13b)), and [amends](#amendments) both, and AGENTS.md's rules 3 and 4.

**The references:** freedom-core at `720809c` (`main`) with 0018; freedom-browser-ios at `22f7ab3` (`main`).

## Summary

- **An iPhone's wallet has no password.** Face ID or the passcode opens it, as today. For the core that is Quick Setup: a password only the key store knows. The core makes it, so no Swift code ever holds it, and nobody can type it.
- **So the phone has its own, shorter list of vault methods,** without those that take a password or write over a wallet.
- **The engine calls the Keychain itself.** The wrapping key is one item of this device only. iOS asks for Face ID or the passcode before it gives it out, where the app today asks by itself.
- **The backup copy** is the recovery phrase in one item of iCloud Keychain. The user decided to keep it for now (2026-12-22): most people never write down a phrase, and a lost phone would take their money with it.
- **A copy stands on its own.** It is written before the wallet exists, and the core never removes one by itself. Whether it is this wallet's is told by its address, so there is no record of it that could be wrong.
- **A phone set up from a backup** has the vault's file but not its key, which never leaves a device. `vault.recover` makes it whole from the copy or the phrase.

## Goals and non-goals

**Goals**
- Swift never holds a phrase, a password or a key, but for the screens that show or take a phrase.
- No crash, failed step or second phone costs the only way into a wallet, or removes a copy nobody asked to remove.
- Nothing changes on desktop.

**Non-goals**
- A password on the phone.
- A copy that Apple's account and a device's passcode can't open. That takes a second secret the user has to keep, which is what the phrase is.
- Changing how a wallet is protected once it is made, such as when a phone without a passcode gets one ([later](#later)).
- Android. Its key store and its backup differ; the traits here leave room for them.

## Today

`VaultCrypto` keeps three items under the service `com.freedom.wallet`: the phrase sealed with AES-GCM (`blob`), its key beside it (`dek`), and which kind of storage it is (`level`).

| Kind | When | Where | What asks for Face ID |
|---|---|---|---|
| `cloudSynced` | the default, with a passcode set | all three items in iCloud Keychain | the app, before it reads them |
| `deviceBound` | without a passcode | all three on this device only | nothing |

- **The seal protects little,** since its key lies beside it.
- **Face ID guards a function, not the items.** Whoever runs code in the app reads them without it.
- **All of the user's phones share the three items.** Each writes over the others' and deletes them for all.
- **The unlocked phrase is Swift `String`s and `Data`,** which nobody can wipe.

## The key store on iOS

### The backend

`fc_keystore::Backend` gets `IosKeychain` (`ios-keychain`), which keeps no blob and holds an item, as `macos-keychain` does. Its implementation is in `freedom-cored`, beside the macOS one, with `security-framework` as there, so the core gets no `unsafe` and no crate the tree doesn't have. On desktop a helper process makes these calls. An app has no helper, and its own process is the one the Keychain answers. `shell.keystore` isn't used.

| | `user_presence` | `unattended` |
|---|---|---|
| Item | a generic password: service `baby.freedom.keystore`, account the item's random id in hex | the same |
| Readable | while the phone is unlocked, on this device only (`WhenUnlockedThisDeviceOnly`), with `userPresence` | the same, without `userPresence` |
| iOS asks | Face ID or Touch ID, or the passcode | nothing |
| For | the wallet | the wallet on a phone without a passcode; keys a start needs |

- **This device only:** neither moves to another device, by iCloud or by a backup.
- **`userPresence`, never `biometryCurrentSet`,** as 0013 has it: a new face or finger would destroy the item.
- **Not `WhenPasscodeSetThisDeviceOnly`.** iOS deletes such an item when the user removes the passcode.
- **`unattended` isn't `AfterFirstUnlock`.** The app does nothing in the background, so nothing needs a key while the phone is locked. Today's items are the same.
- **Queries name no access group.** iOS then searches every group the app may read, so a group that is added later hides nothing. An app that is signed for another developer team, or without its entitlements, does lose sight of its items, keys and copies alike, and `NotFound` looks the same then. Each release is installed over the one before it on a device, and has to open its wallet, before anyone gets it.
- **The prompt is iOS's, with the app's name.** This binding can't give it a sentence of ours. The screen behind it says what it is for.
- **No key made in the Secure Enclave.** An item with access control is already released by it, once it has checked the face or the passcode. A key of ours there that wraps this one would be one more step, and nothing an attacker with code in the app would have to get past. A signing key that never leaves the chip, as wallets for smart accounts have, can't be used: Ethereum's accounts sign with secp256k1, which the chip doesn't have.

**Errors:**

| `OSStatus` | `KeyStoreError` |
|---|---|
| `errSecItemNotFound` | `NotFound`: the key was made on another device, or is gone |
| `errSecUserCanceled`, also when the app leaves the screen | `Cancelled` |
| `errSecAuthFailed` | `Denied` |
| `errSecInteractionNotAllowed` | `Unavailable("locked")`, a new reason: the phone is locked, or nothing can be shown |
| `errSecNotAvailable` | `Unavailable("no_keychain")` |
| `errSecMissingEntitlement` and anything else | `Backend("status")` |

**Only `NotFound` can mean a key that is gone,** and [one such answer isn't enough](#a-vault-whose-key-is-gone). The others may be over in a minute, so nothing is replaced or removed because of them. What iOS answers while there is no passcode is [checked on a device](#to-check-on-a-device).

### Prompts and deadlines

- **A prompt holds the vault's worker,** as 0001 wants: nothing else can use a vault that is about to be opened. `vault.lock` and a cancel are the loop's, so they work during a prompt. The job is revoked, the prompt stays until the user answers, and its late answer opens nothing.
- **In an app every vault job has 5 minutes** in place of 30 s, for the passcode may have to be looked up. It is one number for all of them, so they still run out in the order they came. As on desktop, a job can't commit in the last third, counted from when it was let in. The protocol's own deadlines for these methods follow the host too.
- **After a prompt the job looks again** whether it was cancelled, or has run out, before it writes anything.
- **The app starts none while it isn't active,** and iOS ends a prompt when the app leaves the screen.

### Handing the stores to the engine

`embed::Engine::open(Profile, Stores, App)`, with `Stores { keys: Arc<dyn KeyStore + Send + Sync>, copies: Arc<dyn CopyStore + Send + Sync> }`. `Stores::keychain()` makes both on iOS. Tests give stores in memory. `Host::Process` keeps the desktop's store over `shell.keystore`, and has no copies.

## A phone's vault methods

In an app the vault has these methods. A method that isn't here is unknown there, and those marked **new** are unknown on desktop.

| Method | What it does on a phone |
|---|---|
| `vault.status`, `vault.lock`, `vault.touch`, `quick_unlock.status` | as on desktop |
| `vault.refresh` **new** | [finishes what a write left and looks again](#after-an-answer-that-never-came). Answers as `vault.status` |
| `quick_unlock.unlock`, `quick_unlock.export_mnemonic`, `quick_unlock.export_private_key` | as on desktop; iOS asks each time |
| `vault.create { words, policy, copy }` | makes a wallet. Answers `{ addresses, copy }`, never the words. `copy` in the request says whether the user wants a backup; in the answer it is the wallet's copy, `{ id, place, address, made_at_ms }`, or `null` |
| `vault.import { mnemonic_b64, passphrase_b64?, policy, copy }` or `{ from_copy, policy }` | makes one from a phrase or from a copy. Also from [what the old app left](0021-what-the-old-app-left.md#the-old-wallet) |
| `vault.recover { fingerprint, … }` **new** | [a vault whose key is gone](#a-vault-whose-key-is-gone): the same wallet with a new key. The rest as `vault.import` |
| `vault.discard { fingerprint }` **new** | the same case, without a phrase: removes the vault |
| `quick_unlock.delete { fingerprint }` **new** | removes a wallet that opens |
| `wallet_copy.list`, `wallet_copy.make`, `wallet_copy.delete` **new** | [the copies](#the-backup-copy) |

- **Callers:** `chrome`, the app's own interface, and for `vault.*` and `wallet_copy.*` also `shell`, as on desktop. No page, node or agent.
- **Not there:** `vault.unlock`, `vault.verify_password`, `vault.change_password`, `vault.delete`, `vault.export_mnemonic`, `vault.export_private_key`, `vault.reconcile`, `quick_unlock.enroll`, `quick_unlock.disable`. Each takes a password nobody has, or would leave the vault without the only thing that opens it.
- **No overwrite.** `vault.create` and `vault.import` answer `vault_exists` where there is one. A user who wants another wallet deletes the first, and is asked about it there.
- **`fingerprint`** is `vault.status`'s, of the vault the user was asked about. If it is another by then, the answer is `vault_changed` and nothing happens. So a request that waited, or came twice, never removes a newer wallet.
- **`policy`** is `"user_presence"` or `"unattended"`, and is required. The Keychain can do both. Whether the phone *has* a passcode only Apple's `LocalAuthentication` says, so Swift asks it. `unattended` is for a phone that surely has none (`passcodeNotSet`, no other failure), and the app says what that means before it makes the wallet. Once such a phone has a passcode, [the app asks by itself](#who-asks-for-face-id), which is more than today.
- **`vault-meta.json`** is the core's, as with `vault_meta` moved. `userKnowsPassword` is false. On a phone it also names its vault: `vaultFile` is the fingerprint of the vault's file, which the same journal writes. Nothing else on a phone writes that file, so the two always match, unless a journal was set aside between them.
  - **A vault that opens, beside metadata that names another or none,** gets its own from `quick_unlock.unlock` and the exports. Where the addresses in it are the ones the phrase gives, it is this wallet's, from before its vault was written anew: it keeps its names and accounts, and names the vault from then on. Otherwise they were another wallet's: it is renamed aside, and written anew with the phrase's addresses. Until that write has worked, the job is `storage`, and the vault stays locked, so that no account of the other is ever shown for this one. `accounts.*` answer `storage` with `other_vault` meanwhile, and write nothing. The vault, its key and its copies stay as they are.
  - **Metadata that doesn't read** is renamed aside as on desktop, and is none.
  - **`core.hello` names `vault_meta`** in `store_moved`, or is refused: nobody else in an app writes that file.
- **`durable: false`** can stand in the answer of every method that writes, as on desktop: it happened, but the flush after it failed, and a power cut could undo it. After that the app shows no address and removes nothing old until a `quick_unlock.unlock` has worked. Each vault job first settles what stands, and fails if it can't, so one that worked says that the wallet is on the disk. For a delete, that job is `vault.refresh`.

### Making a wallet

For `vault.create` and `vault.import`:

1. The phrase is made, decoded or read from its copy, and its addresses derived. The copy's text is written in memory, and must fit.
2. The core makes the password, 32 random bytes in hex, as desktop's Quick Setup does. The vault's file is sealed in memory.
3. **The credential** is staged under the `policy` asked for, as [0013's re-wrap](0013-profiles.md#the-re-wraps-two-entries) has it: a new key in the Keychain, and an entry under it.
4. **The credential is opened once,** out of the Keychain, and must give the password back. iOS asks here. So no wallet depends on a key that was never read.
5. **The copy,** where one is wanted, is [made](#making-one).
6. **The vault and its metadata** are written by [0013's one journal](0013-profiles.md#the-vault-and-its-metadata-one-write), whose write is the commit.

- **Until 6 there is no wallet.** A failure, a cancel or a crash in 1 to 4 leaves nothing, by 0013's rules for a staged entry. After 5 it can leave a copy, of a wallet that has never been used or of one the user has just typed in. It stays, shows in the list, and the error names it (`data.copy`, with `id` and `place`), if this request made it. A cancel counts right before 5 and at 6, so one that comes between them leaves such a copy too. A cancel, a lock or a deadline is answered at once, before the core knows, so those three never name one: the app reads the list.
- **A power cut can't keep the vault and lose the credential.** Nothing is installed before the journal's directory flush has succeeded, and the secrets file is in the same directory. That is about files: what the Keychain has kept shows when it is read.
- **`copy` in the answer isn't one that is gone by the end,** for it is looked at once more. A look that fails leaves it named, for it was read back when it was made, and adds `checked: false` to it: the app lists the copies again before it says that there is a backup. Another device can delete it while this one asks its user. Then the wallet is made all the same, since its phrase may be nowhere else by then, and the answer has no `copy`: the app says that there is no backup, and offers to [make](#making-one) one.
- **The app sends one of these at a time.** Where it got no answer, it [looks first](#after-an-answer-that-never-came).

### After an answer that never came

`vault.status` can't say what became of a request whose answer was lost, for instance because the app was ended. It answers from what the engine read at its start, and that may have been in the middle of a write that couldn't be finished yet: then it says `storage`, also after the disk works again.

**`vault.refresh {}`** is a job of the vault, so it comes after whatever still runs. It finishes or sets aside a journal, as every vault job does, flushes the directory, reads the vault's file again, and answers what `vault.status` says from then on. While a journal can't be finished, or the directory not flushed, it is `storage`, and nothing is known. The flush is for a removal without a journal, of which nothing else would be left to try again. A create, an import and a recovery unlock what they made, also where that couldn't be finished and is set aside later. So where the vault isn't the one that was opened, or has no metadata of its own, the engine is locked. A credential of a vault that isn't there goes, as at a start.

- **No vault:** after a create or an import, none was made. The app reads the list of copies, for one may have been left, and the user begins again. After a delete or a discard, it is done, and only then does the app say so and ask about the copy.
- **A vault with the fingerprint that was there before:** it wasn't replaced or removed. A recovery may still have taken its old entry off and left a copy, so the app reads the list of copies here too, and can ask for the recovery again: it doesn't need that entry.
- **Another vault:** the app unlocks it. The addresses that gives must be those the app expects, where it expects some. Then it reads the list of copies. A key that is missing says nothing about the request: the phone may have been set up from a backup since.
- **Neither:** after `storage`, or an unlock that was cancelled, the app tries again. Before one worked, it shows no address and removes nothing old.

No request can have replaced another's wallet, so there is nothing else to find.

### Deleting a wallet

`quick_unlock.delete` opens the credential, which asks the user, and it must open the vault. Then the vault, the credential and its key go in [0013's journaled delete](0013-profiles.md#the-vault-deletes-journal), and `vault-meta.json` after it: on desktop it stays until the next wallet, but it names the addresses of one the user wanted gone. It goes only once the vault has: a delete that couldn't be finished yet may still be set aside, and the wallet then needs it. With it goes what was renamed aside, and all of it whether it reads or not. If a crash leaves some, the next `vault.refresh` that finds no vault removes it. **It removes the wallet from this phone and nothing else.** A copy stays. The app looks for one in the list, and asks about it in a question of its own, since the other answer deletes it on all of the user's devices.

## A vault whose key is gone

A phone set up from a backup gets the app's files, but no Keychain item of the old phone. So there is a vault, and `quick_unlock.unlock` answers `key_store_unavailable` with `not_found`. The names and accounts in `vault-meta.json` are there, and worth keeping.

**A key is gone only if** all of this holds. Otherwise the answer is `key_present`, or the key store's error, and nothing changes:

1. **It is `NotFound` in the unlock the user tried,** after which the app offers these methods, **and twice in the method's own job,** before and after the next check. No credential at all counts as well.
2. **The Keychain works.** The job adds an item of its own, reads it and removes it. If that fails, the answer is `key_store_unavailable`, with `unreliable` where the item wasn't found again.
3. **There is a passcode,** where the key was made under `user_presence`. Swift asks, and offers neither method before there is one.

A recovery looks once more, where the new vault would go under the same key: one that opens after all is `key_present`, and nothing was written.

It can't be proved, though: [an app signed otherwise](#the-backend) sees the same. So for a wallet whose key is there after all, `vault.recover` loses nothing, since it takes the wallet's own phrase, and `vault.discard` is for a user who was told that this phone's wallet can then only come back from its phrase or a copy.

- **`vault.recover`** writes the vault anew, with a new password and a new key, in the steps above. All that can be checked is, before the first write. That write takes the old entry off, for the secrets file has room for one key of a policy: a user who then cancels has a vault without a credential, and can call it again.
  - **For the same wallet only.** The vault can't say whose it is, since it can't be opened. The metadata does, if it is this vault's: its `vaultFile` must be the vault's fingerprint. Then the address the phrase gives must be its `addresses.userWallet`, and `beeWallet` where that is recorded. Otherwise it is `other_wallet`, and nothing is written.
  - **A record that is missing, doesn't read or names another vault** is `no_record`: `vault.discard`, then `vault.import`. A journal that was set aside can leave one like that, so its addresses prove nothing about the vault beside it.
  - **The metadata stays as it is** but for `vaultFile`, which names the new file. It goes through the journal, beside the vault.
  - **Nothing is lost by writing over the old file.** Its key is gone, so it is bytes that nobody can open.
- **`vault.discard`** removes the vault and what is left of its credential, as a delete does: by the journal if there is an entry, else by one unlink. Like a delete it locks the vault and ends what waits for it.
- **The fingerprint is compared again** in the job and right before the commit, for both and for `quick_unlock.delete`. A vault that has vanished isn't the one that was asked about: `vault_changed`, where desktop's delete is content.

**Whether the app's files go into backups** is the app's choice. They hold the sealed vault and no key.

## The backup copy

### What it is

One generic-password item per wallet:

| Attribute | Value |
|---|---|
| Service | `baby.freedom.wallet-copy` |
| Account | the copy's id: 16 random bytes in hex |
| Label | `Freedom wallet backup` |
| Data | `{"version":1,"id":…,"address":…,"made_at_ms":…,"mnemonic":…,"passphrase":…}`, at most 4 KiB |
| Place | with `user_presence`, `icloud`: synchronized, readable while a device is unlocked. With `unattended`, `device`: this device only |

- **The policy decides the place.** iCloud Keychain needs a passcode, so a phone without one can't have a copy there. Without a passcode it is what today's app has: it outlives the app's files, not the phone. Beside a wallet that Face ID guards, a copy on the phone alone would only be a way around it, so none is made there. One can be left from before the passcode, if the wallet was restored from it: the app then offers to [make](#making-one) one in iCloud and to [delete](#deleting-one) the old one.
- **One item, not three.** iCloud Keychain brings items one by one. Today's three can arrive with a gap, or as a mix of two phones' writes.
- **An id of its own,** not the address or a fixed name, so that no two phones, and no two wallets, ever write to the same item. An add never writes over one: the call the core has for it would, so an id that is taken already is drawn again.
- **Its address is what makes it a wallet's copy.** The phrase and passphrase in it give an address, which must be the one that stands beside them. A copy whose address is this vault's is this vault's copy, whoever made it, and also after the wallet was deleted and came back.
- **The passphrase** is there, `""` for none. The words alone would be another wallet (0001, [Passphrases](0001-freedom-cored.md#passphrases)). One that doesn't fit into 4 KiB is refused before anything is written (`copy_too_large`).

### What it costs

AGENTS.md says that key-store items hold wrapping keys only, and that no secret leaves the core. The copy breaks both, on purpose:

- **Whoever gets a device into the user's iCloud Keychain** can read the phrase there. That takes the Apple account and the passcode of one of its devices, or what Apple's recovery asks for.
- **Code running in the app** reads the copy without Face ID, since the app has to be able to read it on a phone that knows nothing yet.
- **On a Mac with the same account** the phrase can be shown in plain text, after the Mac's password. Today's three items can be shown there too, but would have to be put together. In return, a user can get at the phrase without the app.
- **Otherwise it is where today's is,** for every wallet.

What it gives: a lost or broken phone doesn't take the money with it. A user who doesn't want it takes `copy: false`, and writes the phrase down.

**Where the exception ends:** iOS, this one item, written only by the three methods that make a wallet and by `wallet_copy.make`, each at the user's wish, on a screen that says where the copy goes. The desktop core has no `CopyStore`.

### The trait

```rust
/// Where a wallet's backup copies are kept. Not a key store: it keeps the
/// phrase itself.
pub trait CopyStore {
    fn add(&self, id: ItemId, place: Place, copy: &[u8]) -> Result<(), KeyStoreError>;
    fn get(&self, id: ItemId, place: Place) -> Result<Zeroizing<Vec<u8>>, KeyStoreError>;
    fn ids(&self, place: Place) -> Result<Vec<ItemId>, KeyStoreError>;
    fn remove(&self, id: ItemId, place: Place) -> Result<(), KeyStoreError>;
}
```

Each call names the service, the place and the id, and never less: a delete takes all that match. Two items with one id are one copy, kept in two access groups: a copy that doesn't name its own id is no readable one, and two that were made apart would need the same 128 random bits. The list shows it once. `remove` has one caller in the core, `wallet_copy.delete`.

### Making one

1. **If the place has a readable copy with this address,** that is the wallet's, and nothing is written.
2. The item is added under a new id.
3. It is read back, and must be the same bytes. That counts, also where the add said that it failed.

A failure is `copy_failed` with the key store's reason, and no wallet is made: the user asked for one with a backup. Once the item may have been added, the error names it (`data.copy`), also where the read didn't find it. Whether it is there, the list says. The app can offer to go on without. A `create` that is tried again makes other words.

**It says nothing about iCloud.** The read is from this phone's Keychain. Whether iCloud Keychain is on, and has the item yet, no app can see. The app says "saved to iCloud Keychain, if that is on", and never that it has arrived.

**Two phones that make one at the same time,** or while one is offline, make two. Both are the wallet's, and the list shows both.

**`wallet_copy.make {}`** makes one later. It takes the phrase as an export does, through the credential, so iOS asks for Face ID, also while the wallet is unlocked. It answers `{ copy }`, and leaves the wallet locked or unlocked as it was. A lock while iOS asks ends it (`vault_locked`), and a cancel counts until right before the add. The place is the one that goes with the policy the wallet's key is under.

### The list

`wallet_copy.list { after? }` answers `{ copies: [ … ], failed: [ … ], next? }`. It needs no vault: a new phone calls it first.

- **A copy** is `{ id, place, address, made_at_ms, is_this_wallets }`. The core has read it and derived its address from the phrase. `is_this_wallets` says whether that is the address of the vault that is there, and is `null` where nothing says whose that vault is: its metadata is missing or another's, until an unlock has put that right.
- **What it couldn't read** is in `failed`, as `{ id, place, reason }`: `version`, `form`, `mismatch` (the address isn't the phrase's, or the id isn't the item's), or the key store's. One bad item hides no good one. An unknown `version` is a newer app's. Which wallet such an item belongs to, nobody can say.
- **At most 64 in one answer,** in the order of place and id. `next` is the last one's, for `after`.
- **It says what this phone can read now,** and nothing about iCloud or the other devices. The app says either that this phone has a readable copy of this wallet, or that it has none, and that this can mean it was deleted on another device, that iCloud Keychain is off, or, on a new phone, that it hasn't arrived. It offers to look again, and to make one. The core never makes one by itself, since it can't tell an accident from a wish.

### Restoring

`from_copy: { id, place }` on `vault.import` and `vault.recover`, in place of the phrase and of `copy`: the item is read again and checked as in the list (`copy_missing`, `copy_unreadable`), and stays the wallet's copy. One from `icloud` needs the policy `user_presence`, so a copy that Face ID guarded on one phone never opens a wallet nothing guards on another.

### Deleting one

`wallet_copy.delete { id, place, address }` removes one item, which is read again right before. `address` is the one the user saw; if it is another by then, the answer is `copy_changed`. **For `icloud` it is gone on all of the user's devices,** also where another phone counts on it, and the app says so.

- **One that can't be read can't be deleted here.** It may be a newer app's, or a wallet nobody knows of.
- **Nothing is written down about it.** After a failure, or an answer that never came, the list says whether it is still there. The app never sends a deletion again by itself.

### Who asks for Face ID

- **iOS,** where a key under `user_presence` is used: unlock, both exports, delete, `wallet_copy.make`, and at the end of making a wallet.
- **The app by itself, before it sends the request,** as it does today before it reads its items:
  - for `from_copy`, `wallet_copy.delete` and `vault.discard`, where there may be no such key;
  - for all that iOS asks for above, where the wallet's key is `unattended` and the phone has a passcode by now.

  Only a phone that surely has no passcode (`passcodeNotSet`) goes without. This guards a function and not the item, and [the costs](#what-it-costs) say what follows.

## Errors

New ones: `vault_changed`, `key_present`, `other_wallet`, `no_record`, `copy_failed`, `copy_missing`, `copy_unreadable` (`data.reason` as in the list), `copy_changed`, `copy_too_large`. In the log stand ids, places and reasons, never an address.

## Failure modes

| What happens | What the user has |
|---|---|
| Phone lost | the copy in iCloud Keychain, or the phrase they wrote down. Without a passcode, only the phrase |
| Phone replaced from a backup | the vault without its key: `vault.recover`, from the copy or the phrase |
| Passcode removed | the vault and the copy. Whether iOS only keeps the key back until there is a passcode again, or destroys it, is [checked first](#to-check-on-a-device). Until then the app says before setup that the phrase or the copy may be needed |
| Copy deleted on another device | the wallet as before, and a list without its copy |
| App deleted | the files go. As a rule iOS keeps the Keychain's items, though Apple doesn't promise it: the copy then is in the list when the app is installed again |
| Two phones with one wallet | one copy, which both find by its address, or two if both made one at once. Deleted on one phone, it is gone from both |
| A crash while a wallet is made | none, or the whole wallet. Perhaps a copy of one that never came to be |
| A crash between deleting a wallet and its copy | the copy, in the list |

## Tests

- **Stores in memory, two phones on one:** a model of iCloud Keychain that delays, reorders and drops. Every step of every method fails, and is crashed after, with a new engine started each time. Always: a wallet that was made opens; one that wasn't left no vault; and no item was removed that `wallet_copy.delete` didn't name.
- **`vault.recover` and `vault.discard`** against every answer of the key store but `NotFound`, against one `NotFound`, for a recovery against two, and against a Keychain that keeps nothing: nothing changes.
- **An id that is taken:** the item there stays as it was.
- **A cancel at each step,** also while iOS asks.
- **A lost answer:** each flush of the journal, the vault, the metadata and the unlink fails, through a restart, and works again later. `vault.refresh` then says what there is, after a create, an import, a recovery and a delete, and `vault.status` says the same.
- **Metadata of another vault:** a journal set aside with the vault installed, and one with the metadata installed. An unlock writes the vault's own, or keeps this wallet's. Without the key, `vault.recover` refuses the phrase of either wallet, before it writes anything.
- **The two hosts:** each refuses the other's methods and members.
- **Vectors** for the copy's text (`vectors/wallet-copy.json`), by a generator of their own, since desktop has no such thing: a passphrase, an address and an id that don't match, an unknown version, a text at the bound and past it.
- **The answers and the log hold no word** of the phrase, but for `quick_unlock.export_mnemonic`.
- **The Keychain backend in an app on a simulator.** A test program without an app has no Keychain there (`errSecMissingEntitlement`). A simulator gives a `user_presence` key out without asking anyone, so there only the item's protection can be checked, not the question.

### To check on a device

1. Unlock with Face ID, with the passcode after failures, cancelled, and with the app sent away in between.
2. The passcode removed and set again: what an open answers in between, and whether the key opens afterwards.
3. A wallet made without a passcode, before and after there is one.
4. A second phone with the same account: the copy arrives, restores, and is gone on both when deleted.
5. A phone set up from an encrypted backup and from iCloud's, and the same phone restored: `vault.recover`, or an unlock.
6. The app deleted and installed again.
7. What a Mac shows of the item.

## Amendments

- **AGENTS.md, rule 3:** one more exception: on iOS, the user's backup copy of the phrase (this design), which the core writes to the Keychain when the user asks for it.
- **AGENTS.md, rule 4:** "OS key-store items hold wrapping keys only", but for that copy.
- **0001:** in an app the vault has [its own methods](#a-phones-vault-methods), and its jobs 5 minutes.
- **0013, [The trait](0013-profiles.md#the-trait):** on iOS the engine implements it, not Swift through UniFFI. **[Backends](0013-profiles.md#backends-and-dependencies):** `ios-keychain`, in the core.
- **0018, `embed`:** `open` takes the stores. "The app answers `shell.keystore` itself" no longer holds: nothing asks it.

## Steps

1. **PHW-1:** the backend `ios-keychain`, and `Stores` in `embed`.
2. **PHW-2:** the phone's methods, its deadline, `vault.refresh`, `vault.create` and `vault.import`, the metadata an unlock mends, `quick_unlock.delete`.
3. **PHW-3:** `vault.recover`, `vault.discard`.
4. **PHW-4:** the copies.

None is wired into an app before the last: the app switches once.

## Later

- **A wallet made without a passcode moves under `user_presence`** once the phone has one. The old credential has to stay until the new one has been opened and gives the same password; today's `quick_unlock.enroll` takes it off first, which is safe only where someone knows the password.
- **Other secrets under a dead key.** After a restore, the server keys and node keys kept under the old phone's `unattended` key are as lost as the wallet's, and the secrets file keeps a key that has entries. [0020](0020-app-node-keys.md#a-shared-key-that-is-gone) says how they leave. Until that is in the core, nothing else is kept in a phone's secrets file, or a wallet without a passcode couldn't be recovered.

## Options weighed

- **The Keychain through Swift,** as 0013 planned. Swift would hold the wrapping key, or need its half of a sealed hand-off, for no gain: it is the same process, the same entitlement and the same call.
- **A record of which copy is this wallet's,** with copies being made and copies to remove. The first draft had one. It had to be right across crashes, restores and other phones, and where it was wrong, it removed a copy that another phone still needed.
- **Deleting a wallet and its copy in one step.** One leaves this phone, the other all of them. Two questions, and two requests, keep that apart.
- **The copy sealed under a password the user picks.** It would keep Apple's account from being enough. But whoever forgets it has lost the wallet, and the people the copy is for are those who don't keep a phrase. It can be added as another `version`.
- **The vault's file as the copy.** Its password would have to go along, which is the phrase in clear again, in two pieces.
- **No copy, and the phrase shown at the start,** as most wallets do. The user decided against it for now.
