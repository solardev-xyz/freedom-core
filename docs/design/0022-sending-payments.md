# 0022: Sending payments in the core

**Status:** proposed. This is [0012](0012-approvals.md)'s deferred step APR-6: the nonce, the journal's order and the broadcast. It is the fifth step of moving the iOS app onto this core, after [0018](0018-engine-in-an-app.md) to [0021](0021-what-the-old-app-left.md). The user decided on 2026-12-23 that the core sends before an iOS page may (`docs/freedom-core-migration.md` in freedom-browser-ios, D3). **Scope:** everything between a user's yes and a payment's final state, for the accounts of a vault, in an app. **Not here:** a phone that signs for a desktop over OpenLV (its own design, on top of this one), Ledger, Safe and remote accounts, which an app doesn't have, and [desktop](#desktop), which can take this over later. [Amends](#amendments) 0002, 0005, 0011, 0012 and 0013.

**The reference** is freedom-browser at `82214bd1` (`integration/rust-core`), in `src/main/`: `wallet/transaction-service.js`, `nonce-reservations.js`, `intent-store.js`, `tx-recorder.js`, `intent-tracker.js`, `intent-labels.js`, `intent-ipc.js`, `auto-approve-pause.js`; `page/page-core-sends.js`; `payment-history.js`. The rules are 0005's ([Retrying an intent](0005-chain-data.md#retrying-an-intent)), unchanged. This document says who carries them out.

## Summary

- **The core does the whole send.** It takes the account's turn, reads the nonce, signs, writes the signed bytes to the journal, and only then sends them. Then it follows the payment until its block is final.
- **In an app nothing else signs a transaction.** `sign.transaction` isn't served there, and the app never holds signed bytes. So no mistake in Swift can pay twice, or send what isn't in the journal.
- **Signing, writing and handing over are one step** of the event loop. Desktop has a lost answer to fear between each of them, since main and the core are two processes. Here there is nothing in between.
- **A page's request is answered with the hash.** Between the user's yes and the payment, the app is asked one last time whether the page is still there.
- **What was sent before an app ended is found again** at its next start, from the journal.

## Goals and non-goals

**Goals**
- One intent never pays twice, whatever a node says, and wherever iOS ends the app.
- Every outcome is told as what it is: sent, refused, not sent, or unknown. Unknown is never shown as failed.
- The rules are tested against the reference's own runs.

**Non-goals**
- New rules. Where this differs from the reference, [Deviations](#deviations) says so.
- Following payments while the app isn't in front. iOS doesn't let it.
- The node's own transactions. Ant picks its nonces for its own account, and its signed bytes go through `chain.broadcast` as today.

## One send, step by step

A send is prepared and approved before it comes here: by the page's dispatcher ([0012](0012-approvals.md#transaction-building)), or, for the wallet's own, by the app with a `wallet-send` token. It has an account, a chain, `to`, `value`, `data`, the gas limit and the fees. All are fixed but the nonce.

1. **The site's turn** (D12), for a page's send. A site's sends go one at a time until each is in the journal.
   - One the user approved waits, behind at most 8 others.
   - One that a rule answers doesn't wait. It takes the turn as the rule is chosen, before its quote. If the turn is taken, or the site has a held payment that no receipt has shown mined, no rule answers and the user is asked. A send that goes to the prompt after all, for its fee say, gives the turn back and waits for it again after the yes.
2. **The account's turn.** One send, replacement, discarding or closing at a time for each chain and address. The others wait in order. Both waits together take at most 2 minutes, which is as long as a token lives (`send_waiting`).
3. **The nonce.** The core reads the account's `pending` count itself. The nonce is that, but at least one above every nonce a held intent of the account has. An answer that isn't a quantity ends the send; it is never read as zero.
4. **The last look,** for a page's send, in [0012's order](0012-approvals.md#fc-eip1193-and-approvalrequest): `approval.recheck` to the app, and where the page has a name to check, the name and `approval.recheck` once more. The document must still be there and hold its key, and the grant must still expose the account. For a rule's send, the agent must not have taken the tab and the rule must still answer.
5. **In one step of the loop,** with nothing in between:
   1. the vault is open, or the send ends here. Then the token is spent, or the rule counted, and the transaction signed;
   2. the signed bytes are checked and committed to the journal, with a sync;
   3. the handoff is written, with a sync;
   4. both turns end.
6. **The broadcast,** `chain.broadcast`'s own, on the chain thread, with 60 seconds.
7. **The outcome** goes to the journal, and the payment to the history.
8. **The answer.**

**What ends a send before step 5** leaves nothing behind, and the next one gets the same nonce. **A cancel** (the app's, a page that is gone, the deadline) works until step 5 and not after. Steps 3 and 4 have 30 seconds together. As the token's two minutes count sleep, a payment approved before the phone was put away can't go out hours later.

**If a write fails** in step 5, or the journal has no room, nothing is sent. Without the commit, the signed bytes are dropped: they were never anywhere but in the core's memory. With the commit but no handoff, the payment is held, and was never handed over.

**Why the last look comes before the signature:** the reference looks before it and once more after it, as its signature can take long. In the core it takes no time at all.

**If iOS ends the app:**

| When | What the next start finds |
|---|---|
| before the commit's sync | nothing. Nothing was sent |
| after the commit, before the handoff | a held intent, never handed over. It is listed, and the user can send it |
| after the handoff | a held intent, possibly sent. It gets its row in the history, and is followed |

Discarding needs 0005's conditions, and one of them is that every handoff happened in this run. So an intent found at a start can't be discarded, as today: it is sent again, replaced, or stays.

## Answers

| Outcome | A page gets | The wallet's own send gets |
|---|---|---|
| `sent`: a node took these very bytes | the hash | `{ outcome: "sent", hash, nonce, intent_id, payment_id }` |
| `uncertain`: it may be out | the hash, as today. A page told of a failure would pay again | the same with `"uncertain"` |
| `rejected`: every node that answered refused it | `-32603` with the reference's text | `send_failed` with `{ outcome: "rejected", reason, intent_id, earlier_out }` |
| `not_sent`: nothing left the phone | `-32603` with the reference's text | `send_failed` with `{ outcome: "not_sent", reason, intent_id, earlier_out }` |
| ended before it was written down | 0012's answers, or `-32603` | the step's own error (`vault_locked`, `signer_changed`, a refused token's, `send_waiting`, `busy`, `cancelled`), or `send_failed` with `{ outcome: "not_sent", reason }` where the count couldn't be read or the payment not written down |

- **`earlier_out`** says that a try before this one may be out. A payment sent again and refused as `nonce too low` was most likely paid by the first try, so the app never calls it "not sent".
- **`reason`** is one of a closed list: `insufficient_funds`, `nonce`, `fees`, `gas`, `provider`, `too_large`, `storage`, `full` (too many payments wait to be confirmed), `other`. The app has a text for each, in its own languages. A page gets the reference's texts, since sites read them.
- **`rejected` keeps the intent held.** A refusal proves only what the nodes that were asked thought of it.
- **The history has a row** for what was `sent` or is `uncertain`. The others are in the list of held payments, where they can be acted on.

## Held payments

| Method | |
|---|---|
| `send.list { limit?, cursor? }` | `intents.held_page`'s pages, as `{ payments, next }`: each payment (below) with where it stands (`attention`), whether a receipt shows it mined, `may` (any of `again`, `replace`, `discard` and `close`), `couldnt_confirm: { since_ms, block }` where it is, and `gap: true` where a later payment from the account would wait behind it |
| `send.again { intent_id, hash? }` | hands the same bytes over once more, under the account's turn. Answers as a send |
| `send.fees { intent_id }` | what a replacement has to pay: each fee 10% higher, and at least today's |
| `send.replace { intent_id, fees, token }` | the same payment at the same nonce with higher fees |
| `send.discard { intent_id }` | 0005's void, for a payment that never left the phone |
| `send.close { intent_id, block }` | 0005's closing by hand, for a payment that couldn't be confirmed in a day and whose nonce is used |

- **A payment in the list** has `intent_id`, `chain_id`, `sender`, `account` (its number), `nonce`, `hash` (its latest transaction's), `kind`, `origin`, `asset` (a token's contract, or null), `to`, `amount`, `fees`, `created_at_ms` and `updated_at_ms`. What it pays comes from its bytes.
- **`attention` and `may` are the reference's rules** (`intentSummary`, `replacementOffer`), so the app only shows what the core says. A method that isn't in `may` is refused all the same.
- **`send.again` needs no token.** It signs nothing, and the user approved these bytes. At most one transaction can use the nonce.
- **`send.replace` needs one** (`intent-replace`), as it signs. `approval.issue` takes the intent's id and the fees, and binds the payment from the core's own record. A row the history gets for it only after a restart lacks `asset`'s symbol and decimals: the journal doesn't keep them.
- **`couldnt_confirm`** is null, or since when the payment can't be confirmed, once that is a day. `block` is the finalized block where its nonce was seen used, or null. Only with a block may the payment be closed.
- **`send.close` names that block**, as the app showed it. If another has taken its place, nothing is closed. It takes no token (*Deviations*).

## Following a payment

The tracker is the reference's, with its evidence, its bounds and its bracket. Three things differ in an app:

- **It runs while the app is in front.** `host.lifecycle` says so. A pass that fell due meanwhile starts when the app returns. That can leave the block that used a nonce deeper than the nodes' memory, and then the payment stays held as *Couldn't confirm*. 0005 accepts that.
- **After each handoff** the core reads the receipt every 2 seconds for a minute, so that the user sees the payment go through. A receipt marks the history's row `confirmed` or `failed`, with the gas and the hash of the transaction that was mined, if the row is still `pending`. Only a receipt that names the transaction and a block counts. It ends nothing: the intent stays held until its block is final. A site's rule answers again from the receipt on.
- **The history is swept** for rows that are still `pending`: every 2 minutes while one is younger than an hour, then every 10 minutes as long as one is, or anything is held. The rows of the app before this core ([0021](0021-what-the-old-app-left.md)) are among them. They have no intent, no nonce and no bytes, so a receipt is all there is to find. A row older than a day is looked for once in each run. One that no node knows stays `pending`.

**What the reads ask.** The tracker's carry trust, and only a verified answer ends a payment. A receipt for the history needs none, as in the reference. Colibri may prove the receipt of what just went out. A sweep does without it, as it can't say that a transaction has no receipt.

**At a start,** the first pass and the first sweep come after 15 seconds. Each sweep gives every held intent that may be out a row, if it has none, and writes to a row how its payment ended, if the app ended before that was written. A payment without a row gets it before its end goes into the journal, which keeps no amount and no recipient after that. That can be while its broadcast is still out. What the broadcast says then changes nothing in the row that the chain has said.

**A receipt whose block is gone** is taken back: if the verified nonce at a finalized block is still unused a day after a row was marked, the row is `pending` again, and the payment waits for the user as before.

**`send.changed {}`** is the event for all of it: a payment was added, or left the list, or looks different, or the history does. It comes once for each step that changed something, and says no more than that. The app reads what it shows.

## Pages

In an app, `eip1193.request` answers an `eth_sendTransaction` with `{ result: "0x…" }` or an error, and never with `{ send }`. The dispatcher hands the prepared transaction and its authorization to the send inside the core. Neither the token nor the transaction leaves it.

- **Whose time it is.** The request's own time ([0011](0011-page-requests.md)) runs for what comes before the turns. Neither the wait for them nor the broadcast is the page's. For the last look the app has what steps 3 and 4 have left; without an answer by then, the page hears that the deadline passed, and nothing is sent.
- **The last look's refusals** are the reference's (`stillHeld`): the grant's first, then the document's. A payment asked for in a tab the agent held is signed only while the agent still holds it. The user's yes to one asked for in the user's own tab stands, whoever has the tab since.
- **A rule that no longer answers** at the last look, for its rate or the fee, asks the user. Both turns end, and the payment waits for them again after the yes. If the rule or the grant is gone, the page is refused.
- **"Always allow"** is written as the transaction is signed. If that fails the payment goes out all the same, and the log says why. The site's last use is written after the outcome, and as in the reference only for a payment a rule answered.
- **`world.paused`** isn't read from an app: the core knows the site's turn and its held payments itself.
- **A document that goes** after step 5 loses its answer and nothing else. The payment is in the history.
- **The app cuts URLs and its endpoints' keys** out of an error before the page gets it, as main does for every answer (`redactRpcText`). The core knows endpoints by id only, and a node's text can quote the URL it was asked at.
- **Until the app's records are the core's** ([Methods](#methods-and-protocol)), a page's `eth_sendTransaction` is answered `not_moved`.

## Methods and protocol

- **Who calls:** `send.start` and `send.replace` are the app's own calls (`shell`), as the confirmation they spend is: a token is spent only under the caller it was made for. The others are open to its chrome too.
- **`send.start { account, expect, tx, token, asset? }`** is the wallet's own send. `tx` is `sign.transaction`'s form without a nonce, `token` a `wallet-send`. `asset: { symbol, decimals }` is for the history. The token's contract, the recipient and the amount in it come from `tx`, not from the app.
- **Served in an app only,** and there in place of `sign.transaction`, every `intents.*`, and the writes of `payments.*`. Those are the core's own there, and are answered `unknown_method`.
- **The run id** that the journal's lines carry is the engine's own, made at its start.
- **New errors:** `send_failed` (above) and `send_waiting`.
- **Bounds:** 8 sends wait at a site's turn and 8 at an account's, 64 are under way at once. The journal keeps 0013's bounds, and a send it has no room for ends at the commit.
- **Chain reads** go through the loop's own requests to the chain thread, as a page's estimate does. The labels' reads carry trust, are never interactive, and give way to the user's.

## Code

- **`fc-sends`,** a new logic crate without I/O: the nonce, the replacement's fees, the refusals' reasons, what a transaction pays, the label with its evidence, and the tracker's schedule as a machine that asks for reads and gets a clock. `forbid(unsafe_code)`, no new dependency.
- **In the daemon,** a machine on the event loop, where the vault, the journal and the history already are. It drives a send as `Connects` drives a page's request.

## Vectors

`vectors/sends.json`, recorded from the reference's modules over a scripted chain and clock:
- **the rules:** the nonce, the fees, each refusal's text and class, what a transaction pays, and for each held payment where it stands and what may be done with it;
- **whole payments:** each outcome, sent again and replaced, above a held nonce, with the bytes, the journal's lines and the history's rows, and each way a payment ends;
- **receipts,** and what the history shows of them;
- **labels:** paid, failed, taken and held, with each kind of bad evidence, the bracket, and the bound at 8192 blocks;
- **the tracker:** its passes over a day, with settlements and a replacement in between.

The core's own cases, beside them: two at once from one account and from two; turns that time out; a journal that is full or fails; each method refused where it isn't offered; the app ended at each write of step 5, then started again; a cancel at each step; the page gone, its name moved, its grant revoked while it waits for its turn; 65 sends at once.

## Deviations

| Where | The reference | Here | Why |
|---|---|---|---|
| Last look | before and after the signature | before it | nothing can happen between the signature and the commit |
| A rule's send whose site has another under way | refused, when its turn comes | the user is asked, as the turn is taken when the rule is chosen | the site did nothing wrong, and the user can decide |
| Waiting for a turn | 3 minutes, though the token is dead after 2 | 2 minutes | a send that can't be signed any more needn't wait |
| `INTENT_COMMIT_UNKNOWN`, `INTENT_REPLACEMENT_UNKNOWN` | a lost answer of the core | can't happen | one process, one step |
| A payment tried twice, whose last try was refused or never left | shown by its last try | shown as *may have been sent* if an earlier try may be out | a user who reads "not sent" pays again |
| A payment a node refused, whose next try never left | *not sent* | *refused* | "not sent" says that nothing left the phone, and what it was refused for still says what helps |
| A receipt that the final chain doesn't have a day later | the payment stays shown as mined, with nothing to do | it waits for the user again | its block was replaced, and nobody else would send it again |
| A block that names two transactions for one nonce, or one without a hash | the first of them counts | it says nothing, and the payment stays held | an answer that contradicts itself ends no payment |
| A handoff whose end couldn't be written down | shown as being sent | shown as *may have been sent*, and can be sent again | nothing is under way any more |
| The `pending` count | an empty text counts as zero | only a quantity counts | a payment signed at a nonce long used |
| The tracker's passes | by the wall clock | by a steady one | a phone's clock can be set back |
| `send.again`, `send.close` | with an `intent-resend` and an `intent-close` token | without | they protect against a renderer that was taken over, which an app doesn't have |
| Row of an intent whose app ended | when it settles | at the next start | iOS ends apps all the time, and a sent payment missing from the history for a quarter of an hour invites a second one |
| A receipt without a status | a failed payment | nothing is known yet | a user who reads "failed" pays again |
| A receipt of another transaction, or of none in a block | counts like any other | nothing is known yet | likewise: one node can mix up its answers |
| A payment's row | looked for among the 500 newest | by the intent it names | a payment held for long would get another row with each sweep |
| An approval's two minutes, before the turns | from the token on, which the core makes after the last check of the fee and the name | from the user's yes | a phone can sleep in between |
| A pending row that can't be mined any more | `dropped`, by the nonce it was sent at | stays `pending` until its intent settles | an app's rows with a nonce have an intent, and the tracker ends that |

## Desktop

Nothing changes there. The methods are an app's, and `{ send }` stays main's. If desktop wants them later, it takes them whole: whoever has the turns must also write the journal, so the two can't be shared. That would replace the eight files above, and the coordinator's cases for lost answers with them.

## Steps

| Step | Contents | Proof |
|---|---|---|
| SND-1 | `fc-sends`: nonce, fees, reasons, what is paid; the vectors' first part | vectors |
| SND-2 | `fc-sends`: labels and tracker | vectors |
| SND-3 | the daemon: `send.start`, `.again`, `.fees`, `.replace`, `.discard`, `.list`; the history | vectors end to end; the app ended at each write |
| SND-4 | a page's send | 0012's vectors for a page's send, with the hash in place of `{ send }`; the cases above |
| SND-5 | the tracker in the daemon, `send.close`, `send.changed`, `host.lifecycle` | vectors end to end; days in a scripted clock |

## Amendments

- **0002:** `sign.transaction` isn't served in an app.
- **0005, "Retrying an intent":** in an app the core is what that section calls main.
- **0011 and 0012:** the answer to a page's send in an app; `approval.recheck` before its signature; `world.paused`; `intent-replace` from the core's own record.
- **0013:** the intents' and payments' writes in an app; the account lock and the run id are the core's.
