# 0025: Desktop sends through the core

**Status:** proposed. This is [#785](https://github.com/solardev-xyz/freedom-core/issues/785), from row 1 of [#759](https://github.com/solardev-xyz/freedom-core/issues/759). The user decided on 2027-01-01 that desktop moves onto the core's send code before the integration branch is handed over for review. It stands on [0022](0022-sending-payments.md) (the send machine), [0016](0016-ledger-safe.md) (Ledger and Safe), [0012](0012-approvals.md) (tokens, a page's send, phone jobs), [0023](0023-the-phone-as-signer.md) (the phone's end) and [0013](0013-profiles.md) (the journal and the history as the core's stores). **Scope:** every transaction desktop sends for the user, from the yes to its final state: from a vault account, a Ledger, and a Safe's executor. **Not here:** a phone account's payment, which the phone's core sends ([0023](0023-the-phone-as-signer.md)); the Swarm node's own transactions; x402, which signs no transaction. [Amends](#amendments) 0001, 0002, 0005, 0011, 0012, 0013, 0016 and 0022. The user decides the [open questions](#open-questions), Q32 to Q40.

**The reference** is freedom-browser at `066a2a429` (`integration/rust-core`), in `src/main/`: `wallet/transaction-service.js`, `nonce-reservations.js`, `intent-store.js`, `intent-tracker.js`, `intent-labels.js`, `intent-ipc.js`, `tx-recorder.js`, `auto-approve-pause.js`, `wallet-ipc.js` (`handleSendTransaction`), `domain-transactions.js`, `signers.js`, `safe/core-sends.js`, `safe/core-accounts.js`; `page/page-core-sends.js`, `page/page-eip1193.js`; `core/ledger-relay.js`, `core/ledger-grammar.js`; `agent/agent-wallet-controller.js`; `payment-history.js`; and in `src/renderer/lib/wallet/`, `send.js` and `intent-texts.js`. What each does today, and what the core lacks for it, is [the inventory on #785](https://github.com/solardev-xyz/freedom-core/issues/785#issuecomment-8291333782).

**D13** below is the user's decision from 0005's step 5 (the wallet's texts), as freedom-browser records it in `intent-texts.js` (`SITE_OUTCOME_UNKNOWN`): a payment whose answer was lost may have been sent, so it is never told as failed or as 4001 "User rejected the request", and never offered as a fresh send.

## Summary

- **Desktop takes 0022's methods whole.** One hello field, `sends`, gives the core the nonce, the journal's order, the broadcast and the following of every payment desktop sends. Main stops writing the journal and stops asking for transaction signatures.
- **All or nothing.** While the field stands, the core refuses main's journal writes and `sign.transaction` of a transaction. So the core takes the field only once it covers every kind of send desktop has, and main then requires it of every start of the core.
- **A vault account's send is 0022's,** step for step. Only the answer's way changes: to main, not to an app.
- **A lost answer is an unknown outcome, end to end.** Once the core may hand a payment over, main ends its request on no timer of its own, and answers a page only with the core's answer. Main waits for the core's own answer to every acting request, a cancelled one's included, and counts a send as unsent only when the core says so. After a lost answer nothing is matched or sent afresh: the user is sent to Payments waiting and the history, where each payment is a known one.
- **A Ledger's send adds a device step.** The nonce is read at the account's turn. Main learns it in a preparation exchange, from which it derives every APDU as today. The device signs in the user's time; then the checked signature, the last look, the commit and the handoff follow with nothing awaited but the look.
- **A Safe's executor sends through the same machine,** under the intent key that the core's own Safe step names, and a held execution goes again from its board under the same turn and guard as a first one.
- **A phone's payment isn't desktop's to send.** The phone's core sends it (0023). Desktop keeps the phone job and its history row.
- **Tokens stay where a renderer can be taken over.** On desktop `send.again` and `send.close` are main's own, with the user's token as today; the one exception is a Safe's board, which the core checks for itself.
- **No data moves.** The journal and the history have been the core's stores since 0013, and the machine reads them as main left them.
- **Main loses about 3,500 lines of money code,** and their tests: the nonce's locks, the tracker, the labels, the pause, and the send half of six more files.

## Goals and non-goals

**Goals**
- The hardest money code exists once, for desktop and the iPhone app.
- 0022's guarantees on desktop: one intent never pays twice, whatever a node says and wherever a process ends; every outcome is told as what it is; unknown is never shown as failed.
- Nothing in JavaScript can pay twice or send what isn't in the journal: main signs no transaction and writes no journal line.
- Every account desktop sends from keeps working, and the user sees the same screens, texts and offers, but where [Deviations](#deviations) says otherwise.

**Non-goals**
- New rules. Where this differs from the reference, [Deviations](#deviations) says so.
- Moving the fee check at confirmation, the send screen's estimates, or any screen out of main.
- Moving phone and x402 rows into the core ([Q35](#open-questions)).
- Letting the core tell `safe.executed` and `safe.deployed` to itself. Main keeps telling them, as today.

## What desktop has that an app doesn't

| Desktop | What it means here |
|---|---|
| Two processes | A lost answer between main and the core, which main reads as unknown ([An unknown outcome](#an-unknown-outcome)) |
| A chrome that can be taken over | Every `send.*` method that acts is main's own (`shell`), and resending and closing keep the user's token |
| A wallet that runs all the time | The tracker and the sweep run always. A `host.lifecycle`, still served, pauses nothing |
| Ledger accounts | Main's relay derives every APDU itself; the user's time between the nonce and the commit ([A Ledger's send](#a-ledgers-send)) |
| Safes | The executor's sends under intent keys; a site's SafeTx executed later, from its board |
| Phone accounts | The phone sends, not this core ([A phone's payment](#a-phones-payment)) |
| The agent | Transfers and domain steps that the Agent's own surface approves, with no token today |
| Several windows and profiles | Each window sees the same payments; each profile runs its own core and hello |
| Existing data | The same stores, written by main's runs ([The data](#the-data)) |

## The switch

- **`sends` in `core.hello`.** Main declares `sends: true`, and the core echoes it only if `store_moved` names `intents` and `payments`, as it echoes `safe3`.
- **Only a complete core takes it.** Until DSK-6b is released, the core echoes `sends` only in a `testhooks` build, so a release with part of this design never tells main it covers everything. From DSK-8 main refuses a hello without the echo, as `core-client.js` refuses one without `safe3`, on every start of the core.
- **With the echo, on desktop:**
  - `send.list`, `send.fees`, `send.start`, `send.replace`, `send.again`, `send.close` and `send.withdraw_origin` ([A Safe's executor](#a-safes-executor)) are served. `send.discard` isn't ([Q32](#open-questions)), and `send.list`'s `may` never names `discard`.
  - `send.again` and `send.close` require their tokens ([Q33](#open-questions)), but for a Safe board's `send.again` ([A Safe's executor](#a-safes-executor)). Without one the request is `invalid_argument`, as `send.replace` without its token is. A token of another kind, payment or hash is refused `not_authorized`, as the approvals refuse it. Either way the token is burnt. A resend is of the payment's latest transaction only, as the reference's: a token given before a replacement no longer matches.
  - The writes of `intents.*` (`commit`, `handoff`, `outcome`, `settle`, `void`, `retire`, `track`, `withdraw_origin`, `compact`) answer `unknown_method`, as an app's core answers them. The reads stay, `intents.by_key`, `.fields` and `.hashes` among them.
  - `sign.transaction` of a transaction is refused for every key and caller ([Q37](#open-questions)). Messages and typed data sign as today.
  - `payments.append`, `.update`, `.mark_*` and `.set_dropped_seen` are refused `forbidden`, with nothing written, for a row whose `metadata.intentId` is set, or would be after the write ([Q35](#open-questions)). Phone and x402 rows carry none, and go on as today.
  - `eip1193.request` answers a vault's or a Ledger's `eth_sendTransaction` with the hash: a vault's from DSK-2, a Ledger's from DSK-4. Until then a Ledger's answers `{ device }`, which main can't carry out while `sign.transaction` is refused, so nothing is signed. A phone's and a Safe's still answer `{ device }`.
  - `world.paused` isn't read: the core knows the site's turn and its held payments.
  - The tracker and the sweep begin at the hello (`Sends::begin`, which today only an app's hello calls). A desktop counts as always in front: `host.lifecycle` is still served, but it pauses nothing there.
  - `send.changed {}` goes to main.
- **Main, with the echo,** starts neither of today's jobs at a core's start: not its tracker (`index.js`, `getIntentTracker().start()`), and not its history sweep (`payment-history.js` `attachCore`'s repoll, whose kept appends and re-read after a lost write stay). After each new hello it tells every window to read again (`wallet:intents-changed`, `payments:tx-recorded { id: null }`).
- **Nothing is rerouted.** A request that was under way when the core ended is answered as lost ([An unknown outcome](#an-unknown-outcome)). Main never sends it again to the new core, by either path.
- **Without the echo** nothing changes. Today's desktop protocol, `{ send }` and the journal's writes included, stays until [Q38](#open-questions)'s step.
- **Why all or nothing:** whoever takes the turns must also write the journal (0022, *Desktop*). One account sends by several paths (the send screen, a page, the agent, a Safe's execution), so no split by path or kind keeps one writer per account.
- **Going back** to a main without `sends` needs nothing either: main's path reads what the core wrote as an earlier run's, its open handoffs possibly sent.

## One send on desktop, step by step

0022's steps hold. What changes:

1. **The site's turn,** for a page's send as in 0022, and for the execution of a site's SafeTx ([A Safe's executor](#a-safes-executor)).
2. **The account's turn:** as in 0022. A Ledger's send keeps it through the device.
3. **The nonce:** as in 0022.
4. **The last look,** before the signature:
   - a page's: 0022's, `approval.recheck`, the name, and `approval.recheck` once more. Main answers `approval.recheck` on desktop already (`page-eip1193.js`, `approvalRecheck`);
   - a site's SafeTx: `shell.send_look` to main, which runs the site's guard ([Q34](#open-questions));
   - the wallet's own send, the agent's, a domain step: none. Their checks come before `send.start`, as today.
5. **One step of the loop:** as in 0022 for a vault key. A Ledger's is [below](#a-ledgers-send).
6. **The broadcast, 7. the outcome, 8. the answer:** as in 0022. The answer is a `send.*` reply to main, or the page request's reply.

**A cancel** is main's 0001 cancel of the request. It works until the commit: for a vault key that is step 5, as in 0022; for a Ledger, the step after the device. After that the core goes on and answers with the outcome (`sends.rs` `Sends::cancel` does nothing to a send whose broadcast is out).

- **Main waits for the core's answer.** Main's default cancel settles its caller with `cancelled` at once and drops the core's later answer (`service-client.js` `cancellable`). So every acting request, `send.start`, `.replace`, `.again`, `.close`, `.withdraw_origin`, and a page's `eip1193.request` for `eth_sendTransaction`, goes with `untilResponse: true`: main writes the cancel and its caller waits for the core's one answer.
- **A cancel counts only when the core confirms it.** The core answers `cancelled` only for a request it ended before the commit, with nothing written. Any other answer to a cancelled request is the send's own, its outcome included. No answer at all is an [unknown outcome](#an-unknown-outcome).
- **Main shows a cancel as asked for** until that answer comes.

**Who ends a send.** Once the core may hand a payment over, only the core's answer, or the core's death, ends the request. Main can't see the core's choice of a rule (`eip1193.rs` `Then::Send`), so a page's send goes by what main does see:
- **A `send.*` that acts** is protected from its start.
- **A page's send is protected** from the first moment main lets it go on: main relays an approve on its `eth.send` prompt (the user's or the Agent's sheet's), or answers an `approval.recheck` for it with `live: true`. A `vault.unlock` prompt's approve, before a rule's send while the vault is locked, isn't one. Before either, the core can't sign: a page's payment is signed only in the step of main's last recheck answered `live: true` (`FromPage::Sign`, `Connects::looked`). So until then 0011's deadline acts as today (`page-requests.js` `expire`): "Request timed out", the handle closed, nothing sent.
- **Once protected,** main answers the page only with the core's answer, and its own deadline acts only on a prompt the core opens afterwards and the user never sees, in a tab in the background. The core opens one only after main's answer to the one before, or to a look: the fee asked again at an approve that leaves it above the check's threshold unconfirmed (`send::Judged::Ask`, `feeAskAgain`, once for each such approve); the prompt again after an approve given while the fee couldn't be quoted (`send::Decided::Requote`); and a rule's send that the last look sends to the prompt after all (`RuleRechecked::Ask`). The deadline then runs with what 0011 left of it, from the prompt's dispatch (the core's `approval.request`) until the prompt shows. If it ends first, main writes the core's cancel of the page's request first, and only then answers that prompt `closed: "expired"`, closes its handle and releases its watchdog's hold. Then it waits: the core's `cancelled` reaches the page as "Request timed out", a hash as the hash. The order matters: a prompt closed before the cancel reaches the core is the user's no to it (`send::Decided::Answer`), so the core answers 4001 and the cancel finds nothing.
- **A cancel asked for.** A Reject while a Ledger waits (`page-requests.js` `cancelIn`), the document going or the window closing ends what main shows and keeps what it owes:
  - main retires the wait's handle (`waits`), its hold on the window's panel (`holdForDeviceWait`), and the document's wallet slot (`walletOperations`), so the page can ask again and the window's next prompt shows;
  - main writes the core's cancel and keeps the request's record, its charge and its pending call until the core answers (`settle`);
  - the page then gets 4001 only for the core's `cancelled`, the hash for a payment that went, and `SITE_OUTCOME_UNKNOWN` if the core dies first. A page already gone gets nothing, as today (`GONE`), and main still waits for the answer, for the history and the Agent's receipt.
- **Main's hang watchdog** is what tells a dead core from a slow one ([Methods](#methods-and-protocol)). When it fires main kills the core (0001), and the send is an [unknown outcome](#an-unknown-outcome), whether or not a cancel was asked for.
- **One way to cancel, in the core.** A page's send is cancelled only through its `eip1193.request` (`Connects::cancel`; `Sends::cancel` leaves a page's alone), which tells the payments (`FromPage::Ended`), and they end a Ledger's lane operation in the same step. That holds until the request tells them to sign (`FromPage::Sign`), after its last look, the post-device one included for a Ledger. A `send.*` request is cancelled only through `Sends::cancel`. The commit and the handoff come in the step that retires the request's cancel (`FromPage::Sign`, or the last answer for a `send.*`), so a cancel is either before all three or after them.
- **"Nothing written"** below means nothing of the payment: no journal line and no handoff. A ticked "Always allow" on a page's Ledger send is written as the device's signature passes its checks (`Approvals::device_signed`, step 6 of [A Ledger's send](#a-ledgers-send)), before the second look, as the reference writes it today before its `afterSignature` check. A cancel after that step leaves the rule written and the payment unsent.

## What the one step becomes

### Two processes

- **Inside the core nothing changes.** For a vault key, signing, writing and handing over are one step of the loop, as in an app.
- **Between main and the core, an answer can be lost.** If the core dies or hangs with a `send.start`, `send.replace` or `send.again` under way, the payment may be anywhere from not started to broadcast. [An unknown outcome](#an-unknown-outcome) says what main and the chrome do.
- **A core that starts again** has a new run. 0022's table for an app that iOS ends holds, with the core in the app's place: an intent committed and never handed over is listed; one handed over is possibly sent, gets its row and is followed.

### The user's time on a device

- **A Ledger's signature can take ten minutes:** 5 to wait for the lane and 5 to confirm (0016, question 5). The nonce has to come before it, since it is in the signed bytes.
- **So nothing is written until the signature is back and checked.** Then the last look, and in the step of its answer the commit and the handoff. Between the checked signature and the handoff nothing is awaited but the look.
- **The account's turn is held the whole time.** Another send of the account waits 2 minutes, then ends `send_waiting`; so a send behind a device rarely gets its turn. Today it waits 3, and the holder is never cut short either (`nonce-reservations.js`).
- **A phone's time isn't this.** The phone takes its own one step, in its own core (0023).

### Clocks

- **The token bounds the wait.** A `wallet-send`, `executor-send` or `intent-replace` token lives 2 minutes from its minting, and the turns wait at most 2 minutes from the request. A token that dies first ends the send `not_authorized` with `data.reason: "expired"`, as the approvals answer it (`approvals.rs` `refusal`), before anything is signed or written, and the nonce stays free.
- **The authorization is spent as the signature is prepared:** at once for a vault key, and for a Ledger at `signing::prepare`, before the lane (`signing.rs` `prepare`). The device's time isn't the token's.
- **The first look** has what is left of 30 seconds counted from the count's request (`sends.rs`, `Step::Count`'s `since`), as in 0022. A Ledger's `shell.ledger_prepare` comes within the same 30 seconds, after the look.
- **A held execution's look** (`send.again` from a Safe's board) has no count step: its `shell.send_look` has 30 seconds from the moment both turns are taken.
- **A Ledger's second look,** after the device, has 30 seconds of its own from the checked signature. Past them nothing is written, the signed bytes are dropped (they were never anywhere but in the core's memory), and a page hears that its deadline passed.
- **The broadcast** has its 60 seconds, as in 0022 ([Methods](#methods-and-protocol) has main's watchdog).
- **A rule that turns into a prompt** at the last look gives the turns back, gets back the part of its 120 seconds it hadn't used before the turns (`eip1193.rs`, `RuleRechecked::Ask`), and after the approve waits for the turns again, with every clock above anew.

## An unknown outcome

D13, from the moment a request is sent until the user has the payment in view again. Nothing here matches or sends a payment afresh.

- **When.** An acting request ends without the core's answer: `core_unavailable` (the core died, or main's watchdog ended it), `state_unknown`, or main's own timeout. So does a page's `eip1193.request` for `eth_sendTransaction`, after the user's yes, or at any time for one a rule answered, since there was no prompt. A cancel isn't one of these: main waits for the core's answer to it ([One send on desktop](#one-send-on-desktop-step-by-step)).
- **Today's texts don't fit.** `transaction-service.js` says, for a lost commit (`commitUnknown`, `INTENT_COMMIT_UNKNOWN`): "The wallet couldn't confirm it recorded this payment, and sent nothing. If it shows under Payments waiting, send it again from there rather than starting a new one." For a replacement (`replacementUnknown`, `INTENT_REPLACEMENT_UNKNOWN`): "The wallet couldn't confirm it recorded this replacement, and sent nothing for it. The payment may still go through at its earlier fee: check Payments waiting before trying again." Both were true because the commit came before the handoff, in main. A lost `send.start` can have been broadcast.
- **The new answer,** `SEND_OUTCOME_UNKNOWN` (new texts, to settle in the browser's review):
  - a send: "The wallet lost track of this payment while sending it, so it may have been sent. Check Payments waiting and the history before you send anything again.";
  - a replacement or a send again: "The wallet lost track of this payment while sending it again. It may go through at its earlier fee or the new one: check Payments waiting before trying again.";
  - a page: `-32603`, "The payment's outcome is unknown: it may have been sent. Check the wallet before retrying.", `data: { outcome: "unknown" }` (`SITE_OUTCOME_UNKNOWN`, word for word), never 4001.
- **Over IPC:** `wallet:send-transaction` replies `{ success: false, code: "SEND_OUTCOME_UNKNOWN", outcome: "unknown", error }`; `wallet:intent-resend` and `wallet:intent-replace` the same, with their `intentId`.
- **In the send screen,** `send.js` `showSendErrorView` treats `SEND_OUTCOME_UNKNOWN` as it treats `REMOTE_OUTCOME_UNKNOWN` today: the title "Outcome unknown", and its button closes the screen. It never goes back to the form (`handleSendRetry`), and it offers no "Send again": it has no payment it knows.
- **A reply the screen can't read is unknown too.** Once `window.wallet.sendTransaction` is called, an invocation that rejects (main's handler threw, the channel broke) or a reply without a `success` it can read reaches today's generic failure, whose Try Again goes back to the form (`send.js`, the confirm's `catch`, `showSendErrorView` with no failure). It is shown as `SEND_OUTCOME_UNKNOWN`, close only. Only a reply main built, with its code, can say that nothing was sent.
- **Where the user goes.** Payments waiting lists every held payment by its id once a core answers again (main tells every window to read again after each hello), with what `send.list`'s `may` allows now; the history lists the rest. A payment is sent again only from there, by its id. Main never sends `send.start` again after an unknown outcome, with the old token or a new one.
- **An empty list proves nothing.** The core gives a row to every held payment that may be out (`sends/history.rs` `add_missing_rows`), but a row's write is best-effort, and a settlement goes on without one (`sends/follow.rs`, the settlement's `row_to_end`). So a payment can be final and in neither list. The texts say "may have been sent" for that reason, and nothing reads an empty list as "not sent".
- **A Safe's activation** whose answer is lost shows the state it shows today for a deployment sent but unverified, with no Activate (`safe-status.js`, `sentUnverified`, today reached only by `SAFE_UNVERIFIED` with a hash), until a status read says more. A later Activate is safe all the same: a deployment held under the key answers `INTENT_HELD` ([A Safe's executor](#a-safes-executor)), and a deployed Safe `{ deployed: true }`.
- **A board's execution** whose answer is lost leaves its SafeTx on the board. Its next execute finds the execution held, or the SafeTx gone, as below.
- **The domains and the agent** read a lost answer as `DOMAIN_BROADCAST_UNKNOWN`, and as an agent error that says the payment may have been sent.
- **Refused after an earlier try.** 0022's `earlier_out` reaches the chrome as `earlierOut`, carried by `send.js` `failureOf` and by Payments waiting's notes. A retry refused, or not sent, while an earlier try may be out is titled "Outcome unknown", with "An earlier try of this payment may have gone out, so it may already be paid.", ahead of `outcomeText`, in the send screen and in `held-payments.js`. Never "Not sent" or "Refused" alone.
- **A payment a failure names** is offered again from the send screen only while the summary main reads for it from `send.list` has `again` in `may` (today `sendFailedIntent` needs only `state: "held"`).

## The accounts

### A vault account's send

0022 whole: `send.start` with a `wallet-send` token; a page's send answered with the hash, under the user's yes or the site's rule; `send.replace` with an `intent-replace` token.

### A Ledger's send

Today main's relay builds each Ledger operation's whole APDU stream from the request main sent (`ledger-grammar.js`, `Admission`, `transactionStream`, `unsignedTransaction`), the nonce included, and admits nothing else (0016, *The APDU grammar*). With the core choosing the nonce, main needs it before the first APDU.

1. **The turns and the nonce,** as for a vault key. `send.start`'s `account` is the Ledger record's index, with `expect: { address, kind: "ledger" }`. The core builds the key reference from its own record (`{ kind: "ledger", index, path, address }`), never from main. The vault needn't be unlocked, as for `sign.*` with a Ledger key (0016, L4): `send.start` and `send.replace` refuse `vault_locked` only where a vault key signs. A Ledger's send is desktop's: in an app `expect.kind: "ledger"` reaches no device, and the expected signer refuses it (`signer_changed`), as before.
2. **The first look,** for a page's send: 0022's last look, before the device is asked. It reads custody too, as today's `beforeSign` does.
3. **The preparation exchange:** the core asks main `shell.ledger_prepare { for, tx }`: `for` the request's envelope id, `tx` the transaction in `sign.transaction`'s form with the nonce (for `send.start`, main's own `tx` with the core's `nonce` added, a decimal string; for `send.replace`, the payment as the journal holds it at its nonce, with the new fees). What main compares it with is pinned before the request is sent, as the relay pins every parent today (`ledger-relay.js` `prepare`, before the parent goes; `open` at its `onSent`, with the core's generation), or for a page's send at the decision main accepts for it, since its `eip1193.request` goes before the core has prepared the transaction: the Ledger account's index and address as the prompt showed them, its path from main's own snapshot (`getWalletRecord`) taken then, and the whole transaction but its nonce:
   - for `send.start`, its own params' `tx`;
   - for `send.replace`, the transaction its `intent-replace` token binds, nonce included;
   - for a page's send, the approve main accepted for this request while it was still open, the user's or the Agent's sheet's, on the handle main showed (`entry.approved`, as `deviceOf` requires it; the handle itself closes with the decision, 0011), and what `preparedTx` checks with it: the page's `to`, `value` and `data`, its chain, and the approved prompt's gas limit and fees. `preparedTx` alone skips the fees when nothing was approved, so a page's send with no approve opens no parent.

   Main then:
   - finds `for` open in this start of the core, else refuses it `parent`;
   - compares `tx` without its nonce with the pinned transaction, and for a replacement the nonce too, as `sign.transaction` reads them (each field's value: quantities as numbers, addresses and data as bytes), not as text, since a replacement's comes from the journal and main's from its token; any difference is `payload`;
   - takes the nonce, a decimal of at most 2^53 − 1, as `unsignedTransaction` does. It is the only byte main takes from the core;
   - builds the `sign.transaction` stream from the pinned transaction, that nonce and the pinned path, and answers `{}`. One exchange per request; from then the relay admits that request's APDUs by that stream.

   A refusal (`invalid_argument` with `data: { rule }`), or no answer within the exchange's deadline, ends the send with nothing signed or written: `device_failed` with `LEDGER_UNKNOWN`, as main's refusal of an APDU ends an operation; the token is burnt, the nonce stays free, and the core cancels a request main hasn't answered. One exchange per request; a second would be `count`.
4. **Prepared:** `signing::prepare` with the Ledger key: the public work, the record, fc-ledger's operation, and the authorization spent. The operation goes to the lane. Nothing is written.
5. **The device,** within the lane's bounds. A cancel ends the operation and lets the device go. The turn passes on, nothing is written, and the next send gets the same nonce.
6. **Checked:** `signing::finish`, the signature recovered against the record over the confirmed digest. A page's "Always allow" is written here, by `Approvals::device_signed`, as today.
7. **The last look again,** for a page's send, with its own 30 seconds, as the reference looks after its signer's wait (`afterSignature`).
8. **In the step of the last answer** (for the wallet's own, of the device's): the commit, the handoff, both turns end. Then 0022's broadcast, outcome and answer.

- **A page's Ledger send** goes to the machine as a vault's approve does (`send::Judged::Device` of a Ledger to `Connects::pay`), no longer as `{ device }`. No rule answers a device's send, as today (0012, *fc-eip1193 and approval.request*).
- **`send.replace`** of a Ledger account's payment takes the same device step at the payment's nonce, and `send.list`'s `may` offers it on desktop where the account that signs it again, found as `replacementAccountOf` finds it (DSK-5a, `sends/held.rs` `signer_of`), is a Ledger's, as it offers a vault account's; before DSK-4 `signable` offered it only to a vault signer. Its fees are checked at its turn, as a vault key's are; its exchange has 30 seconds from its turn, since it has no count; and in the step of the device's signature `may` is read again before the commit, since the chain may have said more of the payment while the device waited (its nonce used, say): the account's turn kept everything else of it. A replacement `may` no longer offers is `SEND_NOT_OFFERED`, nothing written, its token spent.
- **Custody, right before the device signs.** For a page's send the Agent's sheet approved, the relay's `beforeSign` still runs before the first APDU after `B0 01` (`ledger-relay.js` `beforeSign`), after the lane's wait, as it does today: a tab the Agent no longer holds is main's own cancel of the request, with nothing signed.
- **Main's Cancel** (the send screen's, the page's Reject, a chrome that goes, a deadline) cancels the request and waits for its answer. Before the commit's step it ends everything, and the core answers `cancelled`; after it, it reaches nothing, and the answer says what went out.
- **Main's hold of the approvals panel** for the device's wait runs from the first `shell.ledger_apdu` whose `for` names the request, until the confirming APDU is answered or the request ends.
- **Unplugged:** `LEDGER_DISCONNECTED`, nothing written, the nonce free.

### A Safe's executor

The Safe's own signatures (`safe.propose`, `safe.sign_owner`, `safe.message_*`) are no transactions and don't change. The executor is always a vault account (0016, *The executor*).

- **`safe.execute` and `safe.deploy` answer as today:** `{ send: { account, tx, token } }` with an `executor-send` token, `{ fee_check }`, `{ superseded }` from `safe.execute`, and `{ deployed: true }` from `safe.deploy` for a Safe already deployed. Main presents a `{ send }` to `send.start`, not to `sign.transaction`.
- **The key is the core's.** For each `executor-send` token a Safe step mints, the core keeps that step's intent key: `safe-exec:<chain>:<safeTxHash>` from `safe.execute`, `safe-deploy:<chain>:<address>` from `safe.deploy`. `send.start` with the token commits under it, and the journal's kind follows it (`safe-send`, `safe-deploy`). No key comes from main. The key is bound to the token where it is minted (fc-approval's `Tokens::bind_key`), outside the request's digest, as the executor's address is; `send.start` reads it without spending the token, and takes a token as a Safe step's only where it has one. The journal's `walletIndex` is the executor's index, where the reference journaled none (`tx-recorder.js` passes it only for the send screen).
- **`send.start` is always a new payment.** A payment held under the token's key, found under the account's turn, is refused with `INTENT_HELD`, with `data: { code, intent_id, hash }` (its latest transaction's), and nothing is signed; the token is burnt. That holds for an execution as for a deployment. Today's `sendUnderKey` sent a held execution's bytes again from here; now main does it only as below. One of another chain, sender or kind is refused with `INTENT_KEY_MISMATCH`, as today.
  - **When it is looked at:** as the request arrives, before its turn or any read, where `sendUnderKey` looks under the key's lock before the account's; again at its turn, before its count; and in the step of the commit. A settlement only frees a key, so a payment found held at arrival refuses the start whatever settles while it would wait, and a count that fails never hides it. Each look reads the held payment's bounded summary (fc-wallet-state's `held_by_key`), so a payment replaced past one frame is found as any other.
  - **A settled payment frees its key,** as the reference's `byKey` sees only held intents: a new start under it is a new payment. The Safe step says whether one can be minted (`safe.deploy` answers `{ deployed: true }` for a Safe deployed, and `safe.execute` `{ superseded }` for a SafeTx the Safe's nonce has passed); a failed execution's SafeTx can be executed again.
  - **What its `row` may carry:** main's display members only. A `kind` is refused, since its kind is its key's, and so is an `origin` until DSK-5b, since a site's SafeTx goes only with `look`.
  - **Only the wallet's own SafeTx until DSK-5b.** Until `send.start` takes a site's look, it pays an execution only where the SafeTx's entry records that the wallet proposed it:
    - `safe.propose` records who proposed each entry it writes, in `coreSource` after its proposal mark: `"wallet"` for the wallet's own proposal, `{ site }` with the page's key for a page's, whatever `display` main gave. Main's `safe_pending.set` can't set it, and keeps the index's entry's only with that mark, for the same Safe and SafeTx;
    - an entry is a site's where `coreSource` names a site or the reference's `display.site` does (any value but `null`, as `siteOf` reads it). Main's write of the same SafeTx keeps a `display.site` the entry has, whatever `display` it sends, so no write of main's takes a SafeTx from its site; taking one from its site is DSK-5b's explicit withdrawal;
    - the token `safe.execute` mints says who proposed its SafeTx (fc-approval's `Keyed`, `Source`). `send.start` refuses a site's `SAFE_SITE_LOOK`, and one whose entry doesn't say, `SAFE_PROPOSE_AGAIN`: an entry the reference or main's own path wrote, and one the core proposed before it recorded the source, when a page's proposal could carry no `display` and so looked like the wallet's. Each is `invalid_argument`, its token burnt, nothing signed. **So under the switch an older pending SafeTx is discarded and proposed again from the wallet** (or, from DSK-5b, sent from its site with the site's look).
- **The board's "Try again" of a held execution.** The board's execute runs as today (`core-sends.js` `execute`): main takes the Safe's step, reads the board's SafeTx, and asks `safe.execute`, which reads the Safe again; `{ superseded }` ends it. Then, if the execution is held, whatever else `safe.execute` answered (a `{ send }`, whose token is burnt unused, or a `{ fee_check }`, which needs no new decision for bytes signed at their fee), main sends it again. Main learns that it is held, with its id and latest hash, from `send.start`'s `INTENT_HELD` (another window committed it in between), whose `data` names both, or from the journal's bounded summaries (`intents.held_page`, each with its `context.key`, `intentId` and `hash`), never from `intents.by_key` or `intents.get`, whose whole views hold every signed copy and may not fit one frame (0013, "The intent journal"):
  - `send.again { intent_id, hash, safe_step: { safe, safe_tx_hash } }`, `hash` the held payment's latest as main read it. Both are required here;
  - the core takes the site's turn, for the site the journal's `origin` names now, unless it was withdrawn; then the account's turn; and under them checks:
    - that the intent is still held, that its latest transaction is `hash`, and that 0022's `may` offers `again` for it (`sends.rs` `Sends::act`, `Hold::offered`);
    - that its key is `safe-exec:<chain>:<safe_tx_hash>`, and that the Safe's pending SafeTx in the core's own `safe-pending.json` has that hash;
    - that its chain is the Safe's, its sender the Safe's executor as the core picks it now (the first vault owner, as `safe.execute` does), and its kind `safe-send`: today's `sendUnderKey` checks for a held payment under a key, `INTENT_KEY_MISMATCH` otherwise.

    Anything else ends it with nothing handed over;
  - where that origin names a site, the core asks main `shell.send_look`, whatever main asked for: the look follows the journal, not main's word;
  - in the step of main's `{ go: true }` the core makes every check above once more, since a discard or a change of owners needs no account's turn, and only then writes the handoff. Today's `resendIntent` takes its handoff in the same run as the guard, after the account's lock (`guardHandoff`).
- **Without a token** only this `send.again` goes: a held execution's, from its board, with `hash` and `safe_step` both, for a `safe-exec` key ([Q33](#open-questions)). Never a deployment's, never `send.close`, `send.replace` or `send.start`. Every other `send.again` needs an `intent-resend` token.
- **A held deployment** goes again only on its own prompt: `resendHeld`, the same `intent-resend` prompt Payments waiting asks (`intent-ipc.js` `resendWithApproval`), then `send.again` with that token.
- **A deployment's speed-up** is `send.replace { intent_id, tx, token }` with the `executor-send` token of a new `safe.deploy`: under the account's turn, the intent still held under the token's key and of kind `safe-deploy` (`INTENT_KEY_MISMATCH` otherwise, as a start under the key hears it), the same payment (`to`, `value`, `data`) on the same chain (`INTENT_REPLACEMENT_MISMATCH` otherwise) and each fee at least 10% above its latest transaction, as the journal holds it then (`replaceIntentWith`). Beside the reference's checks:
  - it goes only while `send.list` would offer the deployment a replacement if an account signed it (0022's `may.replace`: after a refusal over fees, or while it may be stuck), `SEND_NOT_OFFERED` otherwise, where the reference took any held deployment;
  - the token's executor must be the deployment's sender, and the account that signs is the one the core resolves for that sender (`INTENT_KEY_MISMATCH` otherwise); the token's spend then compares that account with the one it was minted for;
  - a token that isn't an outstanding `executor-send` with a key is refused before the turn as its spend would refuse it (`no_token`, `unknown_token`, `mismatch`), and an execution's token speeds up nothing (`SEND_NOT_OFFERED`): the executor replaces an execution with `intent-replace`, as any vault account's payment.

  An `intent-replace` token is refused for a deployment, as `safe3` refuses it today, and `send.list` says so in `may` and names the Safe, so the chrome offers the activation's speed-up.
- **A site's SafeTx** is executed from its board long after the page's request has answered `{ device }`. A first execution (`send.start` with `row.origin` the board's site and `look: true`, as main's `siteOf` gives them today) and a held one's (`send.again` above, its site the journal's) each:
  - wait for the site's turn, which `Connects` keeps, as `executeOnce` takes it today;
  - ask main `shell.send_look { request }` under the turns. Main runs the site's guard (`guardSiteSafeSend`: the name, the key, the grant, the document) and answers `{ go }`. Today that guard runs after the executor's signature, before main's commit request; here it runs before the signature. The executor is a vault key, whose signature takes no time, so the guard's answer still comes one step before the commit, as main's check came one request before it;
  - on `go: false`, or no guard (its request ended, its page gone, main restarted), nothing is signed or handed over, and the send ends `not_authorized` with `data.reason: "site_withdrawn"`, which main reads as `SAFE_SITE_WITHDRAWN`, apart from an expired token's `expired`. For a held execution main then writes the withdrawal, `send.withdraw_origin { intent_id }`, synced before its answer, and only then marks the SafeTx withdrawn, as `withdrawSite` does. If the write fails nothing changes (`SAFE_SITE_WITHDRAWING`), and the next attempt tries again. A first execution has no intent to write to: main marks the SafeTx withdrawn in its memory alone, as `withdrawSite` does when `byKey` finds nothing, so its next execution is the wallet's own.
- **`safe.executed` and `safe.deployed`** stay main's calls, after the send's answer and after the receipt, as today (`finishExecuted`, `finishDeployment`).
- **The row** the core derives ([The row](#the-row)).

### A phone's payment

- **Unchanged.** The phone sends it with 0022 in its own core: its turns, its journal, its broadcast. This core never holds a signed byte of it.
- **Desktop keeps** `phone.job`, main's bridge, `phone.checked`, and the row main writes (`tx-recorder.js` `signAndRecord`'s phone branch, `writeSendRow`, `phoneChecked`). No journal line, no nonce, no replacement, as today. The agent's transfers and the domain steps from a phone account keep that path too.
- **The site's turn:** today main takes it and gives it back at once. Here the page's request ends at `{ device }`, and the turn with it.

## The row

`sends/history.rs` `entry` builds a row from the journal's bytes alone. Desktop's callers pass more today (`tx-recorder.js` `signAndRecord`'s context). The core derives it by operation, from the journal's bytes and key, so a row written after a restart is the same:

| Operation | `kind` | `fromAddress` | `toAddress`, `asset`, `amount` | `metadata` the core writes |
|---|---|---|---|---|
| A send (no key) | the journal's (`wallet-send`, `dapp-send`) | the sender | from the bytes: the value, or an ERC-20 `transfer`'s recipient, token and amount | `intentId`, `outcome` |
| An execution (`safe-exec:`) | `safe-send` | the Safe, the outer transaction's `to` | from the inner call that the outer `execTransaction(to, value, data, …)` carries, read the same way | those, and `safeAddress`, `safeTxHash` (from the key), `executor` (the sender) |
| A deployment (`safe-deploy:`) | `safe-deploy` | the executor, the sender | the Safe's address, from the key; no asset; amount `0` | those, and `safeAddress`, `executor` |

- **Bounds:** the core writes only what it parsed from the journal: addresses of 20 bytes, checksummed; the asset a contract's address or none; the amount an atomic decimal below 2^256. The store itself checks no more than a digit-string amount (fc-wallet-state `payments.rs`, `append`), so nothing main passes reaches these members.
- **What a key names** is read as main writes it (`safe/core-sends.js` `execIntentKey`, `safe/core-accounts.js` `deployIntentKey`): the payment's own chain in decimal, the hash or the address in lowercase hex. A key in another form, or of another chain, names no hash and no Safe, and the row has none: an execution's `safeTxHash` is left out, a deployment's `toAddress` is `null` and its `safeAddress` left out. An execution whose transaction carries no whole `execTransaction` call (the selector and the ten words of its arguments' head), or whose `data` argument isn't on a word past that head and within the calldata, says nothing of what it pays: no recipient, no asset, amount `0`. So no payment is read from a call cut short, or from words that are other arguments. A key of no Safe's is a send's.
- **Main's display metadata,** `send.start`'s `row.metadata` (the agent's `source` and `assetSymbol`, a domain step's `domainOperationId`, `domain` and `domainStep`), is written with the row's first write only, whichever step makes it and whenever in this start: a settlement that comes while the broadcast is still out, a sweep or a settlement after a first write that failed, or a resend's after a try that never left. The core keeps them in memory by held payment until then, or until the payment ends, so at most as many as the journal holds (256). It may set none of the core's members, nor `symbol` and `decimals`, which 0022's `asset` writes, so each member has one writer. A row written at a later start, for a payment whose core ended between the handoff and the row, has none: the journal keeps only `kind`, `origin`, `key` and `walletIndex` in an intent's context. Nothing in main or the chrome reads those members (the payments page reads `finality` and `phoneCheck`).
- **Against the reference,** desktop's rows differ in four ways:
  - a Safe's `safeAddress`, `safeTxHash` and `executor` come from the key and the sender rather than from the caller, with the same values;
  - main's display metadata is lost on a restart between the handoff and the row, where `tx-recorder.js` would have written no row at all until the settlement (`recordSettlement`, with `intentId` and `finality` alone);
  - addresses are checksummed, as 0022 writes them. The reference wrote a page's ERC-20 transfer's `asset` and `toAddress` in lowercase (`page-core-sends.js` `paymentContext`, `decodeErc20Transfer`), and so does its settlement's row (`tx-recorder.js` `paymentOf`, from the journal's lowercase fields), while the send screen's rows carry the token's address as the registry gives it. The payments page looks a token up by the exact text of `asset` (`payments.js` `amountCell`, against `token-registry.js`'s lowercase keys), so DSK-7a makes that lookup lowercase, which today's rows of either case need too;
  - a page's ERC-20 transfer's `metadata.erc20Method: "transfer"` isn't written. Nothing reads it.

  Otherwise the members are `metadataFor`'s (`intentId`, `outcome`) and the caller's, and the journal's `walletIndex` is the account's, as a page's send passes it today. The app's rows, and 0022's vectors, don't change: an app's sends have no key and no `row`.

## The paths

### The wallet's own send

- **The send screen doesn't change:** `wallet:confirm-signing` mints the `wallet-send` token after the fee check, and `wallet:send-transaction` asks main to send.
- **Main** calls `send.start { account, expect, tx, token, row: { kind: "wallet-send" } }` as `shell`, with `untilResponse`, and maps the answer to today's reply: `hash`, `intentId`, `outcome`, the payment's summary, and `reason` as today's text; or [an unknown outcome](#an-unknown-outcome).
- **The chrome calls no `send.*` method that acts.** On desktop `send.start`, `send.replace`, `send.again`, `send.close` and `send.withdraw_origin` are `shell`'s.

### The agent's

- **Transfers and domain steps, from a vault or a Ledger account.** After the Agent's approval, main checks the account again as today (`#signingWallet`, `DomainTransactions` `account`, the signer's address), then mints a `wallet-send` token for exactly that transaction (`approval.issue` as `shell`, without `fee_ack`) and calls `send.start` with `expect` and the row ([Q36](#open-questions)):
  - a transfer: origin `freedom-agent`, `metadata { source: "agent", assetSymbol }`;
  - a domain step: kind `dapp-send`, `metadata { domainOperationId, domain, domainStep }`.
- **The fee check at minting.** `approval.issue` runs 0005's check (`approvals.rs`, the fee check at minting), and a fee above its threshold is refused `not_authorized` with `data.reason: "fee_check"` until the fee is confirmed. The Agent's surface confirms no fee, as its sheet doesn't (A7-5, `agent-wallet-controller.js` `#answerSend`). So main ends the transfer or the step as a policy refusal with today's `FEE_CHECK_ASK_AGAIN` text, nothing minted or sent ([Q40](#open-questions)). For a domain step this comes before `context.beforeSend()`, so no dispatch marker is written and the step stays ready to run again.
- **The domains' errors.** A send the core answered as ended before it was written down (`vault_locked`, `send_waiting`, its own `cancelled`, `not_authorized`, or `send_failed` without `intent_id`) is `DOMAIN_NOT_BROADCAST`; anything else, a lost answer included, is `DOMAIN_BROADCAST_UNKNOWN`, as `redactedSendError` decides today. A domain step's abort is main's cancel with `untilResponse`, so a step aborted after its handoff hears the send's outcome, never a `cancelled` main made up.
- **Whose word the token is.** It records the Agent's approval and main's checks, not the approvals document's. The core can't tell the two apart, both minted by `shell`, which 0012 accepts: Stage 1 trusts main. No standing rule is involved: a site's rule answers only a page's send.
- **A page's send in a tab the Agent holds** is a page's. Custody is read in the last look, before the device too, and after it. The core's answer to main carries `payment_id` beside the hash, for the Agent's receipt: the history row's id, or `null` when the row couldn't be written (`sends.rs` `Hold::ended`, whose history write is best-effort). Main keeps it from the page, as `sendAnswer` does today, and gives the Agent no id where it is `null`. No rule answers in a tab the Agent holds, as today.

### The page's

- **`{ send }` becomes the hash.** For a vault or Ledger account (a Ledger's from DSK-4), `eip1193.request` answers `{ result: "0x…", payment_id }`, `payment_id` the row's id or `null`, and main relays `{ result }`: the page's answer never waits on the history.
- **Main's steps for it go:** `page-core-sends.js` `pay`, `standing`, `confirmed` and `sendDappPayment`, and the Ledger half of `device`. A phone's `{ device }` and a Safe's stay.
- **Only what the core sends needs its journal.** The core reads it once the signer is known, before the rule is chosen or the prompt opens. A journal the OS won't read refuses a vault account's send there, `storage` (`INTENT_STORE_UNAVAILABLE`), with nothing asked, as an app's core refuses it at the request's start. D12's pause is read there too, for a vault account's send only, and counts an unreadable journal as a held payment, so no rule answers then. A phone's or a Safe's send never opens the journal, so a load never compacts it or sets a damaged one aside for them, and it reaches its `{ device }` whatever the journal's state.
- **Whose time it is:** 0022's. The device's wait isn't the page's, as a prompt's isn't, and once main has relayed an approve or answered a recheck with `live: true` it answers the page only as [One send on desktop](#one-send-on-desktop-step-by-step) says.
- **Main cuts URLs and keys** out of every answer (`redactRpcText`), as today.

## Held payments on desktop

| Method | On desktop |
|---|---|
| `send.list { limit?, cursor? }` | 0022's, but `may` never names `discard`. From DSK-5a it also carries, on desktop only, each payment's `reason_class` (the journal's class of the try that says where it stands, where a node refused it, else `null`: 0022's `earlier-refusal`, so a try that never left after a refusal keeps the refusal's class, as it keeps the payment `refused`), its journal key's kind, `key_kind` (`safe-exec`, `safe-deploy`, else `null`), its Safe's index, `safe`, where one record holds it (a deployment's Safe at its key's address, an execution's at the address its transaction calls; else `null`), and `account` resolved as below (`null` where none is). Main maps it to today's summaries for the chrome. An app's `send.list` stays 0022's |
| `send.fees { intent_id }` | 0022's |
| `send.again { intent_id, hash?, token?, safe_step? }` | `shell`. The `intent-resend` token main asks for today, which the core spends under the account's turn once `may` offers `again`, bound to its own record as it stands then: `{ intent_id, chain_id, sender, nonce, hash }`, `hash` its latest, which is what goes out. That is what `intent-ipc.js` `resendBinding` binds and `resendHeldIntent` resends. A `hash` naming an earlier transaction isn't offered (`SEND_NOT_OFFERED`): 0022's resend of an earlier transaction is an app's, which no desktop path asks for. So a token given before a replacement is refused, and nothing goes out. Without one only for a Safe's board, with `hash` and `safe_step` ([A Safe's executor](#a-safes-executor)), and otherwise `invalid_argument` |
| `send.replace { intent_id, fees, token }` | `intent-replace`, for a vault or a Ledger account. A deployment's is `{ intent_id, tx, token }` with `executor-send` |
| `send.close { intent_id, block, token }` | `shell`, with the `intent-close` token, spent by the core once `may` offers `close` and before it reads the evidence, as the reference spends it. It binds `{ intent_id, chain_id, sender, nonce, hashes }`, every hash in the journal's order (`closeBinding`). Without one, `invalid_argument`. `block` as in 0022 |
| `send.discard` | not on desktop ([Q32](#open-questions)) |
| `send.withdraw_origin { intent_id }` | `shell`, desktop only: a site's SafeTx taken back from the site |

- **The account that signs a payment again** is found, from DSK-5, as `intent-ipc.js` `replacementAccountOf` finds it: the account the core resolves for the payment's sender, preferring its recorded index (`accounts.resolve { address, prefer_index }`). Older agent, domain and Safe payments have no recorded index (`tx-recorder.js` `signAndRecord` passes `walletIndex` only for the send screen), so the core's own `record.index` (`sends/held.rs` `signable`, `replacement`; `sends.rs` `Hold::replace`) isn't enough. A phone or a Safe is none: no replacement is offered, as today. So is a Safe's deployment, as `replacementAccountOf` has it: its speed-up is its activation's. An account is found only for an `ok` answer whose account signs, or only the lock stops it (`signingRefusal`). `may` offers `replace` only where it is a vault account until DSK-4, which brings a Ledger's. Until DSK-5a the core took the journal's `walletIndex` alone, as an app's core still does: a payment without one is offered no replacement, which is the safe side.
- **Why DSK-5 carries these.** `send.list`'s desktop members are the core's, so a core step must carry them, and DSK-7a, main's, only maps them. The key's kind and the Safe's index need DSK-5's keys. The payments without a recorded index are mostly the executor's, whose sends DSK-5 brings, and `reason_class` goes with them. So 7a's Payments waiting needs DSK-5a for them. Before it, what survives a refresh of `send.list` is 0022's `attention` (`refused`, `not-sent`, `uncertain` and the rest), `may` and `couldnt_confirm`, with no reason: a refusal's `reason` comes only in the immediate answer, `send_failed`'s `data.reason`, and `send.list` keeps it only as `reason_class`, from DSK-5.
- **What a prompt binds** comes from the bounded reads that stay: `intents.fields` (the payment's whole transaction, its data in pages) and `intents.hashes` (every hash an `intent-close` binds).
- **A Safe execution's resend or replacement** from Payments waiting runs under its Safe's step, main's state (`takeSafeStep`), with its token, as today.

## Following a payment

- **0022's tracker and sweep, all the time.** The first pass and the first sweep come 15 seconds after the hello, as today's first pass.
- **By the vault's clock,** which counts sleep. A desktop's clock can be set back too, so 0022's deviation holds.
- **Rows without an intent** that carry `txFrom` and `txNonce` were written before the journal (`tx-recorder.js` `withSentFields`). The sweep marks them `dropped` as `payment-history.js` `repollPendingOnce` does, whatever the row's kind, as the reference: main writes no nonce on a phone's or an x402 row. A row whose hash is empty isn't read at all, as the reference skips one:
  - a sighting needs the sender's `latest` nonce past the row's, read from a source that answers no receipt with null (not Myotis or Colibri), and the receipt read again from that same source, with `exclude_sources` (`transaction-service.js` `nonceTakenByAnotherTransaction`). A count that isn't a quantity decides nothing, as a nonce's doesn't (0022's deviation `pending-quantity`), and neither does a read that fails. Only a `null` result is no receipt: a reply without one decides nothing (deviation `receipt-null`, [below](#deviations));
  - the first sighting writes `txDroppedSeenAt` (`payments.set_dropped_seen`), a read that finds the row pending clears it, and a second sighting at least 2 minutes after the first marks the row `dropped`. A sighting later than the clock, which was set back, is written again at the next one. The times are the wall clock's, as `txDroppedSeenAt` holds them;
  - the confirming sweep comes when the first sighting waiting is 2 minutes old, a second at the soonest (`scheduleDroppedConfirm`), and reads every pending row whatever its age, as the reference's does. 0022's sweep reads a row older than a day once per start (`sends/follow.rs` `Sends::sweep`), which would leave a sighted old row waiting for the next start;
  - a sighting's write, its clearing and the mark `dropped` are each of the row as the sweep read it: in the write's own transaction, still pending, of the same chain, transaction, sender and nonce, with the same sighting and no intent. Rows without an intent are still main's to write (Q35), and one main changed while the reads were out is left as main wrote it. The next sweep reads it afresh.
- **0022's "stays `pending`"** holds for rows of intents, which on desktop never carried a nonce: a row whose `metadata.intentId` is set, as Q35's refusal reads it, is never marked `dropped`.
- **A phone's row** is read for its receipt once it is `pending`, as today. One `unverified` waits for `phone.checked`, which stays main's to write.
- **`send.changed {}`** reaches main, which tells every window (`wallet:intents-changed`, `payments:tx-recorded`).
- **No `host.lifecycle` pauses it.** The row stays served everywhere, but on desktop following ignores it: the core counts as always in front.

## The data

- **The same stores.** `wallet-intents.jsonl` has been the core's since 0013's PRF-6(b2), and `payment-history.sqlite` since PRF-6(c). The machine reads and writes them through the same code (`IntentStore::own_write`, the payments store). The switch moves no byte and converts nothing.
- **The run.** Each line main wrote carries main's run. The machine writes its own, made at each start of the core. So everything main wrote is an earlier run's: its open handoffs are possibly sent, and none of its intents can be discarded. That is today's state after any restart of the core (`intents-core-restart`).
- **The lock.** Main's `lock: true` on `void` and `retire` becomes the account's turn.
- **The tracker's lines** (`track`) are fc-wallet-state's format, whoever wrote them.
- **Rows of intents** have the same members in both (`metadata.intentId`, `outcome`, `finality`). The core finds a row by its intent, where main looked among the newest 500, so a payment held for long doesn't get a second one. Main's phone, x402 and pre-journal rows stay as they are.

## What main deletes, and what stays main's

**Deleted** (DSK-9):
- `wallet/nonce-reservations.js`, `intent-tracker.js`, `intent-labels.js`, `auto-approve-pause.js`, whole;
- `wallet/transaction-service.js`: `commitNewIntent`, `handOff`, `broadcastIntent`, `resendIntent`, `replaceIntent`, `replaceIntentWith`, `sendUnderKey`, and `signAndSendTransaction` but its phone branch;
- `wallet/intent-store.js`: every write;
- `wallet/tx-recorder.js`: `resendAndRecord`, `replaceAndRecord`, `replaceWithAndRecord`, `recordSettlement`, and `signAndRecord` but its phone branch;
- `wallet/intent-ipc.js`: `attentionOf`, `replacementOffer` and the summaries, which the core's `send.list` gives;
- `page/page-core-sends.js`: `pay`, `standing`, `confirmed`, `sendDappPayment`;
- `payment-history.js`: `repollPending`, `repollPendingOnce` and the `dropped` bookkeeping.

**Kept, and what replaces the rest first:**
- `transaction-service.js` `getTransactionStatus` and `waitForTransaction`, which are reads: `wallet:get-transaction-status` and `wallet:wait-for-transaction` (`wallet-ipc.js`), `finishDeployment`'s wait for the receipt, and a phone row's poll use them. The `dropped` branch they carry for the sweep goes with it;
- the phone's path in `signAndSendTransaction` (`sendThroughDevice`) and `tx-recorder.js` (`signAndRecord`'s phone branch, `recordSend`, `writeSendRow`, `phoneChecked`, `resumePhoneChecks`, `attachPhoneEvents`);
- `payment-history.js`'s `attachCore` but the repoll, and x402's `appendOnce`.

**Main's:**
- every screen: the send screen, the approvals document and its fee check, Payments waiting, the Safe's board and activation panel, the phone panel;
- minting tokens through `approval.issue`, and asking for the user's token before a resend or a close;
- the Ledger's USB device and the APDU relay with its grammar (0016), which now admits a send's stream from `shell.ledger_prepare`;
- a phone's payment: the bridge, its row, `phone.checked`'s row updates;
- x402's rows;
- the domains' own journal and its errors;
- the send screen's and the agent's estimates and quotes, which are reads;
- answering `approval.recheck`, `shell.send_look` and `shell.ledger_prepare`, and cancelling requests;
- after a lost answer, sending the user to Payments waiting and the history ([An unknown outcome](#an-unknown-outcome));
- Safe steps (`takeSafeStep`, the site's guard), `safe.executed` and `safe.deployed`.

## Who is trusted with what

| Who | What they can do |
|---|---|
| Main (trusted in Stage 1, 0001) | Withhold or delay a send, cancel it before its commit, answer `approval.recheck`, `shell.send_look` or `shell.ledger_prepare` wrongly, drop an answer. It can no longer sign a transaction, choose a nonce, write the journal, or send bytes the journal doesn't have |
| A chrome taken over | Ask main for what its channels offer. Each of the wallet's own sends, resends, replacements and closes needs a token from the approvals document, which is main's own view. It reaches no `send.*` method that acts. The Agent's approvals and a site's standing rules aren't the chrome's: the Agent's surface and the core's rules decide those |
| A faulty core | What it could before: it holds the keys. It now also chooses a Ledger send's nonce, which main's relay takes as the core says (0016's amendment below). A wrong one can replace a held payment of the account, put the account's sends out of order, or leave a gap that stalls every later payment until it is filled, as the core's other wrong nonces can |

## Methods and protocol

- **`core.hello { sends: true }`,** echoed as above.
- **Who calls, on desktop:** `send.start`, `.replace`, `.again`, `.close` and `.withdraw_origin` are `shell`'s; `send.list` and `.fees` the chrome's or `shell`'s; `send.discard` stays an app's. Without the echo a desktop core answers every `send.*` method `unknown_method`, as today.
- **Acting requests go with `untilResponse`** ([One send on desktop](#one-send-on-desktop-step-by-step)): `send.start`, `.replace`, `.again`, `.close`, `.withdraw_origin`, and a page's `eip1193.request` for `eth_sendTransaction`.
- **`send.start { account, expect, tx, token, asset?, row?, look? }`:**
  - `token`: a `wallet-send`, or an `executor-send` a Safe step minted;
  - `expect.kind`: `vault` or `ledger`;
  - `row`, desktop only: `kind` (`wallet-send` or `dapp-send`, and none with an `executor-send` token, whose kind is its key's), `origin` (a site's key or `freedom-agent`, at most 2048 characters, counted in UTF-16 units as the journal counts them; the core can't tell a site's key from other text, as with every key main attests), and `metadata`, an object of at most 4 KiB as the history keeps it (`JSON.stringify`'s text, whose numbers are JavaScript's) that may not set the core's own members (`intentId`, `outcome`, `finality`, `phoneCheck`, `safeAddress`, `safeTxHash`, `executor`), nor `symbol` and `decimals`, which `asset` writes. Each is optional, and an empty `row` is 0022's payment. The journal's `kind` and `origin` come from it, or are 0022's. A `row` past these bounds, or with another member, is `invalid_argument` before the account's turn, its token burnt and nothing written. So are params that don't parse whole (nested too deep, say), and params that carry `token` twice at their top, whatever either value is (one under an escaped name, say, or one `null`). Every `token` at the top of the params, as they came, is burnt on any refusal before the account's turn, whichever of them a parser would keep; an app's `send.start` has no `row`;
  - `look: true`, only with an `executor-send` token and a site's `row.origin`, asks main before the signature ([A Safe's executor](#a-safes-executor)).
- **`send.again { intent_id, hash?, token?, safe_step? }`:** `safe_step: { safe, safe_tx_hash }` only without a token, then with `hash` required, and only as [A Safe's executor](#a-safes-executor) says.
- **`shell.send_look { request }` → `{ go }`:** a core-to-main request: for a first execution within the 30 seconds steps 3 and 4 have, for a held one within 30 seconds of both turns. A late or malformed answer ends the send unsigned.
- **`shell.ledger_prepare { for, tx }` → `{}`:** a core-to-main request, within what is left of the first look's 30 seconds (a replacement's, 30 seconds from its turn), as [A Ledger's send](#a-ledgers-send) says. Main's refusals are `invalid_argument` with `data: { rule }`, as `shell.ledger_apdu`'s are, and `cancelled` answers the core's cancel; anything else, `cancelled` for a request the core didn't cancel among it, is a protocol error, and the connection ends. It is sent with a `shell.ledger_apdu`'s reply bound (584 bytes), which every one of these replies fits.
- **`eip1193.request`** answers a payment that went out, `sent` or `uncertain` (to which 0022 answers a page the hash), `{ result, payment_id }` to main while `sends` stands, `payment_id` an integer or `null`, as `send.start`'s answer has it (0022, Answers). A refusal is the page's own answer, with no `payment_id`.
- **Refusals** before anything is written keep today's codes as `data.code` of `invalid_argument`: `INTENT_HELD` (with the held payment's `intent_id` and latest `hash` in `data`), `INTENT_KEY_MISMATCH`, `INTENT_REPLACEMENT_MISMATCH`. The rest are 0022's (`send_failed`, `send_waiting`). That includes a replacement whose fees aren't each 10% above its latest transaction's: 0022's `send_failed { outcome: "not_sent", reason: "fees", intent_id, earlier_out }`, where the reference said `INTENT_FEE_TOO_LOW`. Main maps it to that code's text.
- **A resend or a closing without its token** is `invalid_argument`. A wrong token is `not_authorized`, with the approvals' `data.reason` (`mismatch`, `unknown_token`, `expired`). An empty `token` (`""`) is given, not missing: the request takes the account's turn, and where `may` offers the action the spend refuses it `not_authorized` with `data.reason: "no_token"`. Where `may` doesn't, the answer is `SEND_NOT_OFFERED`, as for any token. Either way the token is burnt. A resend that names an earlier transaction than the latest is `SEND_NOT_OFFERED` on desktop.
- **Main's writes of the rows of intents** are refused `forbidden` ([Q35](#open-questions)).
- **`protocol/schema.json`** stays desktop's table without the echo until DSK-6b. When release builds echo `sends`, DSK-6b adds the rows desktop serves under the echo, with their desktop callers, and marks the rows the echo withdraws. Main's proxy table takes them when it pins that release.
- **Deadlines,** fc-protocol's classes as 0022 set them: `send.start`, `.replace`, `.again`, `.discard` and `.close` are `send`'s, 4 minutes; `send.fees` is `session`'s; `send.list` and `send.withdraw_origin` are answered at once.
- **Main's hang watchdog** only tells a hung core from a slow one; the core ends each request itself (0001). Its rule for these requests:
  - **a vault account's `send.*`** that acts: 0001's, the class's 240 s and the 15-second margin, 255 s. The core's own timers give it at most 210 s: the turns 120 s, the count and the look 30 s, the broadcast 60 s;
  - **a Ledger account's `send.start` or `send.replace`, and a page's `eip1193.request` for `eth_sendTransaction`:** one watchdog per request and start of the core, which a prompt holds and progress renews. Today's hold and reset act on two timers (`service-client.js` `holdWatchdog` on `watchdog`, `watchdogReset` on `deviceWatchdog`); for these requests they are one:
    - **held** while one of its prompts is open, as today, but for a prompt the core opens after main has relayed a `busy`, a `closed` or a reject for the request. Each of those ends the request in the core, so such a prompt takes no hold, as it renews nothing below: a faulty core can't stop the watchdog by opening a prompt again, shown or not;
    - **renewed only by progress** through a sequence main knows is bounded, each step to 315 s from then: the core's `approval.request`s that are progress, which are three: the request's first prompt (for a rule's send while the vault is locked, its `vault.unlock`); after an approve main relayed on the request's prompt, the prompt that approve needs again, either the fee asked again while the approve leaves it unconfirmed or the prompt after an approve given while the fee couldn't be quoted; and once for the request, the prompt a rule's send falls back to, at its quote or at its last look. The second kind follows a decision of the user's or the Agent's sheet each time, so those decisions count it, not a number. Main's `busy`, a `closed` of any reason, and a reject end the request in the core (`send::Decided::Answer`), so once main has relayed one of them, nothing of the request renews the watchdog: a core that opens prompt after prompt against main's automatic answers still meets it; each `approval.recheck` main answers with `live: true` (at most six: what the core's checks can ask, a rule's and each look's recheck, each twice where the page's name is checked, and a look again after a fallback prompt or a Ledger's device), the one `shell.ledger_prepare`, and `shell.send_look`. Each `shell.ledger_apdu` of the stream main built, and main's answer to it, sets it to that APDU's `deadline_ms` and the margin, as 0016 has it; the stream's length bounds them (the grammar's 2,048). Any other message, or one past its count, renews nothing, so a live core that repeats itself still meets the watchdog;
    - **after a cancel asked for,** renewed by nothing and held by nothing: it fires 75 s after the cancel, the broadcast's 60 s and the margin, time enough for a send past its commit to end;
    - **315 s** is the longest the core waits between two of these: a Ledger's 5 minutes in the lane or at its confirming APDU, and the margin. Outside the lane the longest stretch is the one after an approve: 120 s left of the page's steps, 120 s of turns, and 30 s of count and look, 270 s.
  - **a core that exits** fails every request still pending at once (`service-client.js` `retire`), and main reads each of these as an [unknown outcome](#an-unknown-outcome). The watchdog is for a core that lives and hangs.
- **A request the core sends main** has the core's own deadline, as every core-to-main request does: `shell.ledger_prepare` what is left of the first look's 30 seconds, `shell.send_look` its 30 seconds. Main answers both at once; past the deadline the core cancels its request and the send ends unsigned.
- **Bounds:** 0022's: 8 wait at a site's turn and 8 at an account's, 64 are under way at once.

## Vectors

`vectors/sends-desktop.json` has desktop's cases, recorded from the reference's modules over a scripted chain and clock. It sits beside `vectors/sends.json` rather than in it: that file's reference (`SENDS_REFERENCE_COMMIT`) predates the Safe executor's sends and today's `tx-recorder.js`, so desktop's cases have this design's reference, pinned in their own generator (`vectors/generator/sends-desktop.js`), which runs by itself as the wallet vectors' do:
- the rows `tx-recorder.js` writes for each caller: the wallet, the agent, a domain step, a page's ERC-20 transfer, a Safe's execution and its deployment; compared with the core's under [the row](#the-row)'s four differences, and no others;
- keyed sends: a first send, a retry after each failure point, a deployment held and asked again, a speed-up (DSK-5b, with the board's retry; DSK-5a's replay compares a first send's journal line and row with the rows above and with `vectors/safe.json`'s `intentKey`, and a speed-up's fees go by `vectors/sends.json`'s `fees`, the same `replacementFeesFor`);
- the `dropped` sweep over rows without an intent, one sighting and two, a sighting cleared, and a row older than a day; a sighting seen again too soon, one a failed read leaves, one later than the clock, and a row whose hash is empty.

`vectors/ledger-grammar.json`, which main's relay is held to, gains the three new parents and `shell.ledger_prepare`: each honest stream from a pinned transaction and a nonce, and each refusal (`parent`, `payload`, a second exchange, APDUs before it).

The app's vectors don't change: an app's sends carry no key and no `row`.

The core's own cases beside them: each refusal with `sends` and without; a cancel before the commit, answered `cancelled`, and one after the handoff, answered with the outcome; a rule's send that turns into a prompt at its last look, and passes the turns twice; the core killed after the commit, after the handoff and after the settlement, and what the next start lists; a Ledger's send cancelled at each point; the core killed between a device's answer and the commit, and between a handoff and its row; a site's SafeTx whose page goes before the signature; 9 sends at one account's turn and 65 under way.

## Deviations

From the desktop reference:

| Where | The reference | Here | Why |
|---|---|---|---|
| Who sends | main: the nonce, the journal, the broadcast, the tracker | the core | 0022: one send code, and nothing in JS can pay twice |
| Who answers a page's send | main: on its 300 s deadline until a prompt shows, and at once with 4001 on a Reject while a Ledger waits | once main has relayed an approve or answered a recheck with `live: true`, only the core's answer, or its death as unknown; a Reject asks for a cancel, and is 4001 only if the core answers `cancelled` | a page told of a failure, or of a rejection, after its payment went out pays again (D13) |
| A lost answer | of the commit: `INTENT_COMMIT_UNKNOWN`, "sent nothing", titled *Transaction Failed*, and Try Again goes back to the form (`send.js` `showSendErrorView`) | of the whole request: `SEND_OUTCOME_UNKNOWN`, may have been sent; the screen closes, and Payments waiting and the history show what happened | the commit and the handoff are inside the core, and no answer names the payment |
| A Ledger send's nonce | chosen by main under the account's lock | chosen by the core, and given to main's relay by `shell.ledger_prepare` | the core takes the turns |
| A held execution, at a new execution's send | its bytes sent again (`sendUnderKey`) | `INTENT_HELD`; main sends it again with `send.again`, its hash and the Safe's step | one retry path, with the hash main saw and the core's checks |
| Waiting for the account's turn | 3 minutes | 2 minutes | 0022's |
| A rule's send while the site has another under way | refused | the user is asked | 0022's |
| The last look for a vault key | before and after the signature | before it | 0022's |
| The agent's transfers and domain steps | signed with no token, and no fee check | under a `wallet-send` token main mints after the Agent's approval; a fee above the check's threshold is refused | the core's send needs a yes, and minting checks the fee ([Q36](#open-questions), [Q40](#open-questions)) |
| A site's SafeTx's guard | after the executor's signature, in main's run, then main's commit request | before the signature: main's answer to `shell.send_look`, then the signature, the commit and the handoff in the core's step of that answer | the commit is the core's. The window between main's check and the write is one message, as today |
| The tracker's passes | by the wall clock | by the vault's | 0022's |
| A payment's row | among the 500 newest | by its intent | 0022's |
| A receipt read without a result, in the `dropped` sweep (`receipt-null`) | no receipt (`!receipt`), so two such answers from lagging endpoints mark a mined payment `dropped` | decides nothing; only `null` is no receipt | `dropped` is final, and an answer without a result says nothing of the chain |
| What 0022 changes of outcomes and receipts: `earlier_out`, *refused* after a next try that never left, a receipt that the final chain lacks, two transactions for one nonce, an unwritten handoff end, the `pending` count, a receipt without a status or of another transaction | as 0022's *The reference* | as 0022's *Here* | 0022's |

Where 0022 deviates for an app and desktop doesn't:

| 0022's deviation | On desktop |
|---|---|
| `send.again` and `send.close` without a token | doesn't hold: they are main's own, with the user's token, but for a held Safe execution's `send.again` from its board |
| `INTENT_COMMIT_UNKNOWN` can't happen | holds inside the core. A lost answer of the request remains ([An unknown outcome](#an-unknown-outcome)) |
| The last look before the signature only | holds for a vault key. A Ledger's looks before the device and after it, as the reference |
| A pending row that can't be mined stays `pending` | holds for rows of intents. Rows without one keep `dropped` |
| Following only while the app is in front | doesn't apply: always |
| The others (the row of an intent found at the next start, an approval's two minutes from the yes, the two minutes of waiting) | hold |

## Steps

| Step | Contents | Proof |
|---|---|---|
| DSK-1 | The switch, echoed only in `testhooks` builds: `sends` in the hello, the refusals, `send.list`, `.fees`, `.start`, `.replace` on desktop for a vault account, `send.again` and `send.close` as `shell`'s with their tokens, the tracker and the sweep from the hello, `send.changed` | 0022's end-to-end tests again under a desktop hello with `sends`; each refusal with it; the method tables without it unchanged; the core killed at each write of step 5 under a desktop hello, then started again; a cancel before the commit and one after the handoff; 9 sends at one account's turn and 65 under way |
| DSK-2 | A page's send on desktop: the hash for a vault account, `payment_id` to main, the site's turns, `world.paused` unread | 0012's vectors for a page's send with the hash in place of `{ send }`, under a desktop hello; D12's cases, 9 at one site's turn; a send the Agent's sheet approved keeps its payment's id; a rule's send whose answer is lost; a rule's send that turns into a prompt at its last look; a history row that can't be written, so `payment_id` is `null` and the page still gets its hash |
| DSK-3 | The row: derived by operation, and `send.start`'s `row` | the rows equal `tx-recorder.js`'s for each caller, recorded; each bound refused; the core killed between a handoff and its row, and the row written at the next start |
| DSK-4 | A Ledger's send: `shell.ledger_prepare`, `send.start`, `send.replace` and a page's send, the second look's clock, the deadline rule, and `vectors/ledger-grammar.json`'s new cases | LDG-3's device recordings replayed through each, with a relay that admits by `vectors/ledger-grammar.json` answering `shell.ledger_prepare`, as main's relay is held to the same file; each refusal of `shell.ledger_prepare`; a cancel in the lane's queue, at each APDU, after the checked signature before the commit's step, and after it; unplugged; a second send of the account behind the device; the core killed between the device's answer and the commit |
| DSK-5a | A Safe's executor: the key from the Safe step, `executor-send` at `send.start`, `INTENT_HELD`, a deployment's speed-up; `send.list`'s desktop members (`reason_class`, the key's kind, the Safe's index, `account` resolved as `replacementAccountOf` resolves it) and the replacement's signer found the same way | `send.list`'s members for a held payment of each kind, and an older payment without a recorded index offered its replacement by the account the core resolves; SAFE-3's execution and activation cases end to end, the journal's lines and the rows equal to the reference's; another window's execution committed between the board's read and its `send.start`, found by `INTENT_HELD`'s data; a held execution replaced so often that its whole view is past one frame, found by its summary; two activations of one Safe at once; a speed-up below 10% of the latest; `intent-replace` refused for a deployment |
| DSK-5b | The board's retry (`send.again`'s `safe_step`), `look` and `shell.send_look`, the site's turn for a SafeTx, `send.withdraw_origin` and the entry's explicit withdrawal from its site, and the keyed sends' vectors | a retry from the board after each failure point, with `{ send }` and with `{ fee_check }`; a held execution whose latest hash moved, or whose pending SafeTx was discarded while main's guard answered, refused; a guard refusal told apart from an expired token; a site's SafeTx whose page goes before the signature, first and held; the keyed sends of [Vectors](#vectors) |
| DSK-6 | In two parts. 6a: `dropped` for rows without an intent. 6b, once DSK-1 to DSK-5 and 6a are merged: `sends` echoed by release builds, and `protocol/schema.json`'s rows ([Methods](#methods-and-protocol)) | 6a: `payment-history.js`'s sweep cases, recorded. 6b: a release build's hello with and without `sends`; the schema's rows |
| DSK-7 | Main's sends through the core, behind the echo: one module for `send.*`, acting requests with `untilResponse`, and each caller on it when the hello echoed `sends` (7a the send screen, Payments waiting and the unknown outcome in the chrome, `earlierOut`, the activation's unknown state, 7b pages, 7c the agent and domains, 7d Safe, 7e the relay's `shell.ledger_prepare` and the new parents), the watchdogs, the device-wait hold, `send.changed` relayed, the startup jobs gated | each caller's tests on both paths; an abort after the handoff, with the core alive (the outcome comes) and with it killed (unknown); a page's Reject while its Ledger waits, and its document going, each before the commit (4001, or nothing to a gone page) and after it (the hash), with the core alive and killed (unknown); a page's rule send whose broadcast ends past 300 s and still gets its hash; a rule's fallback prompt in a background tab that never shows, cancelled at its deadline before it is closed (`expired`), so the page hears "Request timed out"; after a Reject, a second request from the page, a navigation, and main's exit, each with the slot and the hold let go and the reply still awaited; the watchdog through silence (it fires), a core that repeats a recheck (it fires), a core that opens a prompt again after each of main's `busy`, `closed` and reject answers, the prompt shown or not (it fires: no renewal and no hold), beside sends whose user approves three times leaving the fee unconfirmed, and one approved without a fee and asked again after its quote (neither fires), and a cancel while a prompt holds it (75 s); the Agent given no payment id for a `null` one; a send screen whose invocation rejects after dispatch; the harness's send flows against a `testhooks` core that echoes; the relay's grammar vectors for the three new parents |
| DSK-8 | The switch in main: it declares `sends` and requires the echo, with the `freedom-cored` release that has DSK-1 to DSK-6 | a live run on a scratch profile whose journal and history come from before: held payments listed, sent again, replaced and closed; a send from a vault, a Ledger, a page under a rule and under a yes, a Safe's execution and activation, an agent transfer, a domain step; the core killed in the middle of a send, and the payment shown in Payments waiting; a Ledger's send from the send screen, a replacement and a page, through the real relay and `shell.ledger_prepare`; a Reject across the commit; two windows; two profiles; a core without the echo refused; a downgrade to the previous main with a handoff open |
| DSK-9 | Main deletes its send code ([above](#what-main-deletes-and-what-stays-mains)) | the deleted modules' tests go with them; the rest of the suite and lint; the harness's flows |
| DSK-10 | After one browser release with DSK-8: `{ send }`, the journal's writes and `sign.transaction` of a transaction leave the desktop protocol ([Q38](#open-questions)) | the method tables |

**The order.** The core's steps in turn, each released, DSK-1 first. DSK-7 begins once DSK-1 is released, and each of its parts once its core step is (7a's Payments waiting needs DSK-5a for `send.list`'s desktop members, and 7d DSK-5b); 7e needs only DSK-4's grammar vectors, and the real relay meets the real core in DSK-8's run. DSK-8 comes only after all six core steps are released and pinned, since the switch is all or nothing. Then DSK-9, and DSK-10 a release later.

## Open questions

- **Q32. Discarding on desktop.** Desktop has never offered to give up a payment that never left (`intent-store.js`'s `void` has no caller). 0022's `send.discard` does. Proposal: not in this design. `send.discard` stays an app's, and a payment never sent stays in Payments waiting until it is sent again or replaced, as today.
- **Q33. Who may send again without the user's token.** Today main asks for an `intent-resend` token before a resend from Payments waiting and before a held deployment goes again, and none before a held Safe execution goes again from its board. Proposal: the same, with the board's case checked by the core: `send.again` without a token only with `safe_step`, for an intent held under that Safe's `safe-exec` key whose pending SafeTx the core still has, at the hash main read. The alternative, a token always, needs a new kind for the board's "Try again".
- **Q34. How a site's SafeTx's guard reaches main.** Proposal: `shell.send_look`, right before the signature. The alternative keeps the page's request open in the core until the board executes, so that 0022's own last look runs. That changes 0016's site send, which ends at `{ device }` today, and holds a core request open for as long as a board stays open, which can be hours.
- **Q35. Phone and x402 rows.** Proposal: they stay main's writes, and the core refuses main's writes of rows of intents only (`append`, `update`, `mark_*` and `set_dropped_seen`, `forbidden`). Later the core can write a phone payment's row from its job (`phone.rs` has what it needs) and x402's from `x402.settle`, and close the history's writes to main.
- **Q36. The agent's and the domains' yes.** Proposal: main mints a `wallet-send` token after the Agent's approval. It checks nothing against main, which mints it, but it keeps one path into the machine: no send without a token the core issued, bound to exactly that transaction. The alternative: `send.start` without a token for `shell`.
- **Q37. `sign.transaction` of a transaction on desktop.** After DSK-9 no caller is left (the inventory, section 0). Proposal: refused while `sends` stands, as in an app. Messages, typed data and x402 are unchanged.
- **Q38. How long a desktop core keeps today's protocol.** Proposal: until one browser release with DSK-8 has shipped; then DSK-10. A main without `sends` can't send after that, which its pinned core version already rules out.
- **Q39. Whether a lost send is matched at all.** Proposal: no. After an unknown outcome the screen closes, and the user finds the payment in Payments waiting or the history, where each one is known by its id. A matching key (round 1 of this design's review proposed one) has to outlive the intent, survive a Safe's recovery and a reused deployment key, and still can't call a row that wasn't written a payment that didn't happen; it adds a journal key, a row member and a read, and no guarantee. The alternative: an attempt identifier persisted per start, through the journal, the row and a Safe's recovery, with unmatched outcomes left unknown.
- **Q40. A fee above the check's threshold in an agent transfer or a domain step.** Today neither is fee-checked. Proposal: refused, as the Agent's sheet refuses such a page's send (A7-5), since the Agent's surface confirms no fee. The alternative asks the user in the approvals document, which the Agent's flows don't use today.

## Amendments

Each takes effect with the step that builds it.

- **0001, "Deadlines, cancellation and commit":** main's hang watchdog on a Ledger account's `send.start` or `send.replace`, and on a page's `eip1193.request` for `eth_sendTransaction`, is one watchdog per request and start of the core, held while a prompt is open and renewed only by progress through a bounded sequence of the core's requests, at most 315 s apart, with a fixed 75 s after a cancel, rather than one total of the core's deadline and 15 s ([Methods](#methods-and-protocol)). A vault account's `send.*` keeps 0001's rule, 255 s.
- **0002:** while `sends` stands, `sign.transaction` of a transaction isn't served on desktop either.
- **0005, "Retrying an intent":** while `sends` stands, the core is what that section calls main, on desktop too.
- **0011, "Requests and handles", "One deadline, main's":** while `sends` stands, an `eth_sendTransaction` is protected once main relays an approve on its prompt or answers a recheck of it with `live: true`. From then main answers it only with the core's answer, or as unknown when the core dies, and main's deadline acts only on a prompt opened later that never shows: it asks the core to cancel, then closes that prompt (`expired`) and releases the hold, and answers the page with the core's answer. A Reject while a Ledger waits retires the wait's handle, the panel's hold and the wallet slot, asks the core to cancel, and the page hears 4001 only for the core's `cancelled`. The core's own clocks bound the request, as 0001 has them reply always.
- **0012:**
  - *Transaction building:* while `sends` stands, desktop's column moves to the core: the nonce, the final transaction, the journal and the broadcast. APR-6 is done.
  - D12's pause is the core's, and `world.paused` isn't read.
  - *fc-eip1193 and approval.request*, "Deadlines": an `eth_sendTransaction`'s 120 s outside its prompts counts what comes before the turns, and the time a rule gave back when it turned into a prompt; the turns, the looks and the broadcast have the send's own clocks (0022, "Whose time it is"), and main's watchdog for it is 0001's amendment above.
  - A page's `eth_sendTransaction` from a vault or a Ledger account is answered with the hash; `{ send }`, and a Ledger's `{ device }` for a send, go.
- **0013:** while `sends` stands, the journal's writes are the core's own, and so are the history's rows of intents. The account's lock and the run are the core's. *Payment history*'s "The repoll timers stay main's" becomes the core's sweep, its `dropped` timer included.
- **0016:**
  - *Goals:* "Main never chooses a byte the device signs, but the nonce, which it keeps choosing under the account's lock until 0013 moves the intent journal" becomes: main never chooses a byte the device signs; a send's nonce is the core's, which main's relay takes from `shell.ledger_prepare`. "A faulty core can't make the device sign anything main didn't derive itself from the request it sent or the approval it recorded" holds but for that nonce;
  - *The APDU grammar:* `sign.transaction`'s row signs "the bound transaction (nonce included, which main chose)"; for a send its nonce is the core's, from `shell.ledger_prepare`. *No free field* keeps every byte derived twice, by the core and by main from what main pinned before the request went, or for a page's at the decision main accepted, and its one value main takes from the core, a Ledger x402 payment's nonce, gains a second: a send's transaction nonce, which names no recipient, amount or fee;
  - *`shell.ledger_apdu`:* `send.start`, `send.replace` and a page's `eip1193.request` are parents of `sign.transaction`'s row, each once main has admitted its `shell.ledger_prepare`, and none before;
  - *Deadlines, cancel and unplugging:* main's hang watchdog for a device request gains those three parents, with [Methods](#methods-and-protocol)' times before the lane and after the device;
  - a Ledger's transaction is signed inside the send machine, on the same lane;
  - *The executor:* its `{ send }` goes to `send.start`, and the core names its intent key. "Main chooses the nonce under the executor's lock, has `sign.transaction` sign the prepared transaction …, journals it and broadcasts it" becomes the core's. `safe.executed` and `safe.deployed` stay main's.
- **0022:**
  - *Desktop* is replaced by this design;
  - the methods are served on desktop while `sends` stands, with `row`, `look`, `safe_step`, `executor-send`, `send.withdraw_origin` and the Ledger's step, and `send.start` never sends a held payment again (`INTENT_HELD`);
  - `send.again` and `send.close` are `shell`'s on desktop, and spend a token main presents; only a held Safe execution's `send.again` from its board goes without one.
