# 0023: The phone as a desktop's signer

**Status:** proposed. It is part of moving the iOS app onto this core, and stands on [0018](0018-engine-in-an-app.md) (the engine in an app), [0019](0019-phone-wallet.md) (the phone's wallet) and [0022](0022-sending-payments.md) (payments).

A desktop can use a wallet that is on a phone: it shows a code, the user scans it, and the phone signs or pays ([0012](0012-approvals.md#phone-jobs) is the desktop's end). This design is the phone's end. The two talk over openlv, a connection that the app keeps in a web view. The app passes on what comes over it. The core decides what may be signed, by which wallet, and asks the user each time.

## The methods

All three are an app's only, for its own interface (`chrome` or `shell`).

| Method | What it does |
|---|---|
| `remote.open {}` → `{ session }` | The user scanned a code. A session before this one ends |
| `remote.request { session, request }` | One request of the desktop. `request` and the answer are `eip1193.request`'s: `{ method, params, world }`, then `{ result }` or `{ error }` |
| `remote.close { session }` → `{}` | The connection is gone, or the user ended it |

- **The desktop may ask for** `eth_chainId`, `net_version`, `eth_accounts`, `eth_requestAccounts`, `wallet_switchEthereumChain`, `personal_sign`, `eth_signTypedData_v4` and `eth_sendTransaction`. Anything else is `4200`. It has nodes of its own, so the phone reads nothing for it. `wallet_addEthereumChain` says why: networks are added on the phone, by the user.
- **A session that has ended** answers `4900`, like one that never was.

## What holds for a session

- **Nothing of it is stored.** It lives in the engine's memory, and there is one at a time. It has no entry among the sites, so there is nothing to revoke later.
- **The user is asked for every signature and every payment.** No rule answers for a session, whatever the files hold, and "Always allow" isn't offered.
- **One question at a time.** While one is open, or a payment is on its way, another is `-32002`.
- **The wallet is the one the request names:** `personal_sign`'s second parameter, `eth_signTypedData_v4`'s first, a payment's `from`. It may be any wallet the phone shows, not only the active one, and the prompt says which. A payment without a `from` is the connected wallet's. If the phone has no such wallet, or hides it, the request is refused before any prompt.
- **`eth_requestAccounts`** asks which wallet to show the desktop. The session remembers its address until it ends. Signing doesn't need it: a desktop opens a new session for each job.
- **The network is the session's own.** It starts as the one selected in the app. `wallet_switchEthereumChain` moves the session alone and asks nothing, since the prompt of a payment names its network. The app's own selection stays.
- **Typed data comes with its network.** The desktop switches before a payment only. So until it has, typed data is shown under the network its own domain names, and the warning that the two differ would say nothing. After a switch it is the session's, and the warning holds.
- **A payment for another network than the session's is refused.** That is `send-network` in [0012](0012-approvals.md#deviations), and holds for pages too.

## One approval, one request

A session's request runs through the page dispatcher. Its document is `{ origin: "openlv://remote", top_origin: "openlv://remote", frame: 0, navigation: <session> }`, and the core makes it itself. So each approval is bound as a page's is: to the session, to that answer's handle, to the wallet shown, to the network and to the content. `eip1193.request` refuses a page that says it is `openlv://remote`.

- **The prompts** are the pages' (`eth.connect`, `eth.sign`, `eth.send`), with that document. The app shows them as the paired desktop's. Which site asked the desktop isn't known here: openlv doesn't say.
- **Before a payment is signed,** the app is asked about the session as it is about a page (`approval.recheck`). It answers `live: false` once the connection is gone.
- **When a session ends,** its open question is withdrawn and its request is `cancelled`, with nothing signed. A payment that is handed over already goes on, and its outcome is in the history. The desktop treats a lost answer as unknown (0012), so it doesn't pay twice.
- **In the history** and the list of held payments, its payments have the origin `openlv://remote`, so the app can say that a desktop asked for them.

## What changes for the user

- **Signing with a wallet that isn't the active one** worked only after switching wallets first. The app refused it *after* the user had agreed.
- **A network switch asked by the desktop** opened a prompt and moved the whole app to that network. Now it does neither.

## Who is trusted with what

| Who | What they can do |
|---|---|
| Whoever made the code | Ask. They learn an address only if the user connects, and get a signature only if the user agrees to that one. Of an address they know already, they learn whether this phone has it |
| The relay between the two | Nothing more than openlv lets it. The core doesn't rely on it: it shows what it signs |
| The app's openlv page | Change a request on its way in. The prompt then shows the changed one |

## Tests

With the real engine: each method, each refusal, two sessions in a row, an answer that comes after its session ended, a wallet deleted while a question is open, a stored rule under `openlv://remote` that must not answer, and a payment through to the history.
