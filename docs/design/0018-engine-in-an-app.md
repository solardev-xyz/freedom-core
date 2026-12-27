# 0018: The engine in an app's own process

**Status:** proposed. The first step of moving the iOS app onto this core; the app's side, its order and the user's decisions are in freedom-browser-ios's `docs/freedom-core-migration.md`. **Scope:** `freedom-cored`'s engine (vault, approvals, naming, chain data, stores) running inside a phone app, started and stopped by it. iOS first; Android can follow the same way. **Not here:** what the phone's key store answers, the import of the app's old data, and the C functions Swift calls, which live in freedom-mobile-ffi. Builds on [0001](0001-freedom-cored.md), [0013](0013-profiles.md) (the key store) and [0017](0017-core-confinement.md) (`serve`'s arguments and confinement), and [amends](#amendments) 0001, 0013 and 0017.

**The references:** freedom-core at `720809c` (`main`); freedom-browser-ios at `22f7ab3` (`main`).

## Summary

- **Why:** an iOS app may start no process. So the app can't spawn `freedom-cored` as Electron main does; it links it.
- **The same engine, not a second one.** `freedom-cored` becomes a library with a small program over it. The library's `embed` module runs the function the program runs (`serve::run`), on threads of the app's process, over frames in memory instead of pipes.
- **The same protocol.** The app takes Electron main's place: it sends `core.hello` and the same requests with the same caller context, and answers the core's own requests (`shell.rpc` and so on). `shell.keystore` isn't among them: the engine calls the key store itself ([0019](0019-phone-wallet.md)).
- **What is left out in an app:** hardening, watching the parent, and confinement. Each would change the whole process, which is the app's.
- **What replaces process exit:**
  - Whatever would end `serve` ends the engine alone, and the app is told why. It opens a new engine, which starts locked.
  - A job past its commit point can outlive its engine, where on desktop it dies with the process. It keeps the profile's gate until it is done, so two engines never write one profile.
- **What it costs:** the engine shares its address space with the app's other code. See [Threat model](#threat-model).
- **`host.lifecycle`** tells the core that the app went to the background or came back. The core locks after 5 minutes away, the app's rule today.
- **In steps:** the library comes first ([Steps](#steps)). What the text says of the Swift side holds once it is in.

## Goals and non-goals

**Goals**
- One dispatcher, one vault loop, one set of rules, on desktop and on phones.
- Nothing changes on desktop: the same program, arguments, exit codes and log. Two details of a core on its way out do:
  - a hand-off at work for Bee is answered `cancelled`, or waited for within the 2 s where it has claimed its answer; before, it got no answer;
  - a panic of the start-up recovery ends the core at once with 70, not with 76 once `core.hello`'s time has passed.
- An app survives every end of the engine, and can start it again.

**Non-goals**
- Several engines in one process, for several profiles. The app has one profile.
- Killing a hung engine. A thread can't be killed; [What isn't covered](#what-isnt-covered).
- A second API beside the frames. Swift speaks `fc-protocol`'s JSON, as main does.

## Threat model

0001's holds, with the app's Swift code in main's place: the core trusts it to fill in the caller context, to show the approval UI and to say which key store the engine calls. The core still doesn't defend against that code being compromised.

**What gets weaker than on desktop.** There, the vault's process parses only main's frames and is confined (0017), and the nodes run as processes of their own (0007, 0008). On a phone everything native is one process: the app, the engine, Ant, freedom-ipfs, libradicle, Myotis and Colibri. A memory-safety bug in any of them can read the unlocked seed, and no confinement separates them.

That is no worse than today's app, which keeps the unlocked seed in the same process, as Swift `Data`. It gets better in one way: the seed has one owner that wipes it. No method gives out a key but the exports and a new wallet's phrase, which the screen shows. How the Swift side passes those on without keeping them is that side's design.

**What stands in for the desktop's measures:**

| Desktop | In an iOS app |
|---|---|
| Confinement (0017): files, network, no process | The app's own sandbox: its container, no `exec`. It doesn't separate the engine from the rest of the app |
| `RLIMIT_CORE=0`, the hardened runtime | iOS gives no other app the process's memory and writes no core files |
| Web content in Electron's renderer processes | WebKit's content processes |
| Main's death ends the core (`--parent-pid`, EOF) | One process: both end together |

**Panics.** An app must be built with `panic = "unwind"`, Cargo's default. With `abort`, a panic in the engine would end the app. The panic hook is process-wide, so the engine sets none. What a panic does depends on its thread, and only on an engine that isn't ending already: the first reason to end stands.

| Thread | What a panic does |
|---|---|
| The event loop | ends the engine (`Internal`). The state it held is dropped: the vault is wiped, its jobs that haven't committed are revoked, calls waiting for the app fail, and the writer ends |
| The reader, the writer, the vault and Bee workers, `naming`, `chain`, `dweb`, the hashing pool, the swarm thread, the start-up recovery | reaches the loop as a dead thread, which ends the engine the same way (`Internal`) |
| The mining lane | the swarm engine's own watchdog replaces it |
| The secrets drain, the permission fix | nothing now: the next start does their work again |
| The app's own call | in `frame`, as the writer's; in `log`, no further line; in `ended`, nothing |

## The library

- **`freedom-cored` gets a library target** (`src/lib.rs`, `freedom_cored`), and `src/main.rs` only calls its `main`. Both targets are the same crate, so nothing moves between crates.

  *Weighed:* a crate of its own for the engine. It would move about 85,000 lines and every test path for no difference in what gets linked.
- **Its public interface is `embed` and `main`.** Every other module stays private to the crate.
- **`serve::run(options, host)`** takes who runs it:
  - `Host::Process { parent_pid }`: today's `serve`, unchanged.
  - `Host::App { input, output }`: no hardening, no parent watch, no confinement. It reads and writes what the app gave.

  Everything between them is shared: the gate, the setup, recovery, the stores, every thread and the loop.

### `embed`

```rust
pub trait App: Send + Sync + 'static {
    fn frame(&self, kind: u8, payload: &[u8]); // one frame, in order
    fn log(&self, line: &str);                 // one JSON log line
    fn ended(&self, end: End);                 // the last call
}
pub struct Stores { pub keys: Arc<Keys>, pub copies: Arc<Copies> } // 0019's; Stores::keychain() on iOS
Engine::open(Profile, Stores, Arc<dyn App>) -> Result<Engine, OpenError>
Engine::send(&self, kind: u8, payload: &[u8]) -> Result<(), SendError>
Engine::stop(&self)
Engine::close(self) -> Option<End>
```

- **`Profile`** carries `serve`'s arguments: the identity directory, the lock directory, the Freedom root, and the Bee and Radicle directories, each absolute and normalized (0017, C1). `--user-data-dir` isn't there: it is for the desktop's old receipts and publish history.
  - **The gate is a file in the lock directory, named after the identity directory.** Two that work on the same stores (the Freedom root, a node's directory) with another identity directory or another lock directory are not kept apart. So an app has one place that makes its `Profile`, always the same.
- **`Stores`** is the OS's key store, which the engine calls itself, from its own threads ([0019](0019-phone-wallet.md)). `Stores::none()` is for a program that has none. It refuses every secret that needs one and leaves what the profile says of such items as it is.
- **`open` returns at once.** What `serve` finds out at its start (a gate held elsewhere, unusable storage) comes through `ended`.
- **Frames keep 0001's rules:** the kinds, the 1 MiB limit, fragments, streams and credit. The engine's own reader decodes what `send` queued, so a frame main may not send ends the engine in an app too.
- **`send` waits** once a mebibyte is queued and unread, as a write to a full pipe does. So it is never called on the thread that draws the screen, nor in one of the engine's calls.
- **A call to the app copies and returns.** It never waits for another thread that may be using the engine. While `frame` runs, the engine writes nothing. Where the engine's replies have waited for room for 30 s and the app took none in that time, the engine takes it for a main that stopped reading, and ends once the call returns. A call with nothing waiting behind it isn't timed.

  *Not promised:* an end while a call never returns. A thread can't be killed, and an `ended` beside a running call would free what that call uses.
- **`ended` is the last call to `App`.** It comes once every other one has returned, and none begins after it. A call to the key store can outlast it ([One writer](#one-writer)). So the app frees what its calls use in it, or after it. The profile is another matter: a job past its commit point may still hold the gate ([One writer](#one-writer)).
- **`stop`** is main closing stdin: it returns at once, lets a waiting `send` go, and can be asked for from any thread, in a call too. What was sent before is still read. Dropping the handle does the same.
- **`close`** is `stop` and a wait for `ended`. The engine takes at most 2 s for committed work and 2 s for frames already made. Before that it finishes its start, which waits up to 5 s for a gate held elsewhere, and what was sent. In one of the engine's calls `close` doesn't wait, since the engine waits for that call.
- **The log** goes to the app line by line. A process has one log, so a new engine's replaces the last one's, and a job that outlives its engine logs to the next one's.
- **`core.hello`'s `confinement` is `null`,** which says that nothing was confined.

### How an engine ends

| `End` | `serve`'s exit | What the app does |
|---|---|---|
| `Closed` | 0 | nothing: it asked for it |
| `Protocol` | 76 | a bug in the app: report it, open again |
| `Internal` | 70, or a panic | open again, with 0001's back-off and its limit of three in 60 s |
| `Storage` | 74 | show the error; opening again won't help by itself |
| `LockHeld` | 75 | the 5 s wait has passed already. If the last engine ended while iOS was asking the user, open again once that prompt is gone; otherwise show the error |

The vault, the page grants held in memory and every borrowed key end with the engine, as they end with the process on desktop. A new engine starts locked, and main's [reconciliation rules](0001-freedom-cored.md#reconciliation) apply to requests that got no answer.

## One writer

On desktop the gate lives as long as the process, and the process's end stops every thread. In an app the engine can end while one of its threads is still at work: a KDF, or a commit that passed its 2 s.

- **The gate is shared** (`gate::Held`, an `Arc<Gate>`). Every thread that writes the profile's files holds a share until it has returned and everything it captured is dropped: the vault worker, the Bee worker, the secrets drain, the start-up recovery, the permission fix and the swarm thread. The event loop holds one too.
- **The threads that hold none write no file:** the reader, the writer, the log, `naming`, `chain`, `dweb` and the hashing and mining pools.
- **`flock` belongs to the open file,** not to the process. So a new engine in the same process is kept out as another process is. It waits its 5 s, then ends with `LockHeld`.
- **A prompt of the key store keeps the gate too.** The vault worker waits in iOS's call until the user has answered, and nothing takes the prompt back. The gate stays with it, since that thread may write the secrets file. The engine that ends meanwhile doesn't wait for it, and its late answer opens nothing. The app has no reason to end an engine that runs, so this is for one that failed.
- **A job that hadn't committed is revoked** at the end, however the engine ends, so it writes nothing: the vault worker's, and the Bee worker's, which no lock revokes. On desktop the process's end stopped the latter; here its thread runs on.
- **A Bee hand-off that had claimed its answer** leaves its file when nothing takes the answer. The [sweep](0013-profiles.md#at-each-ant-start) removes it as it removes another run's.

**One engine at a time** in a process: a second `open` is refused at once (`OpenError::Running`). They would share the log and, for one profile, the gate.

## In memory

- `send` copies the payload once, when there is room for it, into a buffer that is wiped when the reader has taken it. What an ended engine never read is wiped at its end. The app wipes its own copy.
- What the engine sends is gathered into one buffer per frame, made at its full size so that growing leaves no copy behind, and wiped once `frame` returns.
- No kernel pipe carries the frames any more, so none holds a secret.

## Suspension

iOS stops the app's threads soon after it leaves the screen, and lets them run on when it comes back.

- **The auto-lock already counts that time.** The vault's clock counts it (#80), and the loop applies what is due before it handles the next event. So no request after the return finds a vault that should have locked.
- **`host.lifecycle`** (new; `shell` only; answered `{}`) says where the app is:
  - `{ "state": "background", "left_at_ms": … }`: it left the screen at that time, in Unix milliseconds. The vault locks 5 minutes after it, and at once if they have passed. Saying it again doesn't move that.
  - `{ "state": "active" }`: it is back. That locks the vault if the time has passed, and ends the deadline.
  - It locks as the idle timer does, with the same `vault.locked` event. `vault.touch` moves only the idle deadline. An unlock that ends while the app is away gets no more time, and after the five minutes it is refused (`vault_locked`).
- **A word that comes late counts from when the app left.** iOS can suspend the app with `background` still on its way, and the engine then takes it only on the return. So the app doesn't have to wait for its answer. It has to:
  - note the time when it leaves, not when it sends, and whether or not its screen shows the wallet as unlocked. With several scenes it leaves when the last one does.
  - send everything through one queue: `background`, then `active`, then what the user asks for after the return. An `active` that comes late only locks early.
  - tell a new engine too. One that is opened while the app is away hears `background` with the same time, right after its `core.hello`.
  - treat a refused or unanswered word as a bug, and end the engine. A new one is locked.
- **What the time is measured by.** Until the word arrives, the wall clock, which someone with the phone unlocked can set. From then on the vault's clock, which nobody can set back.

  *Weighed:* the app waiting for `background`'s answer before it lets iOS suspend it, with the time counted from when the engine took the word. Then a word that didn't get through in the seconds iOS gives has to end the engine, or the time away isn't counted.

  *Weighed too:* the app calling `vault.lock` on its return, as it does today. Every app would have to get that right by itself, and a vault that nobody returns to would stay unlocked for as long as the app runs on in the background.
- **While the app is suspended the seed stays in memory,** as in today's app: nothing runs that could wipe it. It goes when the app returns too late, or when iOS ends the app.

- **The app ends its own reads.** Requests to servers that were under way when it was suspended fail or pass their deadline, and are asked again.
- **The gate is held while the app is suspended.** iOS ends an app that is suspended while it holds a lock on a file in a container it *shares* with other apps. The locks are in the app's own container. It has to be checked on a device before this ships.
- **Desktop never calls it.** Its core runs on behind other windows, and its auto-lock counts the time the computer sleeps.

## iOS builds

- **`fc-service`** was empty on iOS and Android. The engine uses its gate and its confinement types, so it is built for iOS. Its confinement reports `unavailable` there, and `Host::App` never asks for it. No crate is added: the ones it needs were in the app's tree already.
- **The key-store helper** (`freedom-cored keystore`) answers `unavailable` on iOS, where no process runs it. `Engine::open` takes the key store instead (`Stores`), which the engine calls from its own threads ([0019](0019-phone-wallet.md)).
- **Android stays as it is** until an app needs it: nothing here depends on iOS alone.
- **SQLite is compiled from source,** so the engine can't be checked for iOS on a Linux runner, as the logic crates are. A macOS job (`ios-engine`) lints it for a device and runs `scripts/ios-tests.sh`: the unit tests of `freedom-cored`, `fc-service` and `fc-store`, and `tests/embed.rs`, in a simulator.
  - **Left out:** the process tests, which run the program, as no app does; and six unit tests that call `mkfifo`, which a simulator doesn't have. Both run on macOS.
  - **A simulator's programs run on the Mac's own files and kernel.** Suspension, file protection and iOS's own kernel need a device, and so does linking a whole app, which is freedom-mobile-ffi's to build.
  - **Run once by hand,** the process tests in a simulator pass but for those that need `mkfifo`, confinement, or the Mac's keychain helper.

## Tests

- **`tests/embed.rs`,** the real engine on the test's own threads:
  - import a wallet, close, open again: locked, and the same wallet after unlock;
  - the engine and the program take turns on one profile, with a wallet the engine made, and each is refused while the other holds it;
  - a committed job held past its engine's end: the next engine and the program are refused, and then find what it wrote;
  - a panic of the loop with a job at work: nothing is written, every thread lets go of the app, and the next engine works;
  - a thread that doesn't start, and a panic in the app's `frame`: the engine ends, and none of its threads keeps the app;
  - each frame that breaks the protocol ends the engine and nothing else;
  - closing while a password is being checked, at several points: the next engine waits for the gate and works;
  - closed in each of its own calls, and opened again in `ended`; a `send` stuck on a full queue let go by `stop`;
  - one engine per process, however often another is tried; dropped, closed and shut down; the app's limits and files left alone; no secret in the log; requests from four threads; a reply in fragments, and the credit for the next.
- **Unit tests** of the frames in memory: any split of the output gives whole frames, a frame is never moved while it grows, `send` waits and is let go, nothing unread stays; and of the calls: `ended` waits for the others and is the last.
- **Everything else unchanged:** the process tests still run the program over pipes.

## Amendments

- **0001, Non-goals:** "Mobile bindings" no longer holds; see here.
- **0001, [Crates](0001-freedom-cored.md#crates):** `freedom-cored` is a library and a program.
- **0001, [Lifetime lock](0001-freedom-cored.md#lifetime-lock):** the gate is held until the last thread that writes has ended, which on desktop is the process's end as before.
- **0001, [Process model](0001-freedom-cored.md#process-model)** and **0017:** hardening, the parent watch and confinement are the program's. An app has none of them.
- **0013, [Where SQLite lives](0013-profiles.md#where-sqlite-lives):** the SQLite glue is in the library a phone app links, so every SQLite user in that app must take one version. The mobile compile check leaves the engine out by name.

## Steps

1. **ENG-1:** the library and `embed`, with the shared gate.
2. **ENG-2:** iOS builds and the macOS job.
3. **ENG-3:** `host.lifecycle`.

## What isn't covered

- **A hang.** On desktop main kills a core that doesn't answer. Here the engine's own deadlines are all there is, and a thread stuck past its commit point keeps the gate until the app is restarted.
- **Memory exhaustion.** An allocation that fails, or iOS ending the app for its memory, ends both.
- **Other native code in the process** ([Threat model](#threat-model)).
