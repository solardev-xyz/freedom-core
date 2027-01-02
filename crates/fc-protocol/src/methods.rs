//! The method table (design 0001, "Messages"; #101): every method
//! `freedom-cored` serves, with the callers it accepts, whether it writes
//! the user's identity data, and the deadline the core applies to it.
//!
//! The core checks a request against this table once, before it dispatches
//! anything: a method the table doesn't list is unknown, and a caller the
//! table doesn't list for it is refused with `forbidden`. A new method is
//! therefore unreachable until it has a row, and its callers are explicit:
//! nothing is allowed by default.
//!
//! [`schema_json`] renders the table as `protocol/schema.json`, which is
//! committed; a test fails when the two differ, and freedom-browser checks
//! its proxy table against the file.

use crate::message::CallerKind;

/// Which callers a method accepts (design 0001, "Caller context").
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Callers {
    /// Main itself only (`shell`): the handshake, shutdown and
    /// reconciliation, never a renderer channel.
    Shell,
    /// The browser UI (`chrome`) and main itself (`shell`).
    ChromeOrShell,
    /// The browser UI only (`chrome`): a call behind a prompt main shows
    /// the user first, which main's own work (`shell`) never has (design
    /// 0013, API: quick unlock's calls after main's Touch ID prompt).
    Chrome,
    /// A page (`page`, with its `PageContext`) as well: the rows 0011 left
    /// for 0012 (design 0012, "PageContext"). The method checks what each
    /// caller may do (a page kind's token presented only under `page`, a
    /// wallet kind's never).
    PageChromeOrShell,
    /// A page only, for its own key (design 0012, API: `approval.check`,
    /// `approval.touch`, `approval.radicle_write`, `approval.remember`).
    Page,
    /// A page, for its own key, and main itself (design 0012, API:
    /// `approval.grant`, main's for a Swarm manifest's projection).
    PageOrShell,
}

impl Callers {
    pub fn allow(self, caller: CallerKind) -> bool {
        match (self, caller) {
            (Callers::PageChromeOrShell, _) => true,
            (Callers::Page, caller) => caller == CallerKind::Page,
            (Callers::PageOrShell, caller) => caller != CallerKind::Chrome,
            (_, CallerKind::Page) => false,
            (Callers::Shell, CallerKind::Shell) => true,
            (Callers::Shell, CallerKind::Chrome) => false,
            (Callers::ChromeOrShell, CallerKind::Chrome | CallerKind::Shell) => true,
            (Callers::Chrome, caller) => caller == CallerKind::Chrome,
        }
    }

    fn names(self) -> &'static [&'static str] {
        match self {
            Callers::Shell => &["shell"],
            Callers::ChromeOrShell => &["chrome", "shell"],
            Callers::Chrome => &["chrome"],
            Callers::PageChromeOrShell => &["page", "chrome", "shell"],
            Callers::Page => &["page"],
            Callers::PageOrShell => &["page", "shell"],
        }
    }
}

/// Who runs the core (design 0018).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Host {
    /// `freedom-cored serve`, for desktop's main.
    Process,
    /// An app, in its own process.
    App,
}

/// Where a method is served. In an app the vault has methods of its own
/// (design 0019, "A phone's vault methods"), for nobody there has its
/// password.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Served {
    Everywhere,
    Only(Host),
    /// On no host but as [`UnderSends`] says: a desktop core's under design
    /// 0025's switch alone.
    Nowhere,
}

impl Served {
    pub fn on(self, host: Host) -> bool {
        match self {
            Served::Everywhere => true,
            Served::Only(only) => only == host,
            Served::Nowhere => false,
        }
    }
}

/// What design 0025's switch changes of a row on desktop ("The switch"):
/// main's hello declares `sends`, the core echoes it, and from then the core
/// sends every payment desktop sends for the user. In an app, and on desktop
/// without the echo, no row changes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UnderSends {
    /// Nothing.
    Same,
    /// Served on desktop too, to these callers: 0022's `send.*`, the acting
    /// ones main's alone.
    Served(Callers),
    /// Not served on desktop any more, as in an app: what the core now does
    /// itself (the journal's writes, a transaction's signature, the
    /// history's writes).
    Withdrawn,
}

/// The deadline the core applies to a method (design 0001, "Deadlines,
/// cancellation and commit").
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Deadline {
    /// Answered at once, on the loop or its thread: no deadline.
    Immediate,
    /// The vault queue's: 30 s from admission, queue time included, or an
    /// app's 5 minutes ([`vault_ms`]).
    Vault,
    /// A request that may wait on the OS key store's prompt, off the vault
    /// queue (design 0013, "The helper": the requests' own deadlines, T5):
    /// 70 s, so main's 60 s for the helper, its spawn and the relay fit
    /// inside. `nodes.bee_handoff` and `nodes.bee_handoff_done` (PRF-7g),
    /// and `nodes.adopt_bee_password` (PRF-7h).
    KeyStore,
    /// A naming or chain session's: 120 s, or the caller's shorter
    /// `deadline_ms` where the method takes one (designs 0004 and 0005).
    Session,
    /// A verified fetch's, to its head: 360 s, or main's `deadline_ms`
    /// (design 0009, Bounds: time to the head). After the head there is
    /// none.
    Head,
    /// A page's EIP-1193 request (design 0012, "fc-eip1193 and
    /// approval.request"; `fc_eip1193::Budget`): no overall deadline while
    /// one of its own `approval.request`s is open, a session's 120 s in all
    /// outside them, and each I/O step its own deadline within that. Main's
    /// hang watchdog skips the request while main answers one of its
    /// prompts.
    Steps,
    /// A Swarm request's (design 0015, "Methods main calls"; SWM-4, D5):
    /// 300 s, or the caller's shorter `deadline_ms` (a page's own timer,
    /// 60 s or 300 s by today's list).
    Swarm,
    /// No total deadline, only idle bounds (design 0015, D5 and D13): a
    /// picked file may be large, so `swarm.publish` and `swarm.body` end
    /// only when a stream or an ask makes no progress for 60 s. Unlike
    /// [`Deadline::Immediate`], the request may run for as long as it
    /// progresses, so `schema.json` writes it apart from `null`
    /// ([`Deadline::schema_value`]).
    Idle,
    /// A request that may drive a Ledger (design 0016, API: "Deadlines";
    /// "Deadlines, cancel and unplugging"): `sign.*`, `ledger.*`,
    /// `x402.settle`, `safe.sign_owner` and `safe.message_sign`. No overall
    /// deadline: each APDU has its own on the exchange, [`DEVICE_APDU_MS`],
    /// or [`DEVICE_CONFIRM_MS`] for the one the user confirms
    /// ([`device_apdu_ms`]), sent as its `shell.ledger_apdu`'s
    /// `deadline_ms`, and the lane its own bounds: no request waits in its
    /// queue past 5 minutes.
    ///
    /// Main picks its hang watchdog from the class and the request's
    /// params. A request it can see will use the device (a `sign.*` whose
    /// `key.kind` is `"ledger"`, every `ledger.*`, `x402.settle`'s Ledger
    /// form, a Ledger owner's `safe.sign_owner` or `safe.message_sign`)
    /// gets 5 minutes and 15 s until a `shell.ledger_apdu` first names it in
    /// `for` (the lane's longest wait in the queue, plus 0001's 15 s
    /// margin), then each APDU's `deadline_ms` plus the margin, reset by
    /// each APDU and each answer, and none once the request ends. Every
    /// other request of the class, a vault key's `sign.*` included, keeps
    /// the immediate 15 s, but for `safe.sign_owner` and
    /// `safe.message_sign`, whose chain reads come first: 135 s for vault
    /// owners, and 7 minutes and 15 s before a Ledger owner's first
    /// `shell.ledger_apdu`. `schema.json` writes it `"device"`, apart from
    /// `null`.
    Device,
    /// A payment an app's engine sends (design 0022): 4 minutes. Its turns
    /// take 2 at most, what comes before its signature half a one, and its
    /// broadcast one. On desktop (design 0025) a vault account's is the
    /// same; a Ledger account's `send.start` and `send.replace` have the
    /// device's times besides, the lane's (at most 5 minutes in its queue
    /// and 5 at the APDU the user confirms, as [`Deadline::Device`]), and
    /// main's hang watchdog follows 0025's rule for them ("Methods and
    /// protocol"): held by a prompt, renewed by the core's progress, the
    /// one `shell.ledger_prepare` and each `shell.ledger_apdu` among it.
    Send,
}

/// The deadline on one APDU's exchange under [`Deadline::Device`] that the
/// user doesn't confirm: hw-transport's own `unresponsiveTimeout`, 15 s
/// (design 0016, deviation `device-deadlines`). Past it, the operation
/// ends `LEDGER_UNRESPONSIVE`.
pub const DEVICE_APDU_MS: u64 = 15_000;

/// The deadline on the one APDU's exchange the user confirms on the
/// device: 5 minutes, as a phone job's (design 0016, deviation
/// `device-deadlines`). Past it, the operation ends `LEDGER_TIMEOUT`.
pub const DEVICE_CONFIRM_MS: u64 = 300_000;

/// An APDU's deadline under [`Deadline::Device`], in milliseconds: the
/// user's 5 minutes when it waits for them to `confirm`, else 15 s. Main
/// enforces it on the exchange; the core's own timer is 1 s longer.
pub const fn device_apdu_ms(confirm: bool) -> u64 {
    if confirm {
        DEVICE_CONFIRM_MS
    } else {
        DEVICE_APDU_MS
    }
}

/// The vault queue's deadline ([`Deadline::Vault`]) in a core that `host`
/// runs, in milliseconds. In an app the system itself asks for a face or a
/// passcode while a job runs, and the passcode may have to be looked up
/// (design 0019, "Prompts and deadlines"). One number for every job of a
/// host, so they run out in the order they came.
pub const fn vault_ms(host: Host) -> u64 {
    match host {
        Host::Process => 30_000,
        Host::App => 300_000,
    }
}

impl Deadline {
    /// The default total deadline on desktop ([`vault_ms`] has an app's),
    /// in milliseconds; `None` when answered
    /// at once, when only idle bounds end the request ([`Deadline::Idle`]),
    /// or when each APDU has its own ([`Deadline::Device`]).
    pub fn default_ms(self) -> Option<u64> {
        match self {
            Deadline::Immediate | Deadline::Idle | Deadline::Device => None,
            Deadline::Vault => Some(vault_ms(Host::Process)),
            Deadline::KeyStore => Some(70_000),
            Deadline::Session => Some(120_000),
            Deadline::Head => Some(360_000),
            Deadline::Steps => Some(120_000),
            Deadline::Swarm => Some(300_000),
            Deadline::Send => Some(240_000),
        }
    }

    /// Its `deadline_ms` in `schema.json`: the default in milliseconds,
    /// `null` when answered at once, `"idle"` when only idle bounds end the
    /// request, and `"device"` when it may drive a Ledger, so main's table
    /// tells each from an immediate method, whose hang watchdog is a short
    /// total one.
    pub fn schema_value(self) -> String {
        match (self, self.default_ms()) {
            (Deadline::Idle, _) => "\"idle\"".to_owned(),
            (Deadline::Device, _) => "\"device\"".to_owned(),
            (_, Some(ms)) => ms.to_string(),
            (_, None) => "null".to_owned(),
        }
    }
}

/// One row of the table.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Method {
    pub name: &'static str,
    pub callers: Callers,
    /// Whether it writes the user's identity data (the vault file, node
    /// identities): design 0001's mutations, serialized and reconcilable.
    pub mutates: bool,
    pub deadline: Deadline,
    pub served: Served,
    /// The protocol version from which the core serves it: 1, or
    /// [`crate::PROTOCOL_VERSION_STREAMS`] for the methods whose bodies are
    /// streams (design 0009). On an older connection it is unknown; the
    /// core now speaks only protocol 2, so it serves every row.
    pub since: u32,
    /// Whether an app's engine serves it before it has all that the app
    /// before it kept (design 0021, "What has been taken"). The stores aren't
    /// loaded until then, so what reads or writes one isn't early.
    pub early: bool,
    /// What design 0025's `sends` changes of it on desktop.
    pub sends: UnderSends,
}

const fn row(name: &'static str, callers: Callers, mutates: bool, deadline: Deadline) -> Method {
    Method {
        name,
        callers,
        mutates,
        deadline,
        served: Served::Everywhere,
        since: crate::PROTOCOL_VERSION,
        early: false,
        sends: UnderSends::Same,
    }
}

impl Method {
    const fn early(self) -> Method {
        Method {
            early: true,
            ..self
        }
    }

    const fn only(self, host: Host) -> Method {
        Method {
            served: Served::Only(host),
            ..self
        }
    }

    /// Served on desktop too once `sends` is taken, to `callers`.
    const fn under_sends(self, callers: Callers) -> Method {
        Method {
            sends: UnderSends::Served(callers),
            ..self
        }
    }

    /// Served only on desktop once `sends` is taken, to `callers`: neither
    /// in an app nor on desktop without it.
    const fn only_under_sends(self, callers: Callers) -> Method {
        Method {
            served: Served::Nowhere,
            sends: UnderSends::Served(callers),
            ..self
        }
    }

    /// Not served on desktop once `sends` is taken.
    const fn withdrawn_by_sends(self) -> Method {
        Method {
            sends: UnderSends::Withdrawn,
            ..self
        }
    }

    /// The callers a core that `host` runs serves it to, if it serves it:
    /// `sends` is whether main's hello took design 0025's switch, which only
    /// a desktop core takes.
    pub fn callers_on(&self, host: Host, sends: bool) -> Option<Callers> {
        match (host, sends, self.sends) {
            (Host::Process, true, UnderSends::Served(callers)) => Some(callers),
            (Host::Process, true, UnderSends::Withdrawn) => None,
            _ => self.served.on(host).then_some(self.callers),
        }
    }
}

/// A row served from protocol 2 on.
const fn row_v2(name: &'static str, callers: Callers, mutates: bool, deadline: Deadline) -> Method {
    Method {
        since: crate::PROTOCOL_VERSION_STREAMS,
        ..row(name, callers, mutates, deadline)
    }
}

use Callers::{
    Chrome as CHROME, ChromeOrShell as CS, Page as PAGE, PageChromeOrShell as PCS,
    PageOrShell as PS, Shell as SHELL,
};
use Deadline::{
    Device as DEVICE, Head as HEAD, Idle as IDLE, Immediate as NOW, KeyStore as KEYSTORE,
    Send as SEND, Session as SESSION, Steps as STEPS, Swarm as SWARM, Vault as VAULT,
};
use Host::{App as APP, Process as PROCESS};

/// Every method, in `core.hello`'s capability order, then the `chain.*`
/// methods. A row that only one host serves says so.
pub const METHODS: &[Method] = &[
    row("core.hello", SHELL, false, NOW).early(),
    row("core.shutdown", SHELL, false, NOW).early(),
    // Design 0018, "Suspension": the app went to the background, or is back.
    row("host.lifecycle", SHELL, false, NOW).early(),
    row("vault.status", CS, false, NOW).early(),
    row("vault.lock", CS, false, NOW).early(),
    row("vault.touch", CS, false, NOW).early(),
    // Design 0019: what became of a request whose answer never came.
    row("vault.refresh", CS, false, VAULT).only(APP).early(),
    // Design 0019, "A vault whose key is gone".
    row("vault.recover", CS, true, VAULT).only(APP).early(),
    row("vault.discard", CS, true, VAULT).only(APP).early(),
    row("vault.unlock", CS, false, VAULT).only(PROCESS),
    row("vault.verify_password", CS, false, VAULT).only(PROCESS),
    row("vault.change_password", CS, true, VAULT).only(PROCESS),
    row("vault.delete", CS, true, VAULT).only(PROCESS),
    row("vault.export_mnemonic", CS, false, VAULT).only(PROCESS),
    row("vault.export_private_key", CS, false, VAULT).only(PROCESS),
    // Each host has its own form of these two (design 0019).
    row("vault.create", CS, true, VAULT).early(),
    row("vault.import", CS, true, VAULT).early(),
    row("vault.reconcile", SHELL, false, VAULT).only(PROCESS),
    // Design 0013, "The re-wrap" and API: the vault password in the core's
    // key store. Enroll is main's own (`shell`), with the password it
    // unsealed; the rest are the chrome's alone, after main's Touch ID
    // prompt, which main's own work never has. The secrets file isn't the
    // vault, and nothing reconciles them: not 0001's mutations.
    row("quick_unlock.enroll", SHELL, false, VAULT).only(PROCESS),
    row("quick_unlock.unlock", CHROME, false, VAULT).early(),
    row("quick_unlock.export_mnemonic", CHROME, false, VAULT).early(),
    row("quick_unlock.export_private_key", CHROME, false, VAULT).early(),
    row("quick_unlock.status", CHROME, false, NOW).early(),
    row("quick_unlock.disable", CHROME, false, VAULT).only(PROCESS),
    // Design 0019, "Deleting a wallet": the system asks the user.
    row("quick_unlock.delete", CHROME, true, VAULT)
        .only(APP)
        .early(),
    // Design 0019, "The backup copy": on the vault's worker, for a list has
    // to come after a copy that is being made.
    row("wallet_copy.list", CS, false, VAULT).only(APP).early(),
    row("wallet_copy.make", CS, true, VAULT).only(APP).early(),
    row("wallet_copy.delete", CS, true, VAULT).only(APP).early(),
    row("old_wallet.list", CS, false, VAULT).only(APP).early(),
    row("old_wallet.delete", CS, true, VAULT).only(APP).early(),
    // Design 0021, "What has been taken".
    row("old_app.status", CHROME, false, VAULT)
        .only(APP)
        .early(),
    row("old_app.take", CHROME, true, VAULT).only(APP).early(),
    row("old_app.finish", CHROME, false, VAULT)
        .only(APP)
        .early(),
    // Design 0013, "RPC API keys" (PRF-5h): the keys reach only main; the
    // chrome sees presence, and sets or removes a key.
    row("secrets.rpc_api_keys", SHELL, false, VAULT).early(),
    row("secrets.rpc_api_key_status", CS, false, VAULT).early(),
    row("secrets.set_rpc_api_key", CS, true, VAULT).early(),
    row("secrets.remove_rpc_api_key", CS, true, VAULT).early(),
    // Design 0013, "Callers of the store methods" (PRF-5c-1): a write the
    // chrome causes today with no check in main between is the chrome's
    // too; one that follows main's own check (a device read, the phone's
    // proof, a Safe's predicted address, a verified deployment) is main's.
    row("accounts.list", CS, false, VAULT),
    row("accounts.meta", CS, false, VAULT),
    row("accounts.active", CS, false, VAULT),
    row("accounts.add_mnemonic", CS, true, VAULT),
    // freedom-browser #1095: an account at a path the user chose.
    row("accounts.preview_path", CS, false, VAULT),
    row("accounts.add_at_path", CS, true, VAULT),
    // freedom-browser #1037: an account list file, which main reads.
    row("accounts.preview_import", SHELL, false, VAULT),
    row("accounts.import", SHELL, true, VAULT),
    row("accounts.add_ledger", SHELL, true, VAULT),
    row("accounts.add_remote", SHELL, true, VAULT),
    row("accounts.record_address_check", SHELL, true, VAULT),
    row("accounts.add_safe", SHELL, true, VAULT),
    row("accounts.mark_safe_deployed", SHELL, true, VAULT),
    row("accounts.set_active", CS, true, VAULT),
    row("accounts.rename", CS, true, VAULT),
    // Design 0021: a phone hides an account, whose index is then never
    // another's, and has its list in the user's order.
    row("accounts.set_hidden", CS, true, VAULT).only(APP),
    row("accounts.reorder", CS, true, VAULT).only(APP),
    row("accounts.remove", CS, true, VAULT).only(PROCESS),
    // freedom-browser #1566: which account the core signs as, read only,
    // so main asks rather than reads vault-meta.json itself.
    row("accounts.resolve", CS, false, VAULT),
    row("nodes.write_identity", CS, true, VAULT).only(PROCESS),
    row("nodes.op_status", SHELL, false, VAULT).only(PROCESS),
    // Design 0008, "The sealed release": the Radicle node key, sealed to the
    // Radicle service. Main's own: no renderer channel reaches it.
    row("nodes.seal_radicle_key", SHELL, false, NOW).only(PROCESS),
    // Design 0013, 5.4c (PRF-7g): Bee's keystore password handed to antd
    // as a one-use file, and that file removed. Main's own, off the vault
    // queue, under the key-store class. Neither writes 0001's identity
    // data: the secrets file isn't the vault, and nothing reconciles them.
    row("nodes.bee_handoff", SHELL, false, KEYSTORE).only(PROCESS),
    row("nodes.bee_handoff_done", SHELL, false, KEYSTORE).only(PROCESS),
    // PRF-7h: #946's sealed password, or config.yaml's line, adopted into
    // the secrets file. Main's own, as the hand-off.
    row("nodes.adopt_bee_password", SHELL, false, KEYSTORE).only(PROCESS),
    // Design 0020: what the nodes in an app's own process should be.
    row("nodes.identities", CS, false, VAULT).only(APP).early(),
    // Design 0021, "The nodes until then": the user's own answer.
    row("nodes.use_wallet", CHROME, false, VAULT)
        .only(APP)
        .early(),
    row("keys.generate_mnemonic", CS, false, NOW).early(),
    row("keys.validate_mnemonic", CS, false, NOW).early(),
    // freedom-browser #1107: the address an import would give.
    row("keys.preview_import", CS, false, NOW).early(),
    row("keys.addresses", CS, false, NOW).early(),
    row("keys.radicle_did", CS, false, NOW).early(),
    // Design 0012: a page signs as `page`, with its `PageContext`, and an
    // authorization is checked when one is present (APR-3). A `sign.*`
    // request may drive a Ledger (design 0016, LDG-2): the `device` class.
    // `swarm.sign_soc` has no row from SWM-9 (design 0002's amendment): the
    // core signs SOCs only inside its own Swarm machine (design 0015).
    // Design 0025, "The switch": once desktop's core sends the payments,
    // nothing else there signs a transaction either (Q37).
    row("sign.transaction", PCS, false, DEVICE)
        .only(PROCESS)
        .withdrawn_by_sends(),
    // Design 0022: an app's engine sends a payment itself, so nothing else
    // there signs one, or writes the journal or the history of them. Design
    // 0025: desktop's core too, once main's hello took `sends`, where what
    // acts is main's own (the user's token is main's to ask for), a
    // payment that never left given up with its `intent-discard` (Q32).
    row("send.start", SHELL, false, SEND)
        .only(APP)
        .under_sends(SHELL),
    row("send.again", CS, false, SEND)
        .only(APP)
        .under_sends(SHELL),
    row("send.replace", SHELL, false, SEND)
        .only(APP)
        .under_sends(SHELL),
    row("send.discard", CS, false, SEND)
        .only(APP)
        .under_sends(SHELL),
    row("send.close", CS, false, SEND)
        .only(APP)
        .under_sends(SHELL),
    row("send.fees", CS, false, SESSION)
        .only(APP)
        .under_sends(CS),
    row("send.list", CS, false, NOW).only(APP).under_sends(CS),
    // Design 0025, "A Safe's executor" (DSK-5b): a site's SafeTx taken back
    // from its site, main's alone, answered at once, and desktop's only.
    row("send.withdraw_origin", SHELL, false, NOW).only_under_sends(SHELL),
    row("sign.message", PCS, false, DEVICE),
    row("sign.typed_data", PCS, false, DEVICE),
    // Design 0016, "Accounts" (LDG-2's L3): a Ledger's discovery, with its
    // check of the records no device has matched, and adding an account
    // with the address the device shows. Each drives the device lane, and
    // each may write `vault-meta.json` once `vault_meta` is moved.
    row("ledger.accounts", CS, true, DEVICE),
    row("ledger.add", CS, true, DEVICE),
    row("typed_data.hash", CS, false, NOW),
    row("naming.configure", CS, false, NOW).early(),
    row("naming.availability", CS, false, NOW).early(),
    row("naming.resolve_content", CS, false, SESSION).early(),
    row("naming.resolve_address", CS, false, SESSION).early(),
    row("naming.resolve_reverse", CS, false, SESSION).early(),
    row("naming.resolve_tezos", CS, false, SESSION).early(),
    row("naming.invalidate_content", CS, false, NOW).early(),
    row("naming.invalidate_tezos", CS, false, NOW).early(),
    // Design 0012, API: approval tokens and Safe approvals (APR-3). From
    // APR-7 a page mints no token: the core mints the page kinds itself, on
    // an approve answer to its own `approval.request`.
    row("approval.issue", CS, false, NOW),
    row("approval.discard", PCS, false, NOW),
    row("approval.spend", PCS, false, NOW),
    row("approval.end", PCS, false, NOW),
    // Design 0012, API: the grant stores (APR-3b). Reads from APR-3; each
    // file's writes from its move step (`grant_moved`), `not_moved` before.
    row("approval.check", PAGE, false, NOW),
    row("approval.grant", PS, false, NOW),
    row("approval.revoke", PCS, false, NOW),
    row("approval.touch", PAGE, false, NOW),
    // Design 0012, "A page's Radicle write" (#372): R-6 counted in the core,
    // for a page's own key; no other caller reaches it.
    row("approval.radicle_write", PAGE, false, NOW),
    row("approval.grants", CS, false, NOW),
    row("approval.forget_account", SHELL, false, NOW),
    // Design 0012, "A device send's rule" (#373): a page presents its own
    // receipt; no other caller reaches it.
    row("approval.remember", PAGE, false, NOW),
    // Design 0012, "Phone jobs" (PHN-1): a job from a checked
    // authorization, as `sign.*` checks it; its answer read on the job's
    // chain before the reply.
    row("phone.job", PCS, false, NOW),
    row("phone.sent", PCS, false, NOW),
    row("phone.result", PCS, false, SESSION),
    // Design 0012, "x402" (X402-1): main's own, as its x402 interception
    // is; no renderer channel reaches them. A settle may sign on a Ledger
    // (design 0016, LDG-2): the `device` class.
    row("x402.authorize", SHELL, false, NOW),
    row("x402.settle", SHELL, false, DEVICE),
    // Core #392: a cap's narrowing, from the activity pane (or main); a
    // page names no cap of its own (Q11 keys a cap on the seller).
    row("x402.update", CS, false, NOW),
    // Design 0013, "Pending Safe transactions" (PRF-5f): no channel
    // returns or writes the file; the chrome gets main's projections.
    // Reads from the start; writes once `safe_pending` is in
    // `store_moved`, `not_moved` before.
    row("safe_pending.get", SHELL, false, NOW),
    row("safe_pending.set", SHELL, false, NOW),
    row("safe_pending.clear", SHELL, false, NOW),
    row("safe_pending.list", SHELL, false, NOW),
    // Design 0016, API (SAFE-2's S2): a Safe's record made in the core,
    // which writes it on the vault queue as `accounts.add_safe`; its
    // status, deployment and deployed mark, which read the chain under the
    // chain machine's bound, the `session` class (#520), and may write the
    // record's verified mark; the pending board's views. `deployed` is
    // main's alone, after its receipt.
    row("safe.create", CS, true, VAULT),
    row("safe.status", CS, true, SESSION),
    row("safe.deploy", CS, true, SESSION),
    row("safe.deployed", SHELL, true, SESSION),
    row("safe.pending", CS, false, NOW),
    row("safe.discard", CS, false, NOW),
    // Design 0016, API (SAFE-2's S3): a Safe transaction built in the core
    // and proposed with the `safe-send` token that confirmed it whole (D6),
    // a site's or the wallet's. Each reads the Safe's setup and nonce
    // through the chain machine first, the `session` class (#520);
    // `propose` writes `safe-pending.json`, not the identity files.
    row("safe.prepare", PCS, false, SESSION),
    row("safe.propose", PCS, false, SESSION),
    // Design 0016, API (SAFE-2's S4): the pending SafeTx executed.
    // `execute` reads the setup and nonce through the chain machine first,
    // the `session` class (#520), and answers the executor's prepared send
    // with its `executor-send` token, or marks the entry superseded;
    // `executed`, main's alone after its broadcast, clears the entry and
    // reads no chain. Neither writes the identity files.
    row("safe.execute", CS, false, SESSION),
    row("safe.executed", SHELL, false, NOW),
    // Design 0016, API (SAFE-2's S5): a page's Safe message. `start` is the
    // page's request, after main's approve or the site's rule, and reads the
    // setup and nonce first, the `session` class (#520); the board's calls
    // are the chrome's, and main's own, which drives the approvals
    // document's board and completes or cancels the page's session (the
    // reference's `safe-boards.js` and `page-devices.js`). `sign` reads the
    // chain before each owner's signature and may drive a Ledger owner
    // (S6): the `device` class. The sessions are in memory: nothing writes
    // the identity files.
    row("safe.message_start", PAGE, false, SESSION),
    row("safe.message_sign", CS, false, DEVICE),
    row("safe.message_state", CS, false, NOW),
    row("safe.message_cancel", CS, false, NOW),
    row("safe.message_complete", CS, false, NOW),
    // Design 0016, API (SAFE-2's S6): owners who sign a pending SafeTx after
    // its proposal, the chrome's board and main's: the vault owners' sweep,
    // or one owner, a Ledger's on the device lane. It reads the chain before
    // each owner's signature and may drive a Ledger: the `device` class.
    // It writes `safe-pending.json`, not the identity files.
    row("safe.sign_owner", CS, false, DEVICE),
    // Design 0013, "Payment history" (PRF-5g-2): the chrome reads and
    // clears (`payments:get-recent`, `:get-count`, `:get-by-id`,
    // `:clear`, `x402:get-receipts`); the writes and the repoll's are
    // main's own. `not_moved` until `payments` is in `store_moved`. Design
    // 0025 (Q35): once main's hello took `sends`, the core writes every
    // row, a phone's and x402's included, and main none; the reads and the
    // user's clearing stay.
    row("payments.append", SHELL, false, NOW)
        .only(PROCESS)
        .withdrawn_by_sends(),
    row("payments.update", SHELL, false, NOW)
        .only(PROCESS)
        .withdrawn_by_sends(),
    row("payments.mark_confirmed", SHELL, false, NOW)
        .only(PROCESS)
        .withdrawn_by_sends(),
    row("payments.mark_failed", SHELL, false, NOW)
        .only(PROCESS)
        .withdrawn_by_sends(),
    row("payments.mark_dropped", SHELL, false, NOW)
        .only(PROCESS)
        .withdrawn_by_sends(),
    row("payments.set_dropped_seen", SHELL, false, NOW)
        .only(PROCESS)
        .withdrawn_by_sends(),
    row("payments.pending", SHELL, false, NOW).only(PROCESS),
    row("payments.get_recent", CS, false, NOW),
    row("payments.get_by_id", CS, false, NOW),
    row("payments.get_count", CS, false, NOW),
    row("payments.clear", CS, false, NOW),
    // Design 0013, "The intent journal" (PRF-5e-3): main's send paths
    // only; no channel reaches the records. Reads from the start; writes
    // once `intents` is in `store_moved`, `not_moved` before. Design 0025:
    // the writes are the core's own once main's hello took `sends`; the
    // reads stay.
    row("intents.commit", SHELL, false, NOW)
        .only(PROCESS)
        .withdrawn_by_sends(),
    row("intents.handoff", SHELL, false, NOW)
        .only(PROCESS)
        .withdrawn_by_sends(),
    row("intents.outcome", SHELL, false, NOW)
        .only(PROCESS)
        .withdrawn_by_sends(),
    row("intents.settle", SHELL, false, NOW)
        .only(PROCESS)
        .withdrawn_by_sends(),
    row("intents.void", SHELL, false, NOW)
        .only(PROCESS)
        .withdrawn_by_sends(),
    row("intents.retire", SHELL, false, NOW)
        .only(PROCESS)
        .withdrawn_by_sends(),
    row("intents.track", SHELL, false, NOW)
        .only(PROCESS)
        .withdrawn_by_sends(),
    row("intents.withdraw_origin", SHELL, false, NOW)
        .only(PROCESS)
        .withdrawn_by_sends(),
    row("intents.compact", SHELL, false, NOW)
        .only(PROCESS)
        .withdrawn_by_sends(),
    row("intents.get", SHELL, false, NOW).only(PROCESS),
    row("intents.by_key", SHELL, false, NOW).only(PROCESS),
    row("intents.held", SHELL, false, NOW).only(PROCESS),
    row("intents.list", SHELL, false, NOW).only(PROCESS),
    row("intents.held_nonces", SHELL, false, NOW).only(PROCESS),
    row("intents.usage", SHELL, false, NOW).only(PROCESS),
    row("intents.void_refusal", SHELL, false, NOW).only(PROCESS),
    // #700: the core's own bounded reads, with no reference counterpart:
    // the held intents as summaries in pages, and one intent's latest
    // fields (its calldata in pages: arbitrary calldata, which can hold
    // embedded Safe owner signatures, not for a log) and its hash history.
    row("intents.held_page", SHELL, false, NOW).only(PROCESS),
    row("intents.fields", SHELL, false, NOW).only(PROCESS),
    row("intents.hashes", SHELL, false, NOW).only(PROCESS),
    // Design 0012, "fc-eip1193 and approval.request" (APR-5): a page's
    // EIP-1193 request, run by the core's dispatcher; no other caller
    // reaches it.
    row("eip1193.request", PAGE, false, STEPS),
    // Design 0023: a paired desktop asks this phone, over a session the app
    // holds. The core makes the document its requests run under.
    row("remote.open", CS, false, NOW).only(APP),
    row("remote.request", CS, false, STEPS).only(APP),
    row("remote.close", CS, false, NOW).only(APP),
    row("dweb.open", SHELL, false, SESSION).early(),
    // Design 0009: verified fetches, whose bodies stream; protocol 2 only.
    row_v2("dweb.verify", SHELL, false, HEAD).early(),
    row_v2("dweb.forget", SHELL, false, NOW).early(),
    // Design 0015 (SWM-4, D5): a page's `window.swarm` request, run by the
    // core's swarm thread under the `swarm` deadline; no other caller
    // reaches it. Its answer is whole: the bodies that stream are its own
    // asks' (`shell.swarm_api`, `shell.swarm_part`) and `swarm.body`'s.
    row("swarm.request", PAGE, false, SWARM),
    // Design 0015 (#1416): main's description of a page's `swarm_addBatch`
    // before its prompt, under the page's own context and the `swarm`
    // deadline; the page's alone, as `swarm.request` is.
    row("swarm.describe", PAGE, false, SWARM),
    // Design 0015 (SWM-4, D5): main asks for the body of one of the swarm
    // thread's `shell.swarm_api` calls whose body streams; the core answers
    // `{ bytes }` and the body, with idle bounds only. Protocol 2 only.
    row_v2("swarm.body", SHELL, false, IDLE),
    // Design 0015 (SWM-4, D5): main's own Swarm methods on the swarm
    // thread. `swarm.publish` streams its picked files' parts
    // (`shell.swarm_part`), so it has no total deadline, only D13's idle
    // bounds, and is protocol 2 only; `swarm.feed` (main's own feeds) and
    // `swarm.stamps` and `swarm.upload_status` (the chrome's too) ask the
    // node under the `swarm` deadline; the store methods answer at once:
    // `swarm.identities` and `swarm.history` the chrome's and main's (an
    // op only main makes is refused to the chrome), `swarm.manifest`
    // main's.
    row_v2("swarm.publish", SHELL, false, IDLE),
    row("swarm.feed", SHELL, false, SWARM),
    row("swarm.stamps", CS, false, SWARM),
    row("swarm.upload_status", CS, false, SWARM),
    row("swarm.identities", CS, false, NOW),
    row("swarm.history", CS, false, NOW),
    row("swarm.manifest", SHELL, false, NOW),
    // Design 0005, "Built-in chains and tokens" (#784): the list every app
    // has built in, from constants, answered at once; a page reads none.
    row("builtins.list", CS, false, NOW).early(),
    row("chain.configure", CS, false, NOW).early(),
    row("chain.availability", CS, false, NOW).early(),
    row("chain.request", CS, false, SESSION).early(),
    row("chain.fee_quote", CS, false, SESSION).early(),
    row("chain.fee_reference", CS, false, SESSION).early(),
    row("chain.broadcast", CS, false, SESSION).early(),
    row("chain.html", CS, false, SESSION).early(),
];

/// The row for `name`, if the core serves it on any host.
pub fn method(name: &str) -> Option<&'static Method> {
    METHODS.iter().find(|m| m.name == name)
}

/// What a reply too large for one frame becomes (#697; design 0001,
/// "Deadlines, cancellation and commit"). Every method has one, in
/// [`REPLIES`] beside [`METHODS`], and a test fails on a method that has
/// none: nothing is a read by default.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Reply {
    /// It changes nothing a caller reads back: past one frame it is
    /// refused `too_large` (`data.reason: "reply_too_large"`), and asking
    /// again is asking again.
    Read,
    /// It can change state (a file, a store, a journal, the vault's lock,
    /// an approval, a session). Past one frame a success goes as the
    /// bounded reply `{ "reply_too_large": true, "state": "unknown",
    /// "reread": { … } }`: no claim either way about what the call changed
    /// (not an error, so no blind retry), and the members to read the
    /// state back by: hints only, since a re-read may itself be too large,
    /// and the outcome then stays unknown. `reread` names the members at
    /// these paths (`"change.key"`: `change`'s `key`, named `key`) of the
    /// request's `params`, then of the result that didn't fit, each where
    /// it is present and short, and any its handler knows exactly (a
    /// history row's id); never a secret. A result with a member at `failure`
    /// (`eip1193.request`'s `error`, the Swarm thread's `error_typed`) is a
    /// failure, refused `too_large` as an error is.
    Change {
        params: &'static [&'static str],
        result: &'static [&'static str],
        failure: Option<&'static str>,
    },
}

impl Reply {
    /// Whether it can change state.
    pub fn changes(self) -> bool {
        matches!(self, Reply::Change { .. })
    }
}

/// How each method's reply past one frame goes ([`Reply`]). A change that
/// a request names (an index, a site, a provider) names it back; one the
/// core makes (a new account's index, an intent's hash) is read from the
/// result.
pub const REPLIES: &[(&str, Reply)] = {
    const READ: Reply = Reply::Read;
    const CHANGE: Reply = Reply::Change {
        params: &[],
        result: &[],
        failure: None,
    };
    const fn named(params: &'static [&'static str]) -> Reply {
        Reply::Change {
            params,
            result: &[],
            failure: None,
        }
    }
    const fn made(params: &'static [&'static str], result: &'static [&'static str]) -> Reply {
        Reply::Change {
            params,
            result,
            failure: None,
        }
    }
    /// A Swarm change: its typed answer's `error_typed` is a failure.
    const SWARM: Reply = Reply::Change {
        params: &[],
        result: &[],
        failure: Some("error_typed"),
    };
    /// A new account's record, as `accounts.*` answers it (`wallet`).
    const ACCOUNT: &[&str] = &["wallet.index", "wallet.address"];
    &[
        // The handshake settles the session; shutdown ends it.
        ("core.hello", CHANGE),
        ("core.shutdown", CHANGE),
        ("host.lifecycle", CHANGE),
        ("vault.status", READ),
        ("vault.lock", CHANGE),
        ("vault.touch", CHANGE),
        // It may finish what an interrupted write left, as every vault job
        // does first; asking again is asking again.
        ("vault.refresh", READ),
        ("vault.recover", CHANGE),
        ("vault.discard", CHANGE),
        ("vault.unlock", CHANGE),
        // A check and two exports: the throttle counts a wrong password,
        // and nothing a caller reads back changes.
        ("vault.verify_password", READ),
        ("vault.change_password", CHANGE),
        ("vault.delete", CHANGE),
        ("vault.export_mnemonic", READ),
        ("vault.export_private_key", READ),
        ("vault.create", CHANGE),
        ("vault.import", CHANGE),
        ("vault.reconcile", CHANGE),
        ("quick_unlock.enroll", CHANGE),
        ("quick_unlock.unlock", CHANGE),
        ("quick_unlock.export_mnemonic", READ),
        ("quick_unlock.export_private_key", READ),
        ("quick_unlock.status", READ),
        ("quick_unlock.disable", CHANGE),
        ("quick_unlock.delete", CHANGE),
        ("wallet_copy.list", READ),
        ("wallet_copy.make", CHANGE),
        ("wallet_copy.delete", CHANGE),
        ("old_wallet.list", READ),
        ("old_wallet.delete", CHANGE),
        ("old_app.status", READ),
        ("old_app.take", CHANGE),
        ("old_app.finish", CHANGE),
        // Reads keep the store in order as they go (a legacy key moved
        // to the secrets store, the first list's default, a prepared
        // transaction cached): maintenance, not the effect asked for, so
        // past one frame each is refused as a read, its maintenance kept.
        ("secrets.rpc_api_keys", READ),
        ("secrets.rpc_api_key_status", READ),
        ("secrets.set_rpc_api_key", named(&["id"])),
        ("secrets.remove_rpc_api_key", named(&["id"])),
        ("accounts.list", READ),
        ("accounts.meta", READ),
        ("accounts.active", READ),
        ("accounts.add_mnemonic", made(&[], ACCOUNT)),
        ("accounts.preview_path", READ),
        ("accounts.add_at_path", made(&["path"], ACCOUNT)),
        ("accounts.preview_import", READ),
        ("accounts.import", CHANGE),
        ("accounts.add_ledger", made(&["path"], ACCOUNT)),
        ("accounts.add_remote", made(&[], ACCOUNT)),
        ("accounts.record_address_check", named(&["type", "index"])),
        ("accounts.add_safe", made(&[], ACCOUNT)),
        ("accounts.mark_safe_deployed", named(&["index", "chain_id"])),
        ("accounts.set_active", named(&["index"])),
        ("accounts.rename", named(&["index"])),
        ("accounts.set_hidden", named(&["index"])),
        ("accounts.reorder", CHANGE),
        ("accounts.remove", named(&["index"])),
        ("accounts.resolve", READ),
        ("nodes.write_identity", CHANGE),
        ("nodes.op_status", READ),
        ("nodes.seal_radicle_key", CHANGE),
        ("nodes.identities", READ),
        ("nodes.use_wallet", CHANGE),
        ("nodes.bee_handoff", CHANGE),
        ("nodes.bee_handoff_done", CHANGE),
        ("nodes.adopt_bee_password", CHANGE),
        ("keys.generate_mnemonic", READ),
        ("keys.validate_mnemonic", READ),
        ("keys.preview_import", READ),
        ("keys.addresses", READ),
        ("keys.radicle_did", READ),
        // Each spends the authorization it presents.
        ("sign.transaction", CHANGE),
        (
            "send.start",
            made(&[], &["outcome", "hash", "intent_id", "payment_id"]),
        ),
        (
            "send.again",
            made(&["intent_id"], &["outcome", "hash", "payment_id"]),
        ),
        (
            "send.replace",
            made(&["intent_id"], &["outcome", "hash", "payment_id"]),
        ),
        ("send.discard", named(&["intent_id"])),
        ("send.close", named(&["intent_id"])),
        ("send.fees", READ),
        ("send.list", READ),
        ("send.withdraw_origin", named(&["intent_id"])),
        ("sign.message", CHANGE),
        ("sign.typed_data", CHANGE),
        ("ledger.accounts", CHANGE),
        ("ledger.add", made(&["path"], ACCOUNT)),
        ("typed_data.hash", READ),
        ("naming.configure", CHANGE),
        ("naming.availability", CHANGE),
        ("naming.resolve_content", READ),
        ("naming.resolve_address", READ),
        ("naming.resolve_reverse", READ),
        ("naming.resolve_tezos", READ),
        ("naming.invalidate_content", CHANGE),
        ("naming.invalidate_tezos", CHANGE),
        ("approval.issue", CHANGE),
        ("approval.discard", CHANGE),
        ("approval.spend", CHANGE),
        // Its `safe` is the approval's id, kept as a token is (design
        // 0012): never a hint.
        ("approval.end", CHANGE),
        ("approval.check", READ),
        (
            "approval.grant",
            named(&["store", "change.op", "change.key"]),
        ),
        ("approval.revoke", named(&["store", "key", "what"])),
        ("approval.touch", CHANGE),
        ("approval.radicle_write", CHANGE),
        ("approval.grants", READ),
        ("approval.forget_account", named(&["wallet_index"])),
        ("approval.remember", CHANGE),
        ("phone.job", CHANGE),
        ("phone.sent", CHANGE),
        ("phone.result", CHANGE),
        ("x402.authorize", CHANGE),
        ("x402.settle", CHANGE),
        ("x402.update", named(&["key", "cap.chain_id", "cap.asset"])),
        ("safe_pending.get", READ),
        ("safe_pending.set", CHANGE),
        ("safe_pending.clear", CHANGE),
        ("safe_pending.list", READ),
        ("safe.create", made(&[], ACCOUNT)),
        // It may write the record's verified mark.
        ("safe.status", named(&["safe"])),
        ("safe.deploy", named(&["safe"])),
        ("safe.deployed", named(&["safe", "hash"])),
        ("safe.pending", READ),
        ("safe.discard", named(&["safe", "safe_tx_hash"])),
        ("safe.prepare", READ),
        ("safe.propose", named(&["safe", "safe_tx_hash"])),
        ("safe.execute", named(&["safe", "safe_tx_hash"])),
        ("safe.executed", named(&["safe", "safe_tx_hash", "hash"])),
        ("safe.message_start", CHANGE),
        ("safe.message_sign", CHANGE),
        ("safe.message_state", READ),
        ("safe.message_cancel", CHANGE),
        ("safe.message_complete", CHANGE),
        ("safe.sign_owner", named(&["safe", "safe_tx_hash"])),
        ("payments.append", made(&[], &["payment.id"])),
        ("payments.update", named(&["id"])),
        ("payments.mark_confirmed", named(&["id"])),
        ("payments.mark_failed", named(&["id"])),
        ("payments.mark_dropped", named(&["id"])),
        ("payments.set_dropped_seen", named(&["id"])),
        ("payments.pending", READ),
        ("payments.get_recent", READ),
        ("payments.get_by_id", READ),
        ("payments.get_count", READ),
        ("payments.clear", CHANGE),
        (
            "intents.commit",
            made(&[], &["intent.intentId", "intent.hash"]),
        ),
        (
            "intents.handoff",
            made(&["intent_id"], &["handoff.handoffId", "handoff.hash"]),
        ),
        ("intents.outcome", named(&["intent_id", "handoff_id"])),
        ("intents.settle", named(&["intent_id"])),
        ("intents.void", named(&["intent_id"])),
        ("intents.retire", named(&["intent_id"])),
        ("intents.track", named(&["intent_id"])),
        ("intents.withdraw_origin", named(&["intent_id"])),
        ("intents.compact", CHANGE),
        ("intents.get", READ),
        ("intents.by_key", READ),
        ("intents.held", READ),
        ("intents.list", READ),
        ("intents.held_nonces", READ),
        ("intents.usage", READ),
        ("intents.void_refusal", READ),
        ("intents.held_page", READ),
        ("intents.fields", READ),
        ("intents.hashes", READ),
        // A page's request may connect, switch, sign or send; its reads
        // (`fc_eip1193::reads_only`) the core answers as reads, and an
        // answer that is the page's error (`error`) is a failure.
        (
            "eip1193.request",
            Reply::Change {
                params: &["method"],
                result: &[],
                failure: Some("error"),
            },
        ),
        ("remote.open", CHANGE),
        (
            "remote.request",
            Reply::Change {
                params: &["request.method"],
                result: &[],
                failure: Some("error"),
            },
        ),
        ("remote.close", CHANGE),
        // A request planned, its name looked up: a read.
        ("dweb.open", READ),
        ("dweb.verify", READ),
        ("dweb.forget", CHANGE),
        // A page's request may publish or update a feed; only its changes
        // (`fc_swarm_provider::machine::CHANGE_METHODS`) are noted. The
        // Swarm thread's answers are typed: a thrown one (`error_typed`) is
        // a failure.
        ("swarm.request", SWARM),
        ("swarm.describe", READ),
        ("swarm.body", READ),
        ("swarm.publish", SWARM),
        ("swarm.feed", SWARM),
        ("swarm.stamps", READ),
        ("swarm.upload_status", READ),
        // The store methods' ops write; their read ops (`list`, `get`,
        // the lookups) answer as reads.
        (
            "swarm.identities",
            Reply::Change {
                params: &["op", "origin", "key"],
                result: &[],
                failure: Some("error_typed"),
            },
        ),
        // A history op names its op; the Swarm thread adds the row's id,
        // exact or not at all: an update's as its request typed it, an
        // add's from its insert.
        (
            "swarm.history",
            Reply::Change {
                params: &["op"],
                result: &[],
                failure: Some("error_typed"),
            },
        ),
        (
            "swarm.manifest",
            Reply::Change {
                params: &["op", "origin", "key"],
                result: &[],
                failure: Some("error_typed"),
            },
        ),
        ("builtins.list", READ),
        ("chain.configure", CHANGE),
        // Main's word on a chain's availability, kept.
        ("chain.availability", CHANGE),
        ("chain.request", READ),
        ("chain.fee_quote", READ),
        ("chain.fee_reference", READ),
        ("chain.broadcast", CHANGE),
        ("chain.html", READ),
    ]
};

/// `name`'s [`Reply`], if the core serves it.
pub fn reply(name: &str) -> Option<Reply> {
    REPLIES
        .iter()
        .find(|(method, _)| *method == name)
        .map(|(_, reply)| *reply)
}

/// The methods that take an optional `expect: { address, kind }` (design
/// 0013, "The expected signer"): each signs or pays as a wallet account,
/// or as a Safe's owners or executor, and refuses `signer_changed` unless
/// the account it would act as is the one expected. `schema.json` marks
/// each row with `"expect": true`.
pub const EXPECTS: &[&str] = &[
    "sign.transaction",
    "send.start",
    "sign.message",
    "sign.typed_data",
    "phone.job",
    "x402.authorize",
    "safe.deploy",
    "safe.propose",
    "safe.execute",
    "safe.message_start",
    "safe.message_sign",
    "safe.sign_owner",
];

/// What the table says of a request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Admission {
    Allowed(&'static Method),
    /// The core serves no such method (`unknown_method`).
    Unknown,
    /// The method exists, but not for this caller (`forbidden`).
    Forbidden,
}

/// Checks a request's method and caller against the table, on a
/// connection at `protocol` to a core that `host` runs: a method served only
/// from a later version, or on the other host, is unknown.
pub fn admit(name: &str, caller: CallerKind, protocol: u32, host: Host) -> Admission {
    admit_with(name, caller, protocol, host, false)
}

/// [`admit`], with `sends` whether the connection's hello took design
/// 0025's switch ([`Method::callers_on`]): on desktop it serves the rows
/// [`UnderSends::Served`] names to their callers there, and none that
/// [`UnderSends::Withdrawn`] names. Without it, or in an app, it is
/// [`admit`].
pub fn admit_with(
    name: &str,
    caller: CallerKind,
    protocol: u32,
    host: Host,
    sends: bool,
) -> Admission {
    let Some(row) = method(name).filter(|row| row.since <= protocol) else {
        return Admission::Unknown;
    };
    match row.callers_on(host, sends) {
        None => Admission::Unknown,
        Some(callers) if callers.allow(caller) => Admission::Allowed(row),
        Some(_) => Admission::Forbidden,
    }
}

/// `protocol/schema.json`: the table as JSON, one method per line, with
/// whether each can change state ([`Reply`]: past one frame its success
/// goes as its state unknown). A method served only from a later version than
/// `protocol` carries its own `"protocol"`, and one that takes an optional
/// `expect` ([`EXPECTS`]) `"expect": true`. It is desktop's: the methods an
/// app alone has aren't in it.
pub fn schema_json() -> String {
    let rows: Vec<&Method> = METHODS
        .iter()
        .filter(|m| m.served.on(Host::Process))
        .collect();
    let mut out = String::from("{\n  \"protocol\": ");
    out.push_str(&crate::PROTOCOL_VERSION.to_string());
    out.push_str(",\n  \"methods\": [\n");
    for (i, m) in rows.iter().enumerate() {
        let callers: Vec<String> = m
            .callers
            .names()
            .iter()
            .map(|c| format!("\"{c}\""))
            .collect();
        let deadline = m.deadline.schema_value();
        let since = if m.since > crate::PROTOCOL_VERSION {
            format!(", \"protocol\": {}", m.since)
        } else {
            String::new()
        };
        let changes = reply(m.name).is_some_and(Reply::changes);
        let expect = if EXPECTS.contains(&m.name) {
            ", \"expect\": true"
        } else {
            ""
        };
        out.push_str(&format!(
            "    {{ \"name\": \"{}\", \"callers\": [{}], \"mutates\": {}, \"changes\": {}, \"deadline_ms\": {}{}{} }}",
            m.name,
            callers.join(", "),
            m.mutates,
            changes,
            deadline,
            since,
            expect
        ));
        out.push_str(if i + 1 < rows.len() { ",\n" } else { "\n" });
    }
    out.push_str("  ]\n}\n");
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    const V2: u32 = crate::PROTOCOL_VERSION_STREAMS;

    /// On desktop, as every test but the hosts' own asks.
    fn admit(name: &str, caller: CallerKind, protocol: u32) -> Admission {
        super::admit(name, caller, protocol, Host::Process)
    }

    /// Every method is classed for its reply past one frame (#697), once,
    /// and nothing else is: a new method fails here until it is. A method
    /// that writes identity data can change state. A change names plain
    /// members, each once.
    #[test]
    fn every_method_says_whether_it_changes_state() {
        for m in METHODS {
            let classed = REPLIES.iter().filter(|(name, _)| *name == m.name).count();
            assert_eq!(classed, 1, "{} classed {classed} times in REPLIES", m.name);
            if m.mutates {
                assert!(reply(m.name).is_some_and(Reply::changes), "{}", m.name);
            }
        }
        for (name, reply) in REPLIES {
            assert!(method(name).is_some(), "{name} is in REPLIES, not METHODS");
            let Reply::Change { params, result, .. } = reply else {
                continue;
            };
            let mut named: Vec<&str> = Vec::new();
            for path in params.iter().chain(result.iter()) {
                assert!(
                    path.split('.').all(|step| !step.is_empty()
                        && step.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')),
                    "{name}: {path}"
                );
                let last = path.rsplit('.').next().unwrap_or(path);
                assert!(!named.contains(&last), "{name}: {last} twice");
                named.push(last);
            }
        }
        assert_eq!(REPLIES.len(), METHODS.len());
    }

    /// A hint carries only public identifiers (#697): no path names a
    /// secret's member (a password, a mnemonic, a key, a token, a session,
    /// an authorization, a receipt, a signature, a prompt's handle), at any
    /// step, and no approval's id (`approval.*`'s `safe`), which design
    /// 0012 keeps as it keeps a token.
    #[test]
    fn no_hint_names_a_secret() {
        const SECRETS: &[&str] = &[
            "password",
            "password_b64",
            "new_password_b64",
            "mnemonic",
            "mnemonic_b64",
            "seed",
            "secret",
            "secrets",
            "private_key",
            "private_key_hex",
            "api_key",
            "apiKey",
            "token",
            "session",
            "authorization",
            "receipt",
            "signature",
            "handle",
            "reservation",
            "typed_data",
        ];
        for (name, reply) in REPLIES {
            let Reply::Change { params, result, .. } = reply else {
                continue;
            };
            for path in params.iter().chain(result.iter()) {
                for step in path.split('.') {
                    assert!(!SECRETS.contains(&step), "{name}: {path}");
                    assert!(
                        !(name.starts_with("approval.") && step == "safe"),
                        "{name}: an approval's id"
                    );
                }
            }
        }
        assert_eq!(
            reply("approval.end"),
            Some(Reply::Change {
                params: &[],
                result: &[],
                failure: None
            })
        );
    }

    #[test]
    fn names_are_unique_and_core_is_shell_only() {
        for (i, m) in METHODS.iter().enumerate() {
            assert!(
                METHODS[i + 1..].iter().all(|n| n.name != m.name),
                "{} twice",
                m.name
            );
        }
        for name in [
            "core.hello",
            "core.shutdown",
            "host.lifecycle",
            "vault.reconcile",
            "quick_unlock.enroll",
            "dweb.open",
            "x402.authorize",
            "x402.settle",
        ] {
            assert_eq!(
                admit(name, CallerKind::Chrome, V2),
                Admission::Forbidden,
                "{name}"
            );
            assert!(matches!(
                admit(name, CallerKind::Shell, V2),
                Admission::Allowed(_)
            ));
        }
        // A cap's narrowing (#392): the activity pane and main, never a page.
        for (caller, admitted) in [
            (CallerKind::Chrome, true),
            (CallerKind::Shell, true),
            (CallerKind::Page, false),
        ] {
            let admission = admit("x402.update", caller, V2);
            assert_eq!(
                matches!(admission, Admission::Allowed(_)),
                admitted,
                "{caller:?}"
            );
        }
        // A page reaches only design 0012's rows, and design 0015's
        // `swarm.request` and `swarm.describe`.
        let page_callers = [
            Callers::PageChromeOrShell,
            Callers::Page,
            Callers::PageOrShell,
        ];
        for m in METHODS {
            let host = match m.served {
                Served::Everywhere => Host::Process,
                Served::Only(host) => host,
                // Main's alone, and under design 0025's switch alone.
                Served::Nowhere => continue,
            };
            let page = super::admit(m.name, CallerKind::Page, V2, host);
            if page_callers.contains(&m.callers) {
                assert!(matches!(page, Admission::Allowed(_)), "{}", m.name);
            } else {
                assert_eq!(page, Admission::Forbidden, "{}", m.name);
            }
        }
        let page_rows: Vec<&str> = METHODS
            .iter()
            .filter(|m| page_callers.contains(&m.callers))
            .map(|m| m.name)
            .collect();
        assert_eq!(
            page_rows,
            [
                "sign.transaction",
                "sign.message",
                "sign.typed_data",
                "approval.discard",
                "approval.spend",
                "approval.end",
                "approval.check",
                "approval.grant",
                "approval.revoke",
                "approval.touch",
                "approval.radicle_write",
                "approval.remember",
                "phone.job",
                "phone.sent",
                "phone.result",
                "safe.prepare",
                "safe.propose",
                "safe.message_start",
                "eip1193.request",
                "swarm.request",
                "swarm.describe",
            ]
        );
        // Design 0012, API: who reaches each grant method, and
        // `approval.issue`, which no page reaches from APR-7.
        for (name, page, chrome, shell) in [
            ("approval.issue", false, true, true),
            ("approval.check", true, false, false),
            ("approval.grant", true, false, true),
            ("approval.revoke", true, true, true),
            ("approval.touch", true, false, false),
            ("approval.radicle_write", true, false, false),
            ("approval.grants", false, true, true),
            ("approval.forget_account", false, false, true),
            ("approval.remember", true, false, false),
            ("eip1193.request", true, false, false),
            // Design 0015 (D5): a page's `window.swarm` request is the
            // page's alone.
            ("swarm.request", true, false, false),
            ("swarm.describe", true, false, false),
            // Main's own Swarm methods (D5): no page reaches any.
            ("swarm.publish", false, false, true),
            ("swarm.feed", false, false, true),
            ("swarm.stamps", false, true, true),
            ("swarm.upload_status", false, true, true),
            ("swarm.identities", false, true, true),
            ("swarm.history", false, true, true),
            ("swarm.manifest", false, false, true),
            ("swarm.body", false, false, true),
        ] {
            for (caller, allowed) in [
                (CallerKind::Page, page),
                (CallerKind::Chrome, chrome),
                (CallerKind::Shell, shell),
            ] {
                assert_eq!(
                    matches!(admit(name, caller, V2), Admission::Allowed(_)),
                    allowed,
                    "{name} {caller:?}"
                );
            }
        }
        // Design 0013, "Callers of the store methods": the chrome reads and
        // clears the payment history; its writes are main's alone.
        for (name, chrome) in [
            ("payments.append", false),
            ("payments.update", false),
            ("payments.mark_confirmed", false),
            ("payments.mark_failed", false),
            ("payments.mark_dropped", false),
            ("payments.set_dropped_seen", false),
            ("payments.pending", false),
            ("payments.get_recent", true),
            ("payments.get_by_id", true),
            ("payments.get_count", true),
            ("payments.clear", true),
        ] {
            for (caller, allowed) in [
                (CallerKind::Page, false),
                (CallerKind::Chrome, chrome),
                (CallerKind::Shell, true),
            ] {
                assert_eq!(
                    matches!(admit(name, caller, V2), Admission::Allowed(_)),
                    allowed,
                    "{name} {caller:?}"
                );
            }
        }
        // Design 0013, "Callers of the store methods": who reaches each
        // `accounts.*` method. A page reaches none.
        for (name, chrome) in [
            ("accounts.list", true),
            ("accounts.meta", true),
            ("accounts.active", true),
            ("accounts.add_mnemonic", true),
            ("accounts.preview_path", true),
            ("accounts.add_at_path", true),
            ("accounts.preview_import", false),
            ("accounts.import", false),
            ("accounts.add_ledger", false),
            ("accounts.add_remote", false),
            ("accounts.record_address_check", false),
            ("accounts.add_safe", false),
            ("accounts.mark_safe_deployed", false),
            ("accounts.set_active", true),
            ("accounts.rename", true),
            ("accounts.remove", true),
            ("accounts.resolve", true),
        ] {
            for (caller, allowed) in [
                (CallerKind::Page, false),
                (CallerKind::Chrome, chrome),
                (CallerKind::Shell, true),
            ] {
                assert_eq!(
                    matches!(admit(name, caller, V2), Admission::Allowed(_)),
                    allowed,
                    "{name} {caller:?}"
                );
            }
        }
        // Design 0013, "Callers of the store methods": `safe_pending.*`
        // is main's alone; no channel returns or writes the file.
        for name in [
            "safe_pending.get",
            "safe_pending.set",
            "safe_pending.clear",
            "safe_pending.list",
        ] {
            assert_eq!(method(name).unwrap().callers, SHELL, "{name}");
            for (caller, allowed) in [
                (CallerKind::Page, false),
                (CallerKind::Chrome, false),
                (CallerKind::Shell, true),
            ] {
                assert_eq!(
                    matches!(admit(name, caller, V2), Admission::Allowed(_)),
                    allowed,
                    "{name} {caller:?}"
                );
            }
        }
        // Design 0016, API: who reaches each of SAFE-2's S2 methods, and
        // their classes (#520): `session` for the ones that read the chain,
        // the vault queue's for `safe.create`, which reads nothing, and
        // none for the pending board's. A page reaches none.
        for (name, chrome, deadline) in [
            ("safe.create", true, Deadline::Vault),
            ("safe.status", true, Deadline::Session),
            ("safe.deploy", true, Deadline::Session),
            ("safe.deployed", false, Deadline::Session),
            ("safe.pending", true, Deadline::Immediate),
            ("safe.discard", true, Deadline::Immediate),
        ] {
            assert_eq!(method(name).unwrap().deadline, deadline, "{name}");
            for (caller, allowed) in [
                (CallerKind::Page, false),
                (CallerKind::Chrome, chrome),
                (CallerKind::Shell, true),
            ] {
                assert_eq!(
                    matches!(admit(name, caller, V2), Admission::Allowed(_)),
                    allowed,
                    "{name} {caller:?}"
                );
            }
        }
        // SAFE-2's S4: the chrome and main execute; only main says the
        // execution went out. Neither writes the identity files; only
        // `execute` reads the chain.
        for (name, chrome, deadline) in [
            ("safe.execute", true, Deadline::Session),
            ("safe.executed", false, Deadline::Immediate),
        ] {
            let row = method(name).unwrap();
            assert_eq!((row.deadline, row.mutates), (deadline, false), "{name}");
            for (caller, allowed) in [
                (CallerKind::Page, false),
                (CallerKind::Chrome, chrome),
                (CallerKind::Shell, true),
            ] {
                assert_eq!(
                    matches!(admit(name, caller, V2), Admission::Allowed(_)),
                    allowed,
                    "{name} {caller:?}"
                );
            }
        }
        // SAFE-2's S5: a page's Safe message starts only under `page`, for
        // its own request, under the chain machine's bound; the board's calls
        // are the chrome's and main's, and `sign` may drive a Ledger owner
        // (the `device` class). None writes the identity files.
        for (name, page, chrome, deadline) in [
            ("safe.message_start", true, false, Deadline::Session),
            ("safe.message_sign", false, true, Deadline::Device),
            ("safe.message_state", false, true, Deadline::Immediate),
            ("safe.message_cancel", false, true, Deadline::Immediate),
            ("safe.message_complete", false, true, Deadline::Immediate),
            // SAFE-2's S6: the board's owners who sign later, the vault's
            // or a Ledger's, never a page's.
            ("safe.sign_owner", false, true, Deadline::Device),
        ] {
            let row = method(name).unwrap();
            assert_eq!((row.deadline, row.mutates), (deadline, false), "{name}");
            for (caller, allowed) in [
                (CallerKind::Page, page),
                (CallerKind::Chrome, chrome),
                (CallerKind::Shell, chrome),
            ] {
                assert_eq!(
                    matches!(admit(name, caller, V2), Admission::Allowed(_)),
                    allowed,
                    "{name} {caller:?}"
                );
            }
        }
        // SAFE-2's S3: a site, the chrome and main each reach
        // `safe.prepare` and `safe.propose` (design 0016, API), under the
        // chain machine's bound, and neither writes the identity files.
        for name in ["safe.prepare", "safe.propose"] {
            let row = method(name).unwrap();
            assert_eq!(
                (row.deadline, row.mutates),
                (Deadline::Session, false),
                "{name}"
            );
            for caller in [CallerKind::Page, CallerKind::Chrome, CallerKind::Shell] {
                assert!(
                    matches!(admit(name, caller, V2), Admission::Allowed(_)),
                    "{name} {caller:?}"
                );
            }
        }
        // Design 0013, "Callers of the store methods": `intents.*` is
        // main's alone (its send paths), every write and read, the core's
        // own bounded reads (#700) included.
        let intents: Vec<&str> = METHODS
            .iter()
            .map(|m| m.name)
            .filter(|name| name.starts_with("intents."))
            .collect();
        assert_eq!(intents.len(), 19, "{intents:?}");
        for name in intents {
            assert_eq!(method(name).unwrap().callers, SHELL, "{name}");
            for (caller, allowed) in [
                (CallerKind::Page, false),
                (CallerKind::Chrome, false),
                (CallerKind::Shell, true),
            ] {
                assert_eq!(
                    matches!(admit(name, caller, V2), Admission::Allowed(_)),
                    allowed,
                    "{name} {caller:?}"
                );
            }
        }
        // Design 0013, API: who reaches each quick-unlock method. Enroll is
        // main's own; the rest are the chrome's, behind main's Touch ID
        // prompt; a page reaches none. An app's own is `chrome`'s too.
        let quick: Vec<&str> = METHODS
            .iter()
            .filter(|m| m.served != Served::Only(Host::App))
            .map(|m| m.name)
            .filter(|name| name.starts_with("quick_unlock."))
            .collect();
        assert_eq!(
            quick,
            [
                "quick_unlock.enroll",
                "quick_unlock.unlock",
                "quick_unlock.export_mnemonic",
                "quick_unlock.export_private_key",
                "quick_unlock.status",
                "quick_unlock.disable",
            ]
        );
        for name in quick {
            let enroll = name == "quick_unlock.enroll";
            for (caller, allowed) in [
                (CallerKind::Page, false),
                (CallerKind::Chrome, !enroll),
                (CallerKind::Shell, enroll),
            ] {
                assert_eq!(
                    matches!(admit(name, caller, V2), Admission::Allowed(_)),
                    allowed,
                    "{name} {caller:?}"
                );
            }
        }
        assert_eq!(
            admit("vault.unlock", CallerKind::Chrome, V2),
            Admission::Allowed(method("vault.unlock").unwrap())
        );
        assert_eq!(
            admit("vault.secret", CallerKind::Shell, V2),
            Admission::Unknown
        );
    }

    /// Design 0009: the streamed methods exist from protocol 2 on; below it
    /// the table calls them unknown (the core no longer speaks 1).
    #[test]
    fn the_streamed_methods_are_protocol_2() {
        for name in ["dweb.verify", "dweb.forget"] {
            assert_eq!(
                admit(name, CallerKind::Shell, 1),
                Admission::Unknown,
                "{name}"
            );
            assert!(matches!(
                admit(name, CallerKind::Shell, V2),
                Admission::Allowed(Method { since: 2, .. })
            ));
            assert_eq!(admit(name, CallerKind::Chrome, V2), Admission::Forbidden);
        }
        // Every other method is the same at either version.
        for m in METHODS.iter().filter(|m| m.since == 1) {
            assert_eq!(
                admit(m.name, CallerKind::Shell, 1),
                admit(m.name, CallerKind::Shell, V2),
                "{}",
                m.name
            );
        }
        assert_eq!(
            method("dweb.verify").map(|m| m.deadline.default_ms()),
            Some(Some(360_000))
        );
    }

    /// Design 0015 (SWM-4, D5): the Swarm kinds. `swarm` is 300 s; idle
    /// only has no total deadline, as an immediate method, but `schema.json`
    /// writes it apart from one, and every value it writes is distinct.
    #[test]
    fn the_swarm_deadline_kinds() {
        assert_eq!(Deadline::Swarm.default_ms(), Some(300_000));
        assert_eq!(Deadline::Idle.default_ms(), None);
        assert_eq!(Deadline::Immediate.default_ms(), None);
        assert_eq!(Deadline::Idle.schema_value(), r#""idle""#);
        assert_eq!(Deadline::Immediate.schema_value(), "null");
        assert_eq!(Deadline::Swarm.schema_value(), "300000");
        assert_eq!(Deadline::Head.schema_value(), "360000");
        // Each kind but `steps`, which writes a session's 120 s as main's
        // table has it, writes its own value, and each parses as JSON.
        let kinds = [
            Deadline::Immediate,
            Deadline::Vault,
            Deadline::KeyStore,
            Deadline::Session,
            Deadline::Head,
            Deadline::Swarm,
            Deadline::Idle,
            Deadline::Device,
        ];
        for (i, a) in kinds.iter().enumerate() {
            let value: serde_json::Value = serde_json::from_str(&a.schema_value()).unwrap();
            assert!(
                value.is_null() || value.is_u64() || value == "idle" || value == "device",
                "{a:?}"
            );
            for b in &kinds[i + 1..] {
                assert_ne!(a.schema_value(), b.schema_value(), "{a:?} {b:?}");
            }
        }
        assert_eq!(
            Deadline::Steps.schema_value(),
            Deadline::Session.schema_value()
        );
    }

    /// Design 0013, T5 (PRF-7g, PRF-7h): the key-store class is 70 s, so
    /// main's 60 s for the helper, its spawn and the relay fit inside; the
    /// Bee methods off the vault queue carry it, and nothing else does yet.
    #[test]
    fn the_key_store_deadline_class() {
        assert_eq!(Deadline::KeyStore.default_ms(), Some(70_000));
        assert_eq!(Deadline::KeyStore.schema_value(), "70000");
        let rows: Vec<(&str, Callers, bool)> = METHODS
            .iter()
            .filter(|m| m.deadline == Deadline::KeyStore)
            .map(|m| (m.name, m.callers, m.mutates))
            .collect();
        assert_eq!(
            rows,
            [
                ("nodes.bee_handoff", Callers::Shell, false),
                ("nodes.bee_handoff_done", Callers::Shell, false),
                ("nodes.adopt_bee_password", Callers::Shell, false),
            ]
        );
    }

    /// Design 0016 (LDG-2): the `device` class has no total deadline, as an
    /// immediate method, but `schema.json` writes it `"device"`, apart from
    /// `null` and `"idle"`; each APDU has its own, 15 s or the user's 5
    /// minutes. The rows that may drive a Ledger carry it, and no other:
    /// `sign.*`, `ledger.*`, `x402.settle`, `safe.message_sign` and
    /// `safe.sign_owner`, all of them in the table since SAFE-2's S6.
    #[test]
    fn the_device_deadline_class() {
        assert_eq!(Deadline::Device.default_ms(), None);
        assert_eq!(Deadline::Device.schema_value(), r#""device""#);
        assert_eq!(
            serde_json::from_str::<serde_json::Value>(&Deadline::Device.schema_value()).unwrap(),
            "device"
        );
        assert_eq!((DEVICE_APDU_MS, DEVICE_CONFIRM_MS), (15_000, 300_000));
        assert_eq!(device_apdu_ms(false), 15_000);
        assert_eq!(device_apdu_ms(true), 300_000);
        let drives = |name: &str| {
            name.starts_with("sign.")
                || name.starts_with("ledger.")
                || matches!(
                    name,
                    "x402.settle" | "safe.sign_owner" | "safe.message_sign"
                )
        };
        let device: Vec<&str> = METHODS
            .iter()
            .filter(|m| m.deadline == Deadline::Device)
            .map(|m| m.name)
            .collect();
        assert_eq!(
            device,
            [
                "sign.transaction",
                "sign.message",
                "sign.typed_data",
                "ledger.accounts",
                "ledger.add",
                "x402.settle",
                "safe.message_sign",
                "safe.sign_owner"
            ]
        );
        for m in METHODS {
            assert_eq!(m.deadline == Deadline::Device, drives(m.name), "{}", m.name);
        }
        // The class changes no caller: each row keeps who reaches it.
        // `ledger.*` is the chrome's and main's (0016, API), and writes the
        // wallet list once `vault_meta` is moved.
        for (name, callers, mutates) in [
            ("sign.transaction", Callers::PageChromeOrShell, false),
            ("sign.message", Callers::PageChromeOrShell, false),
            ("sign.typed_data", Callers::PageChromeOrShell, false),
            ("ledger.accounts", Callers::ChromeOrShell, true),
            ("ledger.add", Callers::ChromeOrShell, true),
            ("x402.settle", Callers::Shell, false),
            ("safe.message_sign", Callers::ChromeOrShell, false),
            ("safe.sign_owner", Callers::ChromeOrShell, false),
        ] {
            let row = method(name).unwrap();
            assert_eq!(
                (row.callers, row.mutates, row.since),
                (callers, mutates, crate::PROTOCOL_VERSION)
            );
        }
        // `schema.json` writes each row's class.
        let schema: serde_json::Value = serde_json::from_str(&schema_json()).unwrap();
        for row in schema["methods"].as_array().unwrap() {
            let name = row["name"].as_str().unwrap();
            assert_eq!(row["deadline_ms"] == "device", drives(name), "{name}");
        }
    }

    /// Design 0019, "A phone's vault methods": what each host alone serves
    /// is unknown to every caller of the other, and `schema.json`, which is
    /// desktop's, doesn't name an app's.
    #[test]
    fn each_host_has_its_own_vault_methods() {
        let only = |host: Host| -> Vec<&str> {
            METHODS
                .iter()
                .filter(|m| m.served == Served::Only(host))
                .map(|m| m.name)
                .collect()
        };
        assert_eq!(
            only(Host::App),
            [
                "vault.refresh",
                "vault.recover",
                "vault.discard",
                "quick_unlock.delete",
                "wallet_copy.list",
                "wallet_copy.make",
                "wallet_copy.delete",
                "old_wallet.list",
                "old_wallet.delete",
                "old_app.status",
                "old_app.take",
                "old_app.finish",
                "accounts.set_hidden",
                "accounts.reorder",
                "nodes.identities",
                "nodes.use_wallet",
                "send.start",
                "send.again",
                "send.replace",
                "send.discard",
                "send.close",
                "send.fees",
                "send.list",
                "remote.open",
                "remote.request",
                "remote.close",
            ]
        );
        assert!(matches!(
            super::admit("quick_unlock.delete", CallerKind::Chrome, V2, Host::App),
            Admission::Allowed(_)
        ));
        assert_eq!(
            only(Host::Process),
            [
                "vault.unlock",
                "vault.verify_password",
                "vault.change_password",
                "vault.delete",
                "vault.export_mnemonic",
                "vault.export_private_key",
                "vault.reconcile",
                "quick_unlock.enroll",
                "quick_unlock.disable",
                "accounts.remove",
                "nodes.write_identity",
                "nodes.op_status",
                "nodes.seal_radicle_key",
                "nodes.bee_handoff",
                "nodes.bee_handoff_done",
                "nodes.adopt_bee_password",
                "sign.transaction",
                "payments.append",
                "payments.update",
                "payments.mark_confirmed",
                "payments.mark_failed",
                "payments.mark_dropped",
                "payments.set_dropped_seen",
                "payments.pending",
                "intents.commit",
                "intents.handoff",
                "intents.outcome",
                "intents.settle",
                "intents.void",
                "intents.retire",
                "intents.track",
                "intents.withdraw_origin",
                "intents.compact",
                "intents.get",
                "intents.by_key",
                "intents.held",
                "intents.list",
                "intents.held_nonces",
                "intents.usage",
                "intents.void_refusal",
                "intents.held_page",
                "intents.fields",
                "intents.hashes",
            ]
        );
        for (here, other) in [(Host::App, Host::Process), (Host::Process, Host::App)] {
            for name in only(here) {
                let of_vault = !name.starts_with("send.") && !name.starts_with("remote.");
                if here == Host::App && of_vault {
                    assert_eq!(method(name).map(|m| m.deadline), Some(Deadline::Vault));
                }
                for caller in [CallerKind::Page, CallerKind::Chrome, CallerKind::Shell] {
                    assert_ne!(super::admit(name, caller, V2, here), Admission::Unknown);
                    assert_eq!(super::admit(name, caller, V2, other), Admission::Unknown);
                }
            }
        }
        let schema: serde_json::Value = serde_json::from_str(&schema_json()).unwrap();
        for row in schema["methods"].as_array().unwrap() {
            let name = row["name"].as_str().unwrap();
            assert!(method(name).unwrap().served.on(Host::Process), "{name}");
        }
        assert_eq!(vault_ms(Host::Process), 30_000);
        assert_eq!(vault_ms(Host::App), 300_000);
    }

    /// Design 0025, "The switch": once main's hello took `sends`, a desktop
    /// core serves 0022's methods, `send.discard` among them (Q32), what
    /// acts main's alone, and no longer the journal's writes,
    /// `sign.transaction` (Q37) or main's writes of the history (Q35); the
    /// journal's and the history's reads stay, and the user's clearing of the
    /// history. Without it, and in an app, every row is as it was.
    #[test]
    fn sends_gives_desktop_the_send_methods() {
        const CALLERS: [CallerKind; 3] = [CallerKind::Page, CallerKind::Chrome, CallerKind::Shell];
        let sending = |name, caller| admit_with(name, caller, V2, Host::Process, true);
        let allowed = |name, caller| matches!(sending(name, caller), Admission::Allowed(_));
        // Without the switch, and in an app with it, each row admits as its
        // own fields say, read here without `callers_on`: unknown on a host
        // that doesn't serve it, then allowed to its callers and forbidden
        // to the others.
        let expected = |m: &'static Method, caller, host| match (
            m.since <= V2 && m.served.on(host),
            m.callers.allow(caller),
        ) {
            (false, _) => Admission::Unknown,
            (true, true) => Admission::Allowed(m),
            (true, false) => Admission::Forbidden,
        };
        for m in METHODS {
            for caller in CALLERS {
                for host in [Host::Process, Host::App] {
                    let admitted = admit_with(m.name, caller, V2, host, false);
                    assert_eq!(admitted, expected(m, caller, host), "{} {caller:?}", m.name);
                    let admitted = super::admit(m.name, caller, V2, host);
                    assert_eq!(admitted, expected(m, caller, host), "{} {caller:?}", m.name);
                }
                let app = admit_with(m.name, caller, V2, Host::App, true);
                assert_eq!(app, expected(m, caller, Host::App), "{} {caller:?}", m.name);
            }
            // Only an app's rows are served under it, and only desktop's
            // withdrawn.
            match m.sends {
                UnderSends::Same => {}
                UnderSends::Served(_) if m.name == "send.withdraw_origin" => {
                    assert_eq!(m.served, Served::Nowhere, "{}", m.name);
                }
                UnderSends::Served(_) => {
                    assert_eq!(m.served, Served::Only(Host::App), "{}", m.name);
                }
                UnderSends::Withdrawn => {
                    assert_eq!(m.served, Served::Only(Host::Process), "{}", m.name);
                }
            }
        }
        for (name, chrome, shell) in [
            ("send.start", false, true),
            ("send.again", false, true),
            ("send.replace", false, true),
            ("send.discard", false, true),
            ("send.close", false, true),
            ("send.fees", true, true),
            ("send.list", true, true),
            ("send.withdraw_origin", false, true),
        ] {
            for (caller, is) in [
                (CallerKind::Page, false),
                (CallerKind::Chrome, chrome),
                (CallerKind::Shell, shell),
            ] {
                assert_eq!(allowed(name, caller), is, "{name} {caller:?}");
            }
        }
        assert_eq!(
            sending("send.discard", CallerKind::Chrome),
            Admission::Forbidden
        );
        assert_eq!(
            sending("send.again", CallerKind::Chrome),
            Admission::Forbidden
        );
        let withdrawn: Vec<&str> = METHODS
            .iter()
            .filter(|m| m.sends == UnderSends::Withdrawn)
            .map(|m| m.name)
            .collect();
        assert_eq!(
            withdrawn,
            [
                "sign.transaction",
                "payments.append",
                "payments.update",
                "payments.mark_confirmed",
                "payments.mark_failed",
                "payments.mark_dropped",
                "payments.set_dropped_seen",
                "intents.commit",
                "intents.handoff",
                "intents.outcome",
                "intents.settle",
                "intents.void",
                "intents.retire",
                "intents.track",
                "intents.withdraw_origin",
                "intents.compact",
            ]
        );
        for name in withdrawn {
            for caller in CALLERS {
                assert_eq!(sending(name, caller), Admission::Unknown, "{name}");
            }
        }
        for name in [
            "intents.get",
            "intents.by_key",
            "intents.held_page",
            "intents.fields",
            "intents.hashes",
            "payments.get_recent",
            "payments.pending",
            "payments.clear",
            "sign.message",
            "sign.typed_data",
            "approval.issue",
            "approval.spend",
        ] {
            assert!(allowed(name, CallerKind::Shell), "{name}");
        }
    }

    /// Design 0002's amendment (SWM-9): `swarm.sign_soc` has no row, so
    /// every caller gets `unknown_method` at either version, and
    /// `schema.json` doesn't list it. The core's Swarm machine still signs
    /// its own SOCs, through no method of its own.
    /// Design 0021, "What has been taken": what an app's engine serves while
    /// the stores aren't loaded. None of these reads or writes one.
    #[test]
    fn what_works_before_the_old_app_is_taken_over() {
        let early: Vec<&str> = METHODS
            .iter()
            .filter(|row| row.early)
            .map(|row| row.name)
            .collect();
        assert_eq!(
            early,
            [
                "core.hello",
                "core.shutdown",
                "host.lifecycle",
                "vault.status",
                "vault.lock",
                "vault.touch",
                "vault.refresh",
                "vault.recover",
                "vault.discard",
                "vault.create",
                "vault.import",
                "quick_unlock.unlock",
                "quick_unlock.export_mnemonic",
                "quick_unlock.export_private_key",
                "quick_unlock.status",
                "quick_unlock.delete",
                "wallet_copy.list",
                "wallet_copy.make",
                "wallet_copy.delete",
                "old_wallet.list",
                "old_wallet.delete",
                "old_app.status",
                "old_app.take",
                "old_app.finish",
                "secrets.rpc_api_keys",
                "secrets.rpc_api_key_status",
                "secrets.set_rpc_api_key",
                "secrets.remove_rpc_api_key",
                "nodes.identities",
                "nodes.use_wallet",
                "keys.generate_mnemonic",
                "keys.validate_mnemonic",
                "keys.preview_import",
                "keys.addresses",
                "keys.radicle_did",
                "naming.configure",
                "naming.availability",
                "naming.resolve_content",
                "naming.resolve_address",
                "naming.resolve_reverse",
                "naming.resolve_tezos",
                "naming.invalidate_content",
                "naming.invalidate_tezos",
                "dweb.open",
                "dweb.verify",
                "dweb.forget",
                "builtins.list",
                "chain.configure",
                "chain.availability",
                "chain.request",
                "chain.fee_quote",
                "chain.fee_reference",
                "chain.broadcast",
                "chain.html",
            ]
        );
        assert!(
            METHODS
                .iter()
                .all(|row| !row.early || row.served.on(Host::App))
        );
    }

    #[test]
    fn swarm_sign_soc_is_unknown() {
        assert!(method("swarm.sign_soc").is_none());
        for caller in [CallerKind::Page, CallerKind::Chrome, CallerKind::Shell] {
            for protocol in [1, V2] {
                assert_eq!(
                    admit("swarm.sign_soc", caller, protocol),
                    Admission::Unknown,
                    "{caller:?} {protocol}"
                );
            }
        }
        assert!(!schema_json().contains("sign_soc"));
    }

    /// Every method that takes `expect` is one the core serves, listed
    /// once, and its row says so.
    #[test]
    fn the_expect_rows_are_served_and_marked() {
        let schema: serde_json::Value = serde_json::from_str(&schema_json()).unwrap();
        for name in EXPECTS {
            assert!(method(name).is_some(), "{name}");
            assert_eq!(EXPECTS.iter().filter(|n| *n == name).count(), 1, "{name}");
        }
        for row in schema["methods"].as_array().unwrap() {
            let name = row["name"].as_str().unwrap();
            let marked = row.get("expect") == Some(&serde_json::Value::Bool(true));
            assert_eq!(marked, EXPECTS.contains(&name), "{name}");
        }
    }

    #[test]
    fn the_committed_schema_is_current() {
        let committed = include_str!("../../../protocol/schema.json");
        assert!(
            committed == schema_json(),
            "protocol/schema.json is stale; regenerate it with:\n  \
             FC_PROTOCOL_WRITE_SCHEMA=1 cargo test -p fc-protocol write_schema_when_asked\n\
             expected:\n{}",
            schema_json()
        );
    }

    /// With `FC_PROTOCOL_WRITE_SCHEMA=1`, writes the file: run this test by
    /// name when the table changes, then the one above passes.
    #[test]
    fn write_schema_when_asked() {
        if std::env::var_os("FC_PROTOCOL_WRITE_SCHEMA").is_some() {
            let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../../protocol/schema.json");
            std::fs::write(path, schema_json()).unwrap();
        }
    }
}
