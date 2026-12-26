//! The store ops main calls (design 0015, "Methods main calls"; SWM-4's
//! D6, D7 and D8): `swarm.identities` ([`identities`]), `swarm.history`
//! ([`history`]) and `swarm.manifest` ([`manifest`]). Each op is read from
//! its wire form strictly ([`Call::parse`]), applied through part 2's codecs
//! ([`crate::stores`]), and answered in today's shape.
//!
//! **The wire form.** `params` is an object: `op`, a string naming the op,
//! and the op's own members, each a value in the typed form
//! (`vectors/swarm.json`'s `formats.typed`, [`Value::from_typed`]), since
//! the reference reads the chrome's IPC values by their JavaScript types (a
//! label that isn't a string, an `activate` that isn't `true`, an identity
//! id of any type). An unknown op or member, a member missing or of
//! another typed shape, or a site key that isn't a string is
//! [`Refused::Invalid`] (`invalid_argument`); a typed value no store holds
//! (a BigInt, bytes, an array with a hole) is too. An op only main makes,
//! called by the chrome, is [`Refused::Forbidden`] on its name alone: `op`
//! is read first, and no other member is decoded.
//!
//! **Running an op.** The swarm thread makes an [`Op`] for each call and
//! moves it with its [`Stores`] in hand: [`Op::start`], then each answer
//! ([`Op::answer`]), and its feed-store change's answer if the change
//! waited for SW-1's hold ([`Op::changed`]), until a [`Step::Done`].
//! - **The stores are synchronous** (the amendment's "SWM-4 must apply
//!   feed-store writes in order"): the feed store through SW-1's keeper
//!   ([`Keeper::change`], each change written durably before it is kept),
//!   the manifest store with its file, its `.bak` copy and its projections
//!   onto the Swarm grants ([`Grants`], design 0012's handle, D2) and the
//!   feed store, and the history's statements, each through [`Io`].
//! - **Asks** ([`Need`]) are what needs the vault or main: a key's owner
//!   and the user's accounts for an identity list, and D6's
//!   `shell.swarm_manifest` fetch for a check.
//! - **SW-1's hold** ("SW-1 in the core"): a feed-store change the keeper
//!   defers ([`crate::machine::keeper`]: an activation, an index taken) is
//!   answered when the hold ends, under the op's [`Ticket`]. A site with a
//!   change waiting takes no other change of a user's until it is made, and
//!   neither does one whose manifest journal waits to be written (design
//!   0015, D17): it is refused, to try again, rather than queued.
//!
//! **Admission** (design 0015, Budgets): [`Call::gated`] names the ops that
//! take a place in the swarm thread's 64 and 256: `swarm.manifest`'s
//! `check`, and `swarm.identities`' ops that read owners. The others run in
//! the thread's order with no place.

use fc_json::{JsString, JsValue};

pub mod history;
pub mod identities;
pub mod manifest;

pub use crate::machine::AskId;
use crate::machine::SignKey;
use crate::machine::keeper::{ChangeAnswer, ChangeError, Keeper, STORE_FULL_MESSAGE, Ticket};
use crate::stores::feeds::{FeedChange, Source};
use crate::stores::history::{Row, Statement};
use crate::stores::manifests::{
    Capability, Effect, Journal, ManifestStore, Projection, Save, Skip,
};
use crate::stores::{StoreError, Thrown};
use crate::value::Value;

/// The methods' names.
pub const IDENTITIES: &str = "swarm.identities";
pub const HISTORY: &str = "swarm.history";
pub const MANIFEST: &str = "swarm.manifest";

/// `store_full`'s code on a thrown answer (design 0015, Budgets).
pub const STORE_FULL: &str = "store_full";

/// Who calls (design 0015's rows, D5): `swarm.identities` and
/// `swarm.history` are the chrome's and main's, `swarm.manifest` main's;
/// some ops of the first two are main's alone (D7; `swarm.history`'s `add`
/// and `update`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Caller {
    Chrome,
    Shell,
}

/// Why params aren't an op.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Refused {
    /// `invalid_argument`: an unknown op or member, a member missing or of
    /// another shape.
    #[error("invalid params: {0}")]
    Invalid(String),
    /// `forbidden`: an op only main makes, from the chrome.
    #[error("{0} is main's own op")]
    Forbidden(&'static str),
}

/// A parsed call.
#[derive(Debug, Clone, PartialEq)]
pub enum Call {
    Identities(identities::Op),
    History(history::Op),
    Manifest(manifest::Op),
}

impl Call {
    /// Reads `params` of `method` for `caller`: `op` first, then, unless
    /// it names an op only main makes and the chrome calls it (refused on
    /// the name alone, before any other member is decoded), the op's
    /// members.
    pub fn parse(method: &str, params: &JsValue, caller: Caller) -> Result<Call, Refused> {
        let (op, props) = Members::op(params)?;
        if caller == Caller::Chrome
            && let Some(name) = main_op(method, &op)
        {
            return Err(Refused::Forbidden(name));
        }
        let members = Members::read(props)?;
        match method {
            IDENTITIES => identities::Op::parse(op, members).map(Call::Identities),
            HISTORY => history::Op::parse(op, members).map(Call::History),
            MANIFEST => manifest::Op::parse(op, members).map(Call::Manifest),
            _ => Err(Refused::Invalid(format!("no store op for {method}"))),
        }
    }

    /// Whether the call only reads (freedom-core #697): its answer past
    /// what main can take is a read's refusal, not a change's.
    pub fn reads(&self) -> bool {
        match self {
            Call::Identities(op) => op.reads(),
            Call::History(op) => op.reads(),
            Call::Manifest(op) => op.reads(),
        }
    }

    /// Whether the call makes a user's change of the feed store, which a
    /// manifest record lets go of after it (`detachManagedLater`): its
    /// caller refuses it while the manifest store can't be read (design
    /// 0015, a user's Swarm permission change).
    pub fn detaches(&self) -> bool {
        match self {
            Call::Identities(op) => op.changes(),
            Call::History(_) | Call::Manifest(_) => false,
        }
    }

    /// Whether the call is a user's change of a site's Swarm permissions
    /// through the manifest store ([`manifest::Op::user_change`], a
    /// `decide`'s consent read from `manifests`): its caller refuses it
    /// while the store can't be read, before it can wait behind anything
    /// (design 0015).
    pub fn changes_manifests(&self, manifests: &mut ManifestStore, now_ms: u64) -> bool {
        match self {
            Call::Manifest(op) => op
                .user_change(|token, key| manifests.page_token_is_for(token.as_str(), key, now_ms)),
            Call::Identities(_) | Call::History(_) => false,
        }
    }

    /// Whether the call takes a place among the swarm thread's running
    /// requests (design 0015, Budgets): it asks main or the vault.
    pub fn gated(&self) -> bool {
        match self {
            Call::Identities(op) => op.reads_owners(),
            Call::History(_) => false,
            Call::Manifest(op) => matches!(op, manifest::Op::Check { .. }),
        }
    }

    /// How many of D13's waits a gated call can take (design 0015, D13),
    /// which is what main's hang watchdog for it allows, plus its margin: a
    /// check its place and base, then for each of its two manifest files
    /// (#1160: `swarm-manifest.json`, then `freedom-manifest.json`) the
    /// fetch's charge and the fetch, five (main's 315 s); an identities op
    /// that reads owners its place and base (main's 75 s). None for a call
    /// that takes no place.
    pub fn waits(&self) -> u32 {
        match self {
            Call::Manifest(manifest::Op::Check { .. }) => 5,
            Call::Identities(op) if op.reads_owners() => 1,
            Call::Identities(_) | Call::History(_) | Call::Manifest(_) => 0,
        }
    }
}

/// What the Swarm grants (design 0012's handle, D2) answer and take for a
/// manifest's projections.
pub trait Grants {
    /// `permissions.getPermission(key)`.
    fn connected(&self, key: &JsString) -> bool;
    /// `permissions.hasMessagingGrant(key)`.
    fn messaging(&self, key: &JsString) -> bool;
    /// `permissions.hasStorageGrant(key)`.
    fn storage(&self, key: &JsString) -> bool;
    /// `permissions.getAutoApprove(key, capability)`.
    fn auto_approve(&self, key: &JsString, capability: Capability) -> bool;
    /// One of a projection's grant effects ([`Effect::Connect`],
    /// [`Effect::Disconnect`], [`Effect::Flag`], [`Effect::Messaging`],
    /// [`Effect::Storage`]), written durably as main's own change; why it
    /// wasn't made if it wasn't ([`GrantRefusal`]).
    fn apply(&mut self, key: &JsString, effect: Effect) -> Result<(), GrantRefusal>;
    /// The feed rule or the signing rule (`capability`) turned on as a
    /// manifest's projection ([`Effect::Flag`]), checked and written as
    /// [`Self::apply`] writes it, with the signer it covers (design 0015,
    /// "The rule's signer"): a rule already on keeps the signer it has (the
    /// user's own); one that was off is bound to `signer`, the owner of the
    /// key the site signs with once the decision has made it, where the op
    /// named it, and covers nothing otherwise. By default the flag alone.
    fn signed_rule(
        &mut self,
        key: &JsString,
        capability: Capability,
        _signer: Option<[u8; 20]>,
    ) -> Result<(), GrantRefusal> {
        self.apply(
            key,
            Effect::Flag {
                capability,
                enabled: true,
            },
        )
    }
    /// The grants' file made to hold the store as memory has it, where an
    /// earlier write left it behind (a narrowing whose write failed stands
    /// in memory alone); the write's text if it fails. The manifest store
    /// saves only after it (D17): a record a transaction removes, or a
    /// projection it marks off, is never on disk while the grants' file
    /// still holds what memory no longer does (the user's revoke whose
    /// write failed, which a disconnect then finds already made and
    /// leaves). Nothing to do by default.
    fn settle(&mut self) -> Result<(), JsString> {
        Ok(())
    }
    /// Whether a manifest decision's enable of `projection` for site `key`
    /// that the feed store makes (the feed grant, the identity) is made,
    /// or left undone and why (design 0015, D17: a user's narrowing of it
    /// came after the decision, the decision's order isn't known, the site
    /// waits). Made by default.
    fn admits(&self, _key: &JsString, _projection: Projection) -> Option<Skip> {
        None
    }
    /// A user's narrowing of site `key` made on the swarm thread (its feed
    /// grant's revoke, through `swarm.identities`), numbered as the event
    /// loop numbers its own. Nothing by default.
    fn narrowing(&mut self, _key: &JsString) {}
    /// The user's disconnect of site `key` through `swarm.manifest`,
    /// numbered as the event loop numbers its own: a decision that came
    /// before it turns nothing on for the site. Nothing by default.
    fn disconnecting(&mut self, _key: &JsString) {}
    /// Whether the event loop connected site `key` after the op came (D17):
    /// a removal of the connection the op would journal is left out, as in
    /// the reference's order the connect comes after it. `false` by
    /// default.
    fn reconnected(&self, _key: &JsString) -> bool {
        false
    }
    /// Whether site `key` owes a revoke of its feed grant, or holds a paid
    /// one's record still (design 0015, D17): its feed access is granted
    /// again only once that is made and its record gone ([`Grants::pay`]).
    /// [`Owes::Unknown`] while the debts can't be listed: nothing is made
    /// of the site's grant then, neither revoked nor given. None by default.
    fn owes(&self, _key: &JsString) -> Owes {
        Owes::No
    }
    /// Site `key`'s debt paid, its feed grant off in the feed store on
    /// disk, before it is granted again: by a user's own grant whatever
    /// the debt, by a manifest decision's only a debt recorded before the
    /// decision came ([`Paid`]). [`Paid::Yes`] by default.
    fn pay(&mut self, _key: &JsString) -> Paid {
        Paid::Yes
    }
    /// Site `key`'s feed grant owes a revoke its store can't take (its
    /// bound): recorded durably, its feed access withheld until it is
    /// made. Whether it is on disk. `false` by default.
    fn owe_feed(&mut self, _key: &JsString) -> bool {
        false
    }
    /// Whether the user widened site `key`'s `projection` after the
    /// running change came (after its detach's change, in a detach): a
    /// take-back or a removal of it the change makes leaves it, as in the
    /// reference's order the user's widening comes last (design 0015, D17;
    /// Codex's eighth review of #704). `false` by default.
    fn rewidened(&self, _key: &JsString, _projection: Projection) -> bool {
        false
    }
    /// The user's widening of site `key`'s `projection` the running op
    /// made (main's direct feed grant), numbered with the op. Nothing by
    /// default.
    fn widened(&mut self, _key: &JsString, _projection: Projection) {}
    /// Whether a waiting journal may be replayed now: the daemon replays one
    /// only while it writes the Swarm grants its projections change, so a
    /// replay never commits away what it couldn't make (design 0015, D17).
    /// `true` by default.
    fn can_replay(&self) -> bool {
        true
    }
    /// Whether site `key` is unsettled: its manifest journal waits, or may
    /// (a save that failed left the store unread), so it takes no change of
    /// a user's that widens until the journal is replayed (design 0015,
    /// D17). `false` by default.
    fn unsettled(&self, _key: &JsString) -> bool {
        false
    }
    /// The manifest store's journal decided, read, gone or cut to its
    /// narrowings ([`crate::stores::manifests::World::journal`]). Nothing by
    /// default.
    fn journal(&mut self, _journal: Journal<'_>) {}
}

/// What paying a site's owed revoke came to ([`Grants::pay`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Paid {
    /// Paid, or none was owed: its record is gone.
    Yes,
    /// Recorded after the decision asking: its disconnect came later, so
    /// the decision's grant yields to it (and its detach follows).
    Later,
    /// Not now: its record can't be removed, or the debts can't be read.
    No,
}

/// Why a grant effect wasn't made ([`Grants::apply`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GrantRefusal {
    /// Its write failed: the text.
    Write(JsString),
    /// The grants' file can't take it (its bound): it never will.
    Full,
    /// An enable left undone ([`Skip`]).
    Skipped(Skip),
}

/// The stores' files, their randomness and the history's database: the
/// swarm thread's, each synchronous.
pub trait Io {
    /// `swarm-feeds.json`'s text, written: whether durably (a directory
    /// flush that failed leaves the text in place, which may not survive
    /// power loss); its error's text if it wasn't (0013).
    fn write_feeds(&mut self, text: &str) -> Result<bool, JsString>;
    /// `swarm-manifest-grants.json` as read: its bytes, none there, or a
    /// read the OS failed, which loads nothing (its backup isn't read).
    fn read_manifests(&mut self) -> crate::stores::manifests::FileRead;
    /// Its `.bak` copy as its read found it, read only when the file
    /// doesn't read as a store: missing, its bytes, or a read the OS
    /// failed (the store then unread, not damaged).
    fn read_manifests_backup(&mut self) -> crate::stores::manifests::FileRead;
    /// One write of `swarm-manifest-grants.json` (the `.bak` copy first
    /// where [`Save::backup`] says).
    fn save_manifests(&mut self, save: &Save) -> Result<(), JsString>;
    /// Whether a save of `swarm-manifest-grants.json` failed because the OS
    /// failed the read of the file it copies to `.bak` first: the store is
    /// then unread, as after a load whose read failed, not merely unsaved.
    /// No by default.
    fn manifests_unread(&mut self) -> bool {
        false
    }
    /// `crypto.randomBytes(24)`, for a consent's token: `None` when the
    /// system's randomness fails, which fails the check rather than make a
    /// token anyone could guess.
    fn random(&mut self) -> Option<[u8; 24]>;
    /// `publish-history.sqlite`'s rows for a query.
    fn query(&mut self, statement: &Statement) -> Result<Vec<Row>, JsString>;
    /// A statement run: the rows it changed.
    fn run(&mut self, statement: &Statement) -> Result<usize, JsString>;
    /// One `INSERT` run: the new row's rowid (`swarm.history`'s `add`).
    fn insert(&mut self, statement: &Statement) -> Result<i64, JsString>;
}

/// What an op runs against: the swarm thread's stores, at `now_ms`
/// (`Date.now()`).
pub struct Stores<'a> {
    pub now_ms: u64,
    pub keeper: &'a mut Keeper,
    pub manifests: &'a mut ManifestStore,
    pub grants: &'a mut dyn Grants,
    pub io: &'a mut dyn Io,
}

/// What an op asks for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Need {
    /// The vault: a key's owner (identity-manager.js's
    /// `getBeeWalletAddress`, `getPublisherAddress`), answered
    /// [`Event::Owner`] (`None` while the vault is locked).
    Owner(SignKey),
    /// The user's accounts (`getDerivedWallets`, `accounts.list`'s
    /// `wallets`), for a stored `ethereum-wallet` identity's label and
    /// owner, answered [`Event::Accounts`].
    Accounts,
    /// D6: `shell.swarm_manifest { for, url }`, main's fetch of the
    /// manifest at a `bzz:` address, answered [`Event::Manifest`].
    Manifest { url: String },
}

/// An ask, with its handle.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ask {
    pub id: AskId,
    pub need: Need,
}

/// An ask's answer.
#[derive(Debug, Clone, PartialEq)]
pub enum Event {
    Owner(Result<Option<[u8; 20]>, JsString>),
    Accounts(Result<Vec<JsValue>, JsString>),
    Manifest(Fetch),
}

/// Main's answer to `shell.swarm_manifest` (D6).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Fetch {
    /// `{ failed }`: the fetch threw, or its body stalled or broke (a
    /// transport failure, the check's `unresolved`), or the ask passed
    /// D13's bound.
    Failed,
    /// `{ status, body_base64 }`: at most 8 KiB + 1 bytes of the body.
    Answered { status: u16, body: Vec<u8> },
}

/// How an op ended.
#[derive(Debug, Clone, PartialEq)]
pub enum Outcome {
    /// Its answer, today's shape, in the typed form (D5).
    Result(Value),
    /// What the reference throws, `{ name, message, code? }`, or the
    /// core's own refusal in that form (`store_full`, a history row it
    /// can't read, a write that failed).
    Thrown(Thrown),
    /// Main cancelled it.
    Cancelled,
    /// A user's change refused as it would be made, nothing of it made: a
    /// store it needs can't be read ([`Unready`]; design 0015). The caller
    /// answers it with its own refusal, the store named.
    Refused(Unready),
}

/// What an op waits for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Waiting {
    /// The answers to its asks.
    Answers,
    /// Its feed-store change, which SW-1's hold deferred: the keeper's
    /// release answers it under the op's ticket ([`Op::changed`]).
    Change,
}

/// What an op needs next.
#[derive(Debug, Clone, PartialEq)]
pub enum Step {
    /// Send these asks, then wait for their answers.
    Asks(Vec<Ask>),
    Wait(Waiting),
    Done(Outcome),
    /// It ended already: what came is dropped.
    Ended,
}

/// One store op.
#[derive(Debug, Clone)]
pub struct Op {
    run: Run,
    ticket: Ticket,
    next_ask: u64,
    ended: bool,
}

#[derive(Debug, Clone)]
enum Run {
    Identities(identities::Run),
    History(history::Op),
    Manifest(manifest::Run),
}

impl Op {
    /// An op for `call`. `ticket` is its handle for a feed-store change
    /// SW-1's hold defers.
    pub fn new(call: Call, ticket: Ticket) -> Op {
        let run = match call {
            Call::Identities(op) => Run::Identities(identities::Run::new(op)),
            Call::History(op) => Run::History(op),
            Call::Manifest(op) => Run::Manifest(manifest::Run::new(op)),
        };
        Op {
            run,
            ticket,
            next_ask: 0,
            ended: false,
        }
    }

    /// A manifest decision's signer, as the event loop read it from the
    /// vault (design 0015, "The rule's signer"): the feed or signing rule the
    /// decision turns on covers it. Nothing for another op.
    pub fn sign_with(&mut self, signer: manifest::DecideSigner) {
        if let Run::Manifest(run) = &mut self.run {
            run.sign_with(signer);
        }
    }

    /// Its ticket.
    pub fn ticket(&self) -> Ticket {
        self.ticket
    }

    /// Whether it is a user's change of the feed store, which a manifest
    /// record may let go of after it ([`Call::detaches`]).
    pub fn detaches(&self) -> bool {
        match &self.run {
            Run::Identities(run) => run.changes(),
            Run::Manifest(_) | Run::History(_) => false,
        }
    }

    /// Whether it is a `decide` whose consent is gone: it answers "Manifest
    /// consent expired" without waiting for anything or reading a file.
    pub fn consent_gone(&self, manifests: &mut ManifestStore, now_ms: u64) -> bool {
        match &self.run {
            Run::Manifest(run) => run.consent_gone(manifests, now_ms),
            Run::Identities(_) | Run::History(_) => false,
        }
    }

    /// Whether it is a user's change through the manifest store
    /// ([`Call::changes_manifests`]), as it was admitted.
    pub fn changes_manifests(&self) -> bool {
        match &self.run {
            Run::Manifest(run) => run.changes_grants(),
            Run::Identities(_) | Run::History(_) => false,
        }
    }

    /// Whether it only takes access away: the chrome's
    /// `revoke-feed-access`, and its manifest `disconnect`.
    pub fn narrows(&self) -> bool {
        match &self.run {
            Run::Identities(run) => run.narrows(),
            Run::Manifest(run) => run.disconnects(),
            Run::History(_) => false,
        }
    }

    /// Whether it is a manifest decision that may turn grants on (a
    /// `check`, a `decide`, a `use-individual`): the daemon numbers it as
    /// it comes, and checks each enable it makes against the user's
    /// narrowings since (design 0015, D17).
    pub fn decides(&self) -> bool {
        match &self.run {
            Run::Manifest(run) => run.decides(),
            Run::Identities(_) | Run::History(_) => false,
        }
    }

    /// Whether it is a manifest check, which reads its manifest from main
    /// (design 0015, D17): a decision that came after it waits for it.
    pub fn checks(&self) -> bool {
        matches!(&self.run, Run::Manifest(run) if run.checks())
    }

    /// Whether it is a manifest decision on a consent.
    pub fn is_decide(&self) -> bool {
        matches!(&self.run, Run::Manifest(run) if run.is_decide())
    }

    /// The site whose manifest record a `swarm.manifest` op reads or
    /// changes (`check`'s and `decide`'s `key`, the chrome's ops'
    /// `origin`); `None` for `release`, which reads no record, and for
    /// every other method's op. A user's change of the site's Swarm grants
    /// detaches in order with these (D17).
    pub fn manifest_key(&self) -> Option<&JsString> {
        match &self.run {
            Run::Manifest(run) => run.key(),
            Run::Identities(_) | Run::History(_) => None,
        }
    }

    /// Runs it as far as it goes.
    pub fn start(&mut self, stores: &mut Stores<'_>) -> Step {
        if self.ended {
            return Step::Ended;
        }
        let mut cx = Cx {
            ticket: self.ticket,
            next_ask: &mut self.next_ask,
        };
        let step = match &mut self.run {
            Run::Identities(run) => run.start(&mut cx, stores),
            Run::History(op) => Step::Done(op.run(stores.now_ms, stores.io)),
            Run::Manifest(run) => run.start(&mut cx, stores),
        };
        self.settle(step)
    }

    /// An ask's answer.
    pub fn answer(&mut self, ask: AskId, event: Event, stores: &mut Stores<'_>) -> Step {
        if self.ended {
            return Step::Ended;
        }
        let mut cx = Cx {
            ticket: self.ticket,
            next_ask: &mut self.next_ask,
        };
        let step = match &mut self.run {
            Run::Identities(run) => run.answer(&mut cx, ask, event, stores),
            Run::History(_) => Step::Ended,
            Run::Manifest(run) => run.answer(&mut cx, ask, event, stores),
        };
        self.settle(step)
    }

    /// Its deferred feed-store change, made (or refused) as the hold that
    /// deferred it ended.
    pub fn changed(
        &mut self,
        answer: Result<ChangeAnswer, ChangeError>,
        stores: &mut Stores<'_>,
    ) -> Step {
        if self.ended {
            return Step::Ended;
        }
        let mut cx = Cx {
            ticket: self.ticket,
            next_ask: &mut self.next_ask,
        };
        let step = match &mut self.run {
            Run::Identities(run) => run.changed(&mut cx, answer, stores),
            Run::History(_) | Run::Manifest(_) => Step::Ended,
        };
        self.settle(step)
    }

    /// Main cancelled it: it ends now. A feed-store change already handed
    /// to the keeper is still made (a write can't be called back), and its
    /// answer dropped.
    pub fn cancel(&mut self) -> Step {
        if self.ended {
            return Step::Ended;
        }
        self.ended = true;
        Step::Done(Outcome::Cancelled)
    }

    fn settle(&mut self, step: Step) -> Step {
        if matches!(step, Step::Done(_)) {
            self.ended = true;
        }
        step
    }
}

/// What a running op uses of its [`Op`].
pub(crate) struct Cx<'o> {
    ticket: Ticket,
    next_ask: &'o mut u64,
}

impl Cx<'_> {
    fn ask(&mut self, need: Need) -> Ask {
        let id = AskId(*self.next_ask);
        *self.next_ask += 1;
        Ask { id, need }
    }
}

/// The user changed a projection of site `key` outside an op (design 0015,
/// D17: a change of the Swarm grants, which the event loop writes):
/// `detachManaged(key, projection)`, as the reference's
/// `detachManagedLater` runs it. A connection changed by hand disconnects
/// (the record removed and the feed grant revoked; the connection is the
/// user's own revoke's, which [`close`] makes sure of); any
/// other projection is marked detached in the site's record, dropped from
/// what it manages, the revision moved on and the store saved, and a site
/// with no record keeps nothing to change. A store that can't be read or
/// written keeps its record, as the reference only logs that failure.
///
/// [`Detached::Failed`] when the store can't be read or one of the
/// transaction's writes fails: the record is left as it was. What the
/// user's change took away is made sure of by [`close`] all the same.
pub fn detach(stores: &mut Stores<'_>, key: &JsString, projection: Projection) -> Detached {
    if manifest::detach(stores, key, projection) {
        Detached::Done
    } else {
        Detached::Failed
    }
}

/// The user's narrowing of site `key`'s `projection` (a disconnect, a rule
/// turned off, the messaging grant revoked), made sure of after its
/// detach (design 0015, D17), whether that ran or failed: made again on
/// the stores it narrows, wherever they still grant it, and written. The
/// event loop writes the user's change at once (deviation
/// `grant-check-order`), so a manifest decision that came before it can
/// run after it and give back what it took away; in the reference the
/// decision comes first, under the site's lock, and the user's change
/// last. A disconnect turns off the site's feed grant (which no hold
/// defers) and its connection; a rule, the rule; the messaging grant, the
/// grant and its rule.
///
/// A narrowing always stands in memory, whether its write succeeded or not
/// (the grants' and the feed store's keep a failed narrowing), so nothing
/// reads what it took away. A file a failed write left behind is the
/// caller's to write again ([`Keeper::settle`], [`Grants::settle`]); a
/// crash before it is written reloads the file as it was.
///
/// A disconnect takes back every projection a manifest can manage
/// ([`Projection::all`]), each as a manifest's own `enabled: false` would,
/// wherever the stores find it granting, without asking the manifest store
/// what the record lists: the event loop may have connected the site again
/// after the user's disconnect, a connection the caller keeps (D17's
/// numbers), and a manifest op that came before the disconnect may have
/// projected into that entry since, which a record, its journal or its
/// backup can each fail to name.
pub fn close(stores: &mut Stores<'_>, key: &JsString, projection: Projection) {
    manifest::close(stores, key, projection);
}

/// A pending journal, any site's, replayed and committed now, as the next
/// manifest op would (`recoverPending`): whether it stands, or there was
/// none. A narrowing's detach runs it before its take-back (design 0015,
/// D17), so nothing it replays comes after the take-back, and waits while
/// it can't, as a journal replayed later could give back what it took.
pub fn recover(stores: &mut Stores<'_>) -> bool {
    manifest::recover(stores)
}

/// Whether a user's change of the feed store could have the manifest store
/// detach it now ([`Call::detaches`]): the store's file read, read first
/// where the store isn't loaded, as a store op loads it (a file that, with
/// its backup, doesn't read as a store is damaged, not unread: the change
/// goes on, as on main). Every user change checks this immediately before
/// its write, on every path that makes it.
pub fn detach_ready(stores: &mut Stores<'_>) -> Result<(), Unready> {
    manifest::detach_ready(stores)
}

/// Before the user's feed changes a hold deferred are made: [`detach_ready`],
/// then an older pending journal (one a load found since they were
/// deferred) replayed and committed first, so nothing it gives back comes
/// after them. `Err` refuses them: a store unread, a replay a hold still
/// defers (`None`), or one that failed (its error).
pub fn settle_deferred(stores: &mut Stores<'_>) -> Result<(), Option<Outcome>> {
    detach_ready(stores).map_err(|unready| Some(Outcome::Refused(unready)))?;
    match manifest::settle(stores) {
        manifest::Settled::Done => Ok(()),
        manifest::Settled::Held => Err(None),
        manifest::Settled::Unread => Err(Some(Outcome::Refused(Unready::Unread))),
        manifest::Settled::Failed(thrown) => Err(Some(Outcome::Thrown(thrown))),
    }
}

/// Why a detach couldn't run now ([`detach_ready`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Unready {
    /// The OS fails the manifest store's read.
    Unread,
}

/// The files a failed write left behind memory written: the feed store's
/// and the grants'. Whether both now hold what memory does.
pub fn settle(stores: &mut Stores<'_>) -> bool {
    let io = &mut *stores.io;
    // The feed store's write flushed too: a take-back that may not survive
    // power loss isn't on disk (design 0015, D17).
    let feeds = stores
        .keeper
        .settle(&mut |text: &str| io.write_feeds(text))
        .is_ok()
        && !stores.keeper.unsettled();
    feeds & stores.grants.settle().is_ok()
}

/// Whether a site owes a revoke of its feed grant ([`Grants::owes`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Owes {
    /// It owes none.
    No,
    /// It owes one, or holds a paid one's record still.
    Yes,
    /// The debts can't be listed: it might.
    Unknown,
}

/// What a feed grant answers while a revoke its site owes can't be made
/// first (design 0015, D17).
pub const DEBT_WAITS: &str = "This site's last Swarm disconnect isn't written yet; try again";

/// What a user's feed grant answers when the order of the site's changes
/// while it waited isn't known (design 0015, D17).
pub const CHANGED_WAITS: &str =
    "This site's Swarm access changed while the change waited; try again";

/// The revoke of site `key`'s feed grant a user's disconnect owes, made
/// before its feed access is granted again (design 0015, D17): the grant
/// off, durably, in a feed store known to be what the file holds, then the
/// debt's record gone ([`Grants::pay`]), so a crash leaves neither the old
/// grant nor a record that would take back the new one. Nothing for a site
/// that owes none; what to answer if it can't be made.
pub(crate) fn settle_debt(
    keeper: &mut Keeper,
    grants: &mut dyn Grants,
    io: &mut dyn Io,
    key: &JsString,
    now_ms: u64,
) -> Result<(), Paid> {
    match grants.owes(key) {
        Owes::No => return Ok(()),
        // Nothing made of the site's grant on a debt that may not be its:
        // the grant waits for the debts to be read.
        Owes::Unknown => return Err(Paid::No),
        Owes::Yes => {}
    }
    let mut write = |text: &str| io.write_feeds(text);
    if keeper.store().feed_granted_on_file(key) {
        let revoke = FeedChange::RevokeFeedAccess {
            key: key.clone(),
            source: Source::Manifest,
        };
        keeper
            .apply_through(&revoke, now_ms, &mut write)
            .map_err(|_| Paid::No)?;
    } else {
        keeper.settle(&mut write).map_err(|_| Paid::No)?;
    }
    if !keeper.known() || keeper.unsettled() {
        return Err(Paid::No);
    }
    match grants.pay(key) {
        Paid::Yes => Ok(()),
        refused => Err(refused),
    }
}

/// What [`detach`] did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Detached {
    Done,
    /// Its transaction failed: the record is left as it was.
    Failed,
}

/// A feed-store change's refusal as its caller reads it: the reference's
/// own, `store_full`'s, or the write's text.
pub(crate) fn change_thrown(error: ChangeError) -> Thrown {
    match error {
        ChangeError::Store(StoreError::Thrown(thrown)) => thrown,
        ChangeError::Store(StoreError::Full) => Thrown::coded(STORE_FULL_MESSAGE, STORE_FULL),
        ChangeError::Write(text) => Thrown::error(text.as_str()),
        ChangeError::Unknown => Thrown::coded(crate::machine::keeper::FEEDS_UNKNOWN, "storage"),
    }
}

// --- the wire form ---------------------------------------------------------------

/// `op` of `method` if only main makes it (D7: `swarm.identities`' prompt
/// ops and `getEthereumWalletIdentityReferences`, `swarm.history`'s `add`
/// and `update`), as [`Refused::Forbidden`] names it.
fn main_op(method: &str, op: &str) -> Option<&'static str> {
    let ops: &[&'static str] = match method {
        IDENTITIES => &identities::MAIN_OPS,
        HISTORY => &history::MAIN_OPS,
        _ => &[],
    };
    ops.iter().copied().find(|name| *name == op)
}

/// `params`' properties, as JSON gives them.
type Props = [(JsString, JsValue)];

/// An op's members, each read from the typed form.
#[derive(Debug)]
pub(crate) struct Members {
    members: Vec<(JsString, Value)>,
}

impl Members {
    /// `params`' `op`, which must be an object's string member, and its
    /// properties, none of the others decoded yet.
    fn op(params: &JsValue) -> Result<(String, &Props), Refused> {
        let JsValue::Object(props) = params else {
            return Err(invalid("params must be an object"));
        };
        let mut op = None;
        for (name, value) in props {
            if name == "op" {
                match value {
                    JsValue::String(s) if s.is_well_formed() => op = Some(s.as_str().to_owned()),
                    _ => return Err(invalid("op must be a string")),
                }
            }
        }
        let op = op.ok_or_else(|| invalid("op is missing"))?;
        Ok((op, props))
    }

    /// Every property but `op`, each read from the typed form.
    fn read(props: &Props) -> Result<Members, Refused> {
        let mut members = Vec::with_capacity(props.len());
        for (name, value) in props {
            if name != "op" {
                let typed = Value::from_typed(value)
                    .map_err(|e| invalid(format!("{}: {e}", name.as_str())))?;
                members.push((name.clone(), typed));
            }
        }
        Ok(Members { members })
    }

    /// Refuses any member `allowed` doesn't name.
    pub(crate) fn only(&self, op: &str, allowed: &[&str]) -> Result<(), Refused> {
        match self
            .members
            .iter()
            .find(|(name, _)| !allowed.iter().any(|a| name == *a))
        {
            Some((name, _)) => Err(invalid(format!("{op} takes no member {}", name.as_str()))),
            None => Ok(()),
        }
    }

    fn get(&self, name: &str) -> Option<&Value> {
        self.members.iter().find(|(n, _)| n == name).map(|(_, v)| v)
    }

    /// A member that must be a string (a site's key, a token, a URL).
    pub(crate) fn string(&self, name: &str) -> Result<JsString, Refused> {
        match self.get(name) {
            Some(Value::String(s)) => Ok(s.clone()),
            Some(_) => Err(invalid(format!("{name} must be a string"))),
            None => Err(invalid(format!("{name} is missing"))),
        }
    }

    /// A member that must be a boolean, `default` when absent.
    pub(crate) fn boolean(&self, name: &str, default: Option<bool>) -> Result<bool, Refused> {
        match (self.get(name), default) {
            (Some(Value::Bool(b)), _) => Ok(*b),
            (None, Some(default)) => Ok(default),
            (Some(_), _) => Err(invalid(format!("{name} must be a boolean"))),
            (None, None) => Err(invalid(format!("{name} is missing"))),
        }
    }

    /// A JavaScript value the reference reads by its type: `undefined`
    /// when absent.
    pub(crate) fn js(&self, name: &str) -> Result<JsValue, Refused> {
        match self.get(name) {
            None => Ok(JsValue::Undefined),
            Some(value) => {
                js_value(value).ok_or_else(|| invalid(format!("{name} holds no store value")))
            }
        }
    }
}

pub(crate) fn invalid(why: impl Into<String>) -> Refused {
    Refused::Invalid(why.into())
}

/// A typed value as a store holds it: `None` for a BigInt, bytes, or an
/// array with a hole, which no store value is.
fn js_value(value: &Value) -> Option<JsValue> {
    Some(match value {
        Value::Undefined => JsValue::Undefined,
        Value::Null => JsValue::Null,
        Value::Bool(b) => JsValue::Bool(*b),
        Value::Number(n) => JsValue::Number(*n),
        Value::String(s) => JsValue::String(s.clone()),
        Value::Array(items) => JsValue::Array(
            items
                .iter()
                .map(|item| item.as_ref().and_then(js_value))
                .collect::<Option<Vec<_>>>()?,
        ),
        Value::Object(members) => JsValue::Object(
            members
                .iter()
                .map(|(k, v)| js_value(v).map(|v| (k.clone(), v)))
                .collect::<Option<Vec<_>>>()?,
        ),
        Value::BigInt(_) | Value::Bytes(_) => return None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn params(text: &str) -> JsValue {
        fc_json::parse(text).unwrap()
    }

    #[test]
    fn the_wire_form_is_read_strictly() {
        let refused = |method: &str, text: &str, caller| {
            Call::parse(method, &params(text), caller).unwrap_err()
        };
        // Not an object, no op, op not a string, an unknown op or method.
        for text in ["[]", "{}", r#"{"op":5}"#, r#"{"op":"nope"}"#] {
            assert!(matches!(
                refused(IDENTITIES, text, Caller::Shell),
                Refused::Invalid(_)
            ));
        }
        assert!(matches!(
            refused("swarm.publish", r#"{"op":"list"}"#, Caller::Shell),
            Refused::Invalid(_)
        ));
        // A member outside the typed form, of another shape, or unknown.
        for text in [
            r#"{"op":"has-feed-identity","origin":"https://a"}"#,
            r#"{"op":"has-feed-identity","origin":{"number":"1"}}"#,
            r#"{"op":"has-feed-identity"}"#,
            r#"{"op":"has-feed-identity","origin":{"string":"a"},"extra":{"null":true}}"#,
            r#"{"op":"create-app-scoped-identity","origin":{"string":"a"},"options":{"bigint":"1"}}"#,
            r#"{"op":"create-app-scoped-identity","origin":{"string":"a"},"options":{"array":[{"hole":true}]}}"#,
        ] {
            assert!(
                matches!(
                    refused(IDENTITIES, text, Caller::Chrome),
                    Refused::Invalid(_)
                ),
                "{text}"
            );
        }
        // Main's own op, from the chrome.
        assert_eq!(
            refused(
                IDENTITIES,
                r#"{"op":"grantFeedAccess","key":{"string":"a"}}"#,
                Caller::Chrome
            ),
            Refused::Forbidden("grantFeedAccess")
        );
        assert!(
            Call::parse(
                IDENTITIES,
                &params(r#"{"op":"grantFeedAccess","key":{"string":"a"}}"#),
                Caller::Shell
            )
            .is_ok()
        );
        // ...refused on its name alone: no other member is decoded first,
        // so a malformed one, before `op` or after it, is still
        // `forbidden` from the chrome and `invalid_argument` from main.
        for (method, text, name) in [
            (HISTORY, r#"{"op":"add","entry":{}}"#, "add"),
            (HISTORY, r#"{"entry":"raw","op":"add"}"#, "add"),
            (HISTORY, r#"{"op":"add","entry":{"bigint":"x"}}"#, "add"),
            (HISTORY, r#"{"op":"update","id":1,"updates":{}}"#, "update"),
            (HISTORY, r#"{"updates":[],"op":"update"}"#, "update"),
            (
                IDENTITIES,
                r#"{"key":"a","op":"grantFeedAccess"}"#,
                "grantFeedAccess",
            ),
        ] {
            assert_eq!(
                refused(method, text, Caller::Chrome),
                Refused::Forbidden(name),
                "{text}"
            );
            assert!(
                matches!(refused(method, text, Caller::Shell), Refused::Invalid(_)),
                "{text}"
            );
        }
        // The chrome's own ops still have their members read.
        assert!(matches!(
            refused(HISTORY, r#"{"op":"remove","id":5}"#, Caller::Chrome),
            Refused::Invalid(_)
        ));
        // History's remove needs its id; list takes none.
        assert!(matches!(
            refused(
                HISTORY,
                r#"{"op":"list","id":{"number":"1"}}"#,
                Caller::Chrome
            ),
            Refused::Invalid(_)
        ));
        // A manifest decision's token and outcome are strings, its live
        // fact a boolean.
        for text in [
            r#"{"op":"decide","key":{"string":"k"},"token":{"number":"1"},"outcome":{"string":"allow"},"live":{"boolean":true}}"#,
            r#"{"op":"decide","key":{"string":"k"},"token":{"string":"t"},"outcome":{"string":"allow"}}"#,
            r#"{"op":"check","key":{"string":"k"},"url":{"string":"u"},"eager":{"string":"yes"}}"#,
        ] {
            assert!(
                matches!(refused(MANIFEST, text, Caller::Shell), Refused::Invalid(_)),
                "{text}"
            );
        }
    }

    #[test]
    fn a_refused_change_reads_as_its_caller_reads_it() {
        assert_eq!(
            change_thrown(ChangeError::Store(StoreError::Full)),
            Thrown::coded("Swarm feed store is full", "store_full")
        );
        assert_eq!(
            change_thrown(ChangeError::Write(JsString::from("EIO"))),
            Thrown::error("EIO")
        );
        let own = Thrown::type_error("x");
        assert_eq!(
            change_thrown(ChangeError::Store(StoreError::Thrown(own.clone()))),
            own
        );
    }

    #[test]
    fn only_the_ops_that_ask_main_or_the_vault_are_gated() {
        let gated = |method: &str, text: &str| {
            Call::parse(method, &params(text), Caller::Shell)
                .unwrap()
                .gated()
        };
        assert!(gated(
            IDENTITIES,
            r#"{"op":"get-origin-identities","origin":{"string":"a"}}"#
        ));
        assert!(gated(
            IDENTITIES,
            r#"{"op":"previewAppScopedIdentity","key":{"string":"a"}}"#
        ));
        assert!(!gated(IDENTITIES, r#"{"op":"get-all-origins"}"#));
        assert!(!gated(
            IDENTITIES,
            r#"{"op":"revoke-feed-access","origin":{"string":"a"}}"#
        ));
        assert!(gated(
            MANIFEST,
            r#"{"op":"check","key":{"string":"k"},"url":{"string":"u"}}"#
        ));
        assert!(!gated(MANIFEST, r#"{"op":"get","origin":{"string":"k"}}"#));
        assert!(!gated(HISTORY, r#"{"op":"list"}"#));
    }
}
