//! The method machines' framework (design 0015, "In the core" >
//! "Crates"): sans-I/O, each machine asks for what it needs and is handed
//! the answer.
//!
//! **One [`Request`] per `swarm.request`.** The swarm thread starts it with
//! the call main sent ([`Call`]: the method, the typed params, the page's
//! attested key, the approval) and then only moves it: it takes the
//! request's [`Effect`]s, does each, and hands back each answer with
//! [`Request::answer`], until [`Request::outcome`] is set. Main's cancel
//! and the request's deadline are [`Request::cancel`] (deviation
//! `deadlines`); a memory reservation still waiting at the deadline is
//! [`Request::busy`].
//!
//! **What a machine needs comes two ways:**
//! - **Asks** ([`Need`]), answered later, each with an [`AskId`]: a
//!   readiness check (`shell.swarm_ready`), a node call (`shell.swarm_api`,
//!   with what it costs the swarm thread's memory, which the thread
//!   reserves before the call goes), work for the hashing pool, a payload
//!   part (`shell.swarm_part`), a streaming upload's turn, a store write
//!   (0013's durable write, or the history's statements; a feed-store
//!   change through SW-1's [`keeper`]), a key's owner and a signature (the
//!   vault, the signature with SW-1's hold), the room for a storage
//!   sign-in's message and then its signature (the vault, the message built
//!   only once its room is reserved), a topic's turn among the writes to it, a GSOC search (the mining lane,
//!   [`crate::mining`]), and a subscription main opens for the request's
//!   document and its close (D16).
//!   A node call whose body streams is answered
//!   with main's `swarm.body` and its credit too, and the request writes
//!   that body ([`Effect::Body`]).
//! - **The live facts** ([`Need::Live`], design 0015's D1): whether the
//!   page's name still binds its key, whether the document is still under
//!   it, and whether the agent holds its tab are asked, not read: the swarm
//!   thread answers from a naming check and main's `approval.recheck`, as
//!   0012's APR-5 does for Ethereum. The machine asks at every effect's
//!   guard, before a signature, at the reference's three `afterEffect`
//!   checks (an upload's tag owner, a new feed's record, a feed's updated
//!   reference) and before the answers page-swarm.js gives only while the
//!   name answers, and reads the rest of the check from the world in the
//!   step the answer comes, with the effect.
//! - **A request that ends without its machine** (a cancel, its deadline,
//!   `busy`, a protocol error) still makes the one write its method needs
//!   then: an upload's history row ends `failed`; and it closes a
//!   subscription main opened for it, or opens once its open answers.
//! - **The world** ([`World`]), read synchronously on the swarm thread
//!   between two answers: the clock, the Swarm grants (0012) and the feed
//!   store (part 2's [`Reads`]), and the read budgets every request
//!   shares. A check and the charge that follows it are one step, as
//!   in the reference.
//!
//! **Answers are read strictly** (design 0015, "Requests the core makes"):
//! an answer of the wrong kind for its ask, a stream's data before its
//! head or past its credit, a frame outside 1 to 65,536 bytes, a reply
//! past its cap or outside the header bounds ends the request with a
//! protocol error ([`Outcome::Protocol`]). An answer to an ask the machine
//! cancelled is taken and dropped, as is any answer after the outcome.

use std::collections::BTreeMap;
use std::sync::Arc;

use fc_json::JsString;
use zeroize::Zeroizing;

pub mod keeper;
pub mod node;
pub mod page;
pub(crate) mod params;
pub mod shell;

pub use node::{
    Abort, Body, BodyAbort, BodyOut, CHUNK_REPLY_CAP, ErrorCode, Failed, FeedRef, Form, Head,
    JSON_REPLY_CAP, MAX_FRAME, NodeCall, Reply, Rule, TreeRef, leaves_charge, stream_charge,
    whole_charge,
};
pub use page::Failure;

use crate::budgets::{self, ReadBudgets};
use crate::errors::INVALID_PARAMS;
use crate::methods;
use crate::site_keys::SiteKey;
use crate::stores::feeds::FeedChange;
use crate::stores::history::Statement;
pub use crate::stores::manifests::Capability;
pub use crate::stores::manifests::Reads;
use crate::stores::origin::normalize_origin;
use crate::value::Value;

/// `KNOWN_METHODS` (swarm-provider-ipc.js).
///
/// #1416's `swarm_getStorageOwner`, `swarm_addBatch`,
/// `swarm_getStorageStatus` and `swarm_signIn` are here.
pub const KNOWN_METHODS: [&str; 29] = [
    "swarm_requestAccess",
    "swarm_getCapabilities",
    "swarm_publishData",
    "swarm_publishFiles",
    "swarm_getUploadStatus",
    "swarm_createFeed",
    "swarm_updateFeed",
    "swarm_writeFeedEntry",
    "swarm_readFeedEntry",
    "swarm_listFeeds",
    "swarm_publishChunk",
    "swarm_readChunk",
    "swarm_readData",
    "swarm_writeSingleOwnerChunk",
    "swarm_publishSingleOwnerChunk",
    "swarm_readSingleOwnerChunk",
    "swarm_getSigningIdentity",
    "swarm_getEncryptionKey",
    "swarm_deriveSharedSecrets",
    "swarm_getMessagingIdentity",
    "swarm_subscribe",
    "swarm_unsubscribe",
    "swarm_sendPss",
    "swarm_sendGsoc",
    "swarm_openAct",
    "swarm_getStorageOwner",
    "swarm_addBatch",
    "swarm_getStorageStatus",
    "swarm_signIn",
];

/// The page methods that only read (freedom-core #697): an answer past what
/// main can take is a read's refusal. With [`CHANGE_METHODS`], every one of
/// [`KNOWN_METHODS`] is classed once (a test holds them to it).
pub const READ_METHODS: [&str; 15] = [
    "swarm_requestAccess",
    "swarm_getCapabilities",
    "swarm_getUploadStatus",
    "swarm_readFeedEntry",
    "swarm_listFeeds",
    "swarm_readChunk",
    "swarm_readData",
    "swarm_readSingleOwnerChunk",
    "swarm_getSigningIdentity",
    "swarm_getEncryptionKey",
    "swarm_deriveSharedSecrets",
    "swarm_getMessagingIdentity",
    "swarm_openAct",
    "swarm_getStorageOwner",
    "swarm_getStorageStatus",
];

/// The page methods that may change state (freedom-core #697): publish,
/// write a feed, open or close a subscription at main, send, add a batch,
/// sign in.
pub const CHANGE_METHODS: [&str; 14] = [
    "swarm_publishData",
    "swarm_publishFiles",
    "swarm_createFeed",
    "swarm_updateFeed",
    "swarm_writeFeedEntry",
    "swarm_publishChunk",
    "swarm_writeSingleOwnerChunk",
    "swarm_publishSingleOwnerChunk",
    "swarm_subscribe",
    "swarm_unsubscribe",
    "swarm_sendPss",
    "swarm_sendGsoc",
    "swarm_addBatch",
    "swarm_signIn",
];

pub use methods::upload_status::TagOwners;

/// What the swarm thread holds that every request reads.
pub trait World: Reads {
    /// The clock: `Date.now()`, in milliseconds.
    fn now(&self) -> u64;
    /// The read budgets (`READ_BUDGETS`' buckets), one for every request.
    fn budgets(&mut self) -> &mut ReadBudgets;
    /// `hasActGrant(key, publisher)` (freedom-browser #1187): the site may
    /// open `publisher`'s ACT shares without a prompt (0012, "A page's ACT
    /// grants"). `publisher` is the compressed key.
    fn act_grant(&self, key: &JsString, publisher: &[u8; 33]) -> bool;
    /// Which site owns each upload's tag (`tagOwnership`, session-scoped,
    /// at most 4,096: deviation `tag-owners-bound`).
    fn tags(&mut self) -> &mut TagOwners;
    /// `getStorageBatches(key)` (#1416): the batches the site added, oldest
    /// first, kept across a storage revoke (the caller checks the grant);
    /// or the text of what an `addedAt` throws as `Number` reads it.
    fn storage_batches(&self, key: &JsString) -> Result<Vec<ClaimedBatch>, JsString>;
    /// `findStorageBatchOrigin(batchId)` (#1416): the site that claims the
    /// batch (64 lowercase hex), live or parked, a revoked grant's
    /// included.
    fn storage_batch_origin(&self, batch_id: &str) -> Option<JsString>;
    /// Whether another site may have added the batch all the same: a phone's
    /// old app kept the claims, and they were lost (design 0021).
    fn may_be_claimed(&self, _batch_id: &str) -> bool {
        false
    }
    /// Whether site `key`'s feed or signing rule (`capability`) covers a
    /// write that signs as `owner` (design 0015, "The rule's signer"): the
    /// rule names that owner.
    fn rule_cover(&self, key: &JsString, capability: Capability, owner: &[u8; 20]) -> RuleCover;
    /// Site `key`'s feed or signing rule (`capability`) as a request finds
    /// it when it comes (design 0015, "The rule's signer"): off, on for no
    /// signer, or on for an owner. A request the rule approved goes on only
    /// for that owner. `signer` is the key the write will sign with, which
    /// the daemon doesn't read (it answers the owner the rule names); a
    /// world that replays the reference's rule, which covers whatever
    /// signer the site has, answers its owner.
    fn admitted_rule(
        &self,
        key: &JsString,
        capability: Capability,
        signer: SignKey,
    ) -> AdmittedRule;
}

/// A site's feed or signing rule as a request found it when it came
/// ([`World::admitted_rule`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AdmittedRule {
    /// Off.
    Off,
    /// On, with no signer recorded: it covers nothing.
    Unbound,
    /// On for this owner.
    Owner([u8; 20]),
}

/// Whether a site's feed or signing rule covers a write's signer (design
/// 0015, "The rule's signer"; 0012's `feedsSigner`, `signingSigner`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RuleCover {
    /// The rule is off.
    Off,
    /// The rule is on, and names the write's owner.
    Covers,
    /// The rule is on for another owner, or for none (`None`: no signer
    /// recorded, the field absent or `null`): it covers nothing here.
    Other(Option<[u8; 20]>),
}

pub use methods::storage::ClaimedBatch;

/// What a streaming upload's turn reserves in the swarm thread's memory:
/// one incoming and one outgoing window, the chunker's state and a tar
/// header (design 0015, "Bounds": about 300 KiB).
pub const UPLOAD_CHARGE: usize = 300 * 1024;

/// How many uploads stream at once (design 0015, "Bounds"); the rest wait
/// for a turn ([`Need::Upload`]).
pub const STREAMING_UPLOADS: usize = 4;

/// What a request reserves in the swarm thread's memory when it is
/// admitted: its params, state and texts (design 0015, "The swarm thread's
/// memory"). Every `swarm.request` and every shell parent
/// ([`shell::Shell`]) holds it until it ends.
pub const REQUEST_CHARGE: usize = 64 * 1024;

/// The admission gate (design 0015, "Budgets"): at most this many requests
/// run at once, `swarm.request` and the shell parents that take a place
/// ([`shell::ShellMethod::gated`]) together.
pub const RUNNING_REQUESTS: usize = 64;
/// At most this many wait for a place; past that a request is `busy`.
pub const WAITING_REQUESTS: usize = 256;

/// How main approved a request (`approval`): its prompt, or a standing
/// rule. A request a rule approved has no admission check at its start:
/// every method's effect guard reads Agent custody and the rule again
/// where the reference does (page-swarm.js's `guardEffect`), so custody
/// taken or the rule turned off between main's check and the hand-off
/// answer `agent_custody` or `not_auto_approved` there (design 0015,
/// "Methods main calls"). `openAct`'s rule is the site's grant for the
/// share's publisher, read again at the read's guard (`act_not_granted`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Approval {
    User,
    Auto,
}

/// `swarm.request`, as the machines read it.
#[derive(Debug, Clone, PartialEq)]
pub struct Call {
    /// The method, as main sent it.
    pub method: Value,
    /// The params, in the typed form.
    pub params: Value,
    /// The page's attested key (0011); empty for a document with none.
    pub key: JsString,
    pub approval: Option<Approval>,
    /// For a request the user approved, the owner main's prompt showed
    /// (`approved_owner`): a signed write goes on only for that owner, the
    /// first key it resolves and any that replaces it, and the vault signs
    /// only for it (design 0015, "The approved owner"). `None`: unchecked,
    /// as before (an older main).
    pub approved_owner: Option<[u8; 20]>,
}

/// An ask's number within its request.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct AskId(pub u64);

/// What a machine asks for.
#[derive(Debug, Clone, PartialEq)]
pub struct Ask {
    pub id: AskId,
    pub need: Need,
    /// What the answer may hold in the swarm thread's memory, or what the
    /// request will hold (a storage sign-in's room), reserved before the
    /// ask goes (design 0015, "The swarm thread's memory"); 0 for an ask
    /// that brings no bytes in.
    pub charge: usize,
}

/// `shell.swarm_ready`'s checks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReadyCheck {
    /// `getPublishReadiness()`.
    Publish,
    /// The 5 s `GET /node` probe.
    Reachable,
    /// The probe after the proxy check (question 4).
    Subscribe,
    /// `getPublishReadiness()`, and whether the node has Ant's PSS mailbox:
    /// what `getCapabilities` reports.
    Capabilities,
}

impl ReadyCheck {
    pub fn as_str(self) -> &'static str {
        match self {
            ReadyCheck::Publish => "publish",
            ReadyCheck::Reachable => "reachable",
            ReadyCheck::Subscribe => "subscribe",
            ReadyCheck::Capabilities => "capabilities",
        }
    }
}

/// Every kind of ask the 21 methods make.
#[derive(Debug, Clone, PartialEq)]
pub enum Need {
    /// `shell.swarm_ready { check }`, once, before any node call.
    Ready(ReadyCheck),
    /// `shell.swarm_api`.
    Node(NodeCall),
    /// Work for 0009's hashing pool: [`Job::run`] there, and hand back its
    /// [`JobDone`].
    Hash(Job),
    /// `shell.swarm_part { part }`: one payload part of the request's own
    /// params, streamed: [`Event::PartHead`], then its bytes within the
    /// credit the machine gives. Its bytes are held under the upload's
    /// turn ([`Need::Upload`]), so the ask's charge is 0.
    Part(u32),
    /// A turn among the [`STREAMING_UPLOADS`] uploads that stream at once,
    /// with [`UPLOAD_CHARGE`] reserved: [`Event::Turn`] once one is free.
    /// The turn is the request's until it ends.
    Upload,
    /// Memory for what the request itself holds from now on, its charge
    /// the ask's: [`Event::Reserved`] once the swarm thread's pool has
    /// reserved it, first in, first out, within the pool's budget for these
    /// (design 0015, "The swarm thread's memory"). The request keeps it
    /// until its answer has gone, as it keeps an upload's turn, and asks
    /// after it only for bounded charges, which come first
    /// (`swarm.publish`'s list, design 0015's "A folder's list").
    Reserve,
    /// A signature from the vault (the Feeds and SOCs piece).
    Sign(SignSoc),
    /// A durable write of a store (0013), or the history's statements.
    Write(StoreWrite),
    /// A GSOC signer search on the mining lane ([`crate::mining::Lane`]),
    /// charged [`crate::mining::JOB_CHARGE`]: answered [`Event::Mined`].
    Mine(MineJob),
    /// The vault: a signing key's owner address (swarm-signer.js's
    /// `resolveSwarmSigner`), which needs the unlocked vault. Answered
    /// [`Event::Owner`].
    Owner(SignKey),
    /// The vault: whether one of Freedom's own keys signs as this address
    /// (identity-manager.js's `getFreedomSigningAddresses`), which needs no
    /// unlocked vault. Answered [`Event::Ownership`].
    Ownership([u8; 20]),
    /// The vault: the site's encryption key (`getSiteEncryptionKey`), which
    /// needs the unlocked vault: its public key, or, with `keys`
    /// (compressed, each a point on the curve), what it shares with each.
    /// Answered [`Event::Encryption`].
    Encryption { keys: Option<Vec<[u8; 33]>> },
    /// Writes to one topic go one at a time (feed-service.js's
    /// `withWriteLock`): answered [`Event::Locked`] once no other request
    /// holds `topic`, which this request then holds until it ends.
    Lock([u8; 32]),
    /// The live facts of the request's page (design 0015's D1): a naming
    /// check when its `PageContext.transport_key` binds, then main's
    /// `approval.recheck` for its document, as 0012's APR-5 asks them.
    /// Answered [`Event::Live`]. The machine asks just before each effect
    /// and reads the answer with the rest of its check, in the step that
    /// makes the effect.
    Live,
    /// `shell.swarm_subscribe { for, kind, key, history }` (design 0015's
    /// D16): main opens the subscription for the request's document, under
    /// its own limits. Answered [`Event::Opened`].
    Subscribe(Subscription),
    /// `shell.swarm_unsubscribe { id }` (D16): main closes subscription
    /// `id`, which it opened for this request, if it is still open.
    /// Answered [`Event::Closed`]. A whole call that is never called back,
    /// like a store write: neither a cancel nor the request's deadline ends
    /// it, so it can stay open after the request's outcome (the close a
    /// cancel, the deadline, `busy` or a protocol error sends). Instead it
    /// carries its own bound: main must answer within `answer_within_ms`
    /// ([`CLOSE_BOUND_MS`]) of the ask, and past it the driver ends the
    /// connection, as for a peer that breaks the protocol (D13's rule for
    /// a cancelled ask). No close holds its request for ever.
    Unsubscribe { id: JsString, answer_within_ms: u64 },
    /// One of the core's own chain reads (design 0015's storage methods,
    /// main's `chainData().request(chainId, 'eth_call', …)`): an
    /// `eth_call` at `latest`, through the chain thread's router, answered
    /// [`Event::Chain`]. No main request carries it, and it can't be
    /// called back: a cancelled read's answer is dropped when it comes.
    Chain(EthCall),
    /// The site's turn among its storage adds and their descriptions
    /// (#1416's per-origin add queue, which the core's descriptions share:
    /// deviation `storage-describe-serial`): answered [`Event::Locked`] once
    /// no other request of the site holds it, which this request then
    /// holds until it ends. The key is the site's (the SHA-256 of its
    /// origin's UTF-16), in a table of its own, so no feed topic can stand
    /// for it.
    StorageTurn([u8; 32]),
    /// The vault: the Bee wallet's signature over a storage sign-in
    /// ([`crate::sign_in`]), which the vault reads again and signs only as
    /// one for the page's own origin and the Bee wallet's own address,
    /// under the page's storage grant (design 0002's amendment "The Bee
    /// wallet's storage sign-in"). Answered [`Event::SignedIn`]. It takes
    /// over the room its request reserved for the message
    /// ([`Need::SignInRoom`]): the swarm thread moves the message into the
    /// vault's ask at once, and the room goes once the vault has answered,
    /// a cancelled ask's too. One whose message is past that room is
    /// refused, and its message dropped ([`Cx::sign_in`]).
    SignIn(SignInAsk),
    /// Memory for a storage sign-in's message before the machine builds it
    /// ([`Cx::sign_in_room`]), its charge the ask's, reserved first in,
    /// first out as any other: [`Event::Reserved`] once reserved. The
    /// request then holds it until its [`Need::SignIn`] takes it over, or
    /// until its answer.
    SignInRoom,
}

/// A storage sign-in for the vault ([`Need::SignIn`]): the message the
/// machine built, how main approved the request, and whether the agent held
/// the page's tab at the live facts just asked.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignInAsk {
    pub message: String,
    pub approval: Approval,
    pub agent: bool,
}

impl SignInAsk {
    /// What the ask holds of the swarm thread's memory: itself and its
    /// message's bytes. The page's nonce is bounded only by the request's
    /// frame, as main's, so a message can be nearly 1 MiB (design 0015,
    /// "The swarm thread's memory").
    pub fn charge(&self) -> usize {
        Self::charge_for(self.message.capacity())
    }

    /// The charge of an ask whose message will take `bytes`
    /// ([`crate::sign_in::len`]): the room to reserve before building it.
    pub fn charge_for(bytes: usize) -> usize {
        std::mem::size_of::<SignInAsk>().saturating_add(bytes)
    }
}

/// Why the vault didn't sign a storage sign-in ([`Event::SignedIn`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SignInRefusal {
    /// The vault is locked.
    Locked,
    /// The Bee wallet's address isn't the message's: another identity was
    /// unlocked since the machine read it (main's `NODE_KEY_MISMATCH`).
    OtherKey,
    /// The vault's own refusal: the page's storage grant doesn't cover it,
    /// the message isn't a storage sign-in for the page's origin, or the
    /// request ended. Its text.
    Refused(JsString),
}

/// A contract call the core reads for itself ([`Need::Chain`]): `eth_call`
/// of `data` at `to`, at the `latest` block, on chain `chain_id`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EthCall {
    pub chain_id: u64,
    pub to: [u8; 20],
    pub data: Vec<u8>,
}

/// The chain thread's answer to an [`EthCall`]: the call's return data and
/// whether the router verified it (main's `{ result, verified }`: a
/// verified source, not one Direct RPC or a quorum of one).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChainAnswer {
    pub result: Vec<u8>,
    pub verified: bool,
}

/// How long main has to answer a close ([`Need::Unsubscribe`]) before the
/// connection ends (design 0015's D16).
pub const CLOSE_BOUND_MS: u64 = 60_000;

impl Need {
    /// A close of subscription `id`, with its bound.
    pub(crate) fn close(id: JsString) -> Need {
        Need::Unsubscribe {
            id,
            answer_within_ms: CLOSE_BOUND_MS,
        }
    }
}

/// What the vault signs: a SOC over `span ‖ payload` with `identifier`,
/// under `key`. `hold` is SW-1's: from this ask until its answer, the
/// swarm thread defers every store change that could change the re-check
/// the machine just made for that key (design 0015, "SW-1 in the core").
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignSoc {
    pub key: SignKey,
    pub identifier: [u8; 32],
    pub span: u64,
    pub payload: Vec<u8>,
    pub hold: Option<JsString>,
    /// What the SOC is, the authorization's `soc` (0012, "A page's SOC").
    pub kind: SocKind,
    /// The owner the key must have: the request resolved it, and a rule
    /// approved it for that owner. The vault derives the key and signs
    /// nothing for another owner (a vault replaced since), answering
    /// [`Event::NotSigned`] (design 0015, "The rule's signer"). `None` for
    /// main's own SOC, whose owner its own check reads.
    pub expect: Option<[u8; 20]>,
}

/// A page's SOC: a feed write's update, or a raw single-owner chunk.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SocKind {
    Feed,
    Raw,
}

impl SocKind {
    pub fn as_str(self) -> &'static str {
        match self {
            SocKind::Feed => "feed",
            SocKind::Raw => "raw",
        }
    }
}

/// A signing key reference (design 0002): never key bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SignKey {
    BeeWallet,
    /// The counter's publisher key at this index (`m/44'/73406'/{index}'/0/0`).
    Publisher(u32),
    /// A site's own publisher key.
    SitePublisher(SiteKey),
}

/// What the vault answers with a site's encryption key
/// ([`Need::Encryption`]): never the key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Encryption {
    /// Its public key, compressed.
    Public([u8; 33]),
    /// What it shares with each key asked for, in their order.
    Secrets(Arc<SharedSecrets>),
}

/// What a site's encryption key shares with each key a page named
/// (`deriveSharedSecrets`), in the page's order: each shared point's x
/// coordinate (AGENTS.md rule 3, design 0001's "Secrets in memory").
///
/// Held in one buffer, sized before the first is added and never
/// reallocated, which is wiped when dropped, a request the guard refuses
/// included. Never printed, serialized or turned into a [`Value`]: the
/// request ends [`Outcome::Secrets`], and the daemon writes the hex
/// straight into the answer's own wiped buffer. No `Clone`: the events and
/// outcomes that carry it share it through an [`Arc`], so a clone of them
/// copies no secret.
pub struct SharedSecrets(Zeroizing<Vec<[u8; 32]>>);

impl SharedSecrets {
    /// Room for `count` secrets.
    pub fn with_capacity(count: usize) -> Self {
        SharedSecrets(Zeroizing::new(Vec::with_capacity(count)))
    }

    /// Adds the next secret, copied from where it was derived. False, and
    /// nothing added, once the room asked for is full: a reallocation
    /// would leave the earlier ones behind unwiped.
    #[must_use]
    pub fn push(&mut self, secret: &[u8; 32]) -> bool {
        if self.0.len() == self.0.capacity() {
            return false;
        }
        self.0.push(*secret);
        true
    }

    pub fn as_slice(&self) -> &[[u8; 32]] {
        &self.0
    }

    pub fn len(&self) -> usize {
        self.0.len()
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

/// Never the bytes: how many there are.
impl std::fmt::Debug for SharedSecrets {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "SharedSecrets({})", self.0.len())
    }
}

/// For tests' comparisons: every byte is compared, whatever differs first.
impl PartialEq for SharedSecrets {
    fn eq(&self, other: &Self) -> bool {
        self.0.len() == other.0.len()
            && self
                .0
                .iter()
                .flatten()
                .zip(other.0.iter().flatten())
                .fold(0u8, |differ, (a, b)| differ | (a ^ b))
                == 0
    }
}

impl Eq for SharedSecrets {}

/// A store write. A write can't be called back: once asked it is made,
/// and its answer is dropped if the machine no longer waits for it.
#[derive(Debug, Clone, PartialEq)]
pub enum StoreWrite {
    /// A change to `swarm-feeds.json`, made through SW-1's keeper
    /// ([`keeper::Keeper::change`]) and written durably before it is
    /// answered.
    Feeds(FeedChange),
    /// `publish-history.sqlite`'s statements, in order.
    History(Vec<Statement>),
    /// One `INSERT` into `publish-history.sqlite`, answered with the new
    /// row's rowid ([`Event::Inserted`]).
    HistoryInsert(Statement),
    /// A batch claim in the Swarm grants (#1416's `recordStorageBatch` and
    /// `removeStorageBatch`, which only `swarm_addBatch` makes), written
    /// through the grant store under its lock (D2) and answered
    /// [`Event::Claimed`].
    StorageClaim(ClaimChange),
}

/// A batch claim's change ([`StoreWrite::StorageClaim`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ClaimChange {
    /// `recordStorageBatch(key, batch, relay)`: `storage.batches[batch] = {
    /// relay, addedAt }` under the site's storage grant, at `added_at`
    /// (`Date.now()`). Refused (`false`) without the grant, for a batch map
    /// the file can't keep (`storage-batches-shape`), and, as the core
    /// writes it, for a batch another site claims: no claim is taken from
    /// another site.
    Record {
        key: JsString,
        /// 64 lowercase hex.
        batch: String,
        /// The relay's `href`, or none (`null`).
        relay: Option<String>,
        added_at: u64,
    },
    /// `removeStorageBatch(key, batch)`: from the site's entry, else from
    /// its parked claims.
    Remove { key: JsString, batch: String },
}

/// A GSOC search (`gsoc::Miner`): the first signer whose SOC address
/// shares `proximity` leading bits with `target`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MineJob {
    pub target: [u8; 32],
    pub identifier: [u8; 32],
    pub proximity: u32,
}

/// What the request asks of the swarm thread, in order.
#[derive(Debug, Clone, PartialEq)]
pub enum Effect {
    Ask(Ask),
    /// The machine no longer waits for this ask: send `cancel`. Its
    /// terminal answer still comes, and is taken.
    Cancel(AskId),
    /// Credit for a stream the machine took bytes of.
    Credit {
        id: AskId,
        bytes: usize,
    },
    /// The next part of a node call's streamed body (`swarm.body`'s answer
    /// to main, for call `id`): its head once main asked for it
    /// ([`Event::BodyOpen`]), then its bytes within main's window, then
    /// exactly one terminal, which the request sends itself, before it
    /// cancels the call when it ends; a body main asks for after the
    /// request ended gets its terminal (`cancelled`) at once.
    Body {
        id: AskId,
        out: BodyOut,
    },
}

/// Main's answer to an ask, or a part of it.
#[derive(Debug, Clone, PartialEq)]
pub enum Event {
    /// `shell.swarm_ready`'s `{ ok: true }` or `{ ok: false, reason }`.
    Ready(Result<(), JsString>),
    /// Its answer to [`ReadyCheck::Capabilities`]: the same, and
    /// `pss_history`.
    Capabilities {
        ready: Result<(), JsString>,
        /// The node has Ant's PSS mailbox, or while main can't tell yet,
        /// may have it.
        pss_history: bool,
    },
    /// A whole reply; for a streamed form, an error status (answered
    /// whole, its body at most 8 KiB).
    Reply(Reply),
    /// A streamed reply's head (a 2xx).
    Head(Head),
    /// The next bytes of a stream: a part's or a reply's.
    Data(Vec<u8>),
    End,
    Abort(Abort),
    /// `{ failed }`, before any reply.
    Failed(Failed),
    /// `invalid_argument` with its rule: main's grammar refused the call.
    Refused(Rule),
    /// The hashing pool's result.
    Hashed(JobDone),
    /// A part's head: its length.
    PartHead(u64),
    /// The vault's signature and the key's owner, or its refusal.
    Signed(Result<Signed, JsString>),
    /// The vault signed nothing: the key it derived has `owner`, not the
    /// owner the request named ([`SignSoc::expect`]; design 0015, "The
    /// rule's signer").
    NotSigned {
        owner: [u8; 20],
    },
    /// The store write's outcome: its failure's text.
    Written(Result<(), JsString>),
    /// A history insert's rowid, or its failure's text.
    Inserted(Result<i64, JsString>),
    /// The upload's turn.
    Turn,
    /// The memory [`Need::Reserve`] asked for is the request's.
    Reserved,
    /// Main's `swarm.body { for }` for a call whose body streams: the core
    /// sends the head, then the bytes within a window of
    /// [`node::WINDOW`], which [`Event::BodyCredit`] extends.
    BodyOpen,
    /// Main's credit on a streamed body.
    BodyCredit(usize),
    /// The mining lane's answer.
    Mined(Mined),
    /// The vault's answer to [`Need::Owner`]: the owner, `None` while the
    /// vault is locked, or the vault's failure.
    Owner(Result<Option<[u8; 20]>, JsString>),
    /// The vault's answer to [`Need::Ownership`].
    Ownership(Ownership),
    /// The vault's answer to [`Need::Encryption`]: `None` while the vault is
    /// locked, or the vault's failure.
    Encryption(Result<Option<Encryption>, JsString>),
    /// The topic is this request's ([`Need::Lock`]).
    Locked,
    /// The live facts ([`Need::Live`]).
    Live(Live),
    /// Main's answer to [`Need::Subscribe`]: `{ id }` once the
    /// subscription is open, or `{ failed }` with the registry's reason and
    /// message.
    Opened(Result<JsString, OpenFailed>),
    /// Main's answer to [`Need::Unsubscribe`]: closed, or already gone.
    Closed,
    /// The chain thread's answer to [`Need::Chain`], or the text of the
    /// error the read failed with (the router's, as main's would throw it).
    Chain(Result<ChainAnswer, JsString>),
    /// The vault's answer to [`Need::SignIn`]: the signature, `r ‖ s ‖ v`
    /// with `v` 27 or 28, or why it didn't sign.
    SignedIn(Result<[u8; 65], SignInRefusal>),
    /// A claim write's answer ([`StoreWrite::StorageClaim`]): whether the
    /// claim was recorded or removed, or the write's failure's text.
    Claimed(Result<bool, JsString>),
}

/// Whose key signs as an address, as `getFreedomSigningAddresses` tells
/// it: its Bee wallet's (the core's while the vault is unlocked, else
/// `vault-meta.json`'s), `vault-meta.json`'s user wallet's, and every
/// account's that `accounts.list` gives.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Ownership {
    /// One of Freedom's own.
    Freedom,
    /// None that is known, but not every address is (`complete: false`:
    /// the vault is locked and an account's or the Bee wallet's isn't
    /// stored, or the vault has no `vault-meta.json`).
    Unknown,
    /// None of Freedom's.
    Other,
    /// The list couldn't be read (it threw).
    Unread,
}

/// Why main's subscription didn't open (subscription-registry.js's
/// error): its `reason` (`too_many_subscriptions`,
/// `node_subscription_limit`, `establish_timeout`, `subscription_cancelled`,
/// `cancelled`, or none for a socket's own error) and its `message`, which
/// the method answers as `subscribeError` does.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OpenFailed {
    pub reason: Option<JsString>,
    pub message: JsString,
}

/// The answer to [`Need::Live`]: the page's live facts, read just before
/// an effect (design 0015's D1). The machine reads them in page-swarm.js's
/// order: `name`, then, for a request a site's rule approved, `agent` (and
/// the rule, from the world), then `live`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Live {
    /// The page's name still binds the request's key: 0012's
    /// `transport_key` check (page-swarm.js's `nameHolds`), made by the
    /// core's naming; `true` for a document whose key no name binds.
    pub name: bool,
    /// The document that sent the request is current and still under the
    /// key (page-documents.js's `holdsKey`): `approval.recheck`'s `live`.
    pub live: bool,
    /// The agent holds that document's tab (0012's `agent`):
    /// `approval.recheck`'s `agent`.
    pub agent: bool,
}

impl Live {
    /// page-swarm.js's `afterEffect` and the answers given only while the
    /// name answers: the name and the document's key, custody left out.
    pub fn holds(&self) -> bool {
        self.name && self.live
    }
}

/// A SOC signature.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Signed {
    pub signature: [u8; 65],
    pub owner: [u8; 20],
}

/// What a GSOC search found, or why there is no signer
/// ([`crate::mining::Lane`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mined {
    /// The signer's index from bee-js's first key.
    Found(u32),
    /// No signer within the search's cap (`gsoc_mining_failed`).
    Exhausted,
    /// The job's 15 s passed (`gsoc_mining_timeout`).
    Timeout,
    /// The site is over its new-topic budget (`topic_rate_limited`): the
    /// time until its oldest start leaves the window.
    RateLimited { retry_after_ms: u64 },
    /// The lane's queue is full for the site or in all (deviation `busy`).
    Busy,
    /// The job's batch didn't return within the watchdog's second
    /// (`gsoc_mining_failed`).
    Stuck,
    /// Two stuck lanes turned mining off until the core restarts
    /// (`gsoc_mining_failed`).
    Off,
}

pub use methods::read_data::{Job, JobDone};

/// How a request ended.
#[derive(Debug, Clone, PartialEq)]
pub enum Outcome {
    /// `{ result }`.
    Result(Value),
    /// `{ result: { sharedSecrets } }`, `deriveSharedSecrets`'s: the
    /// page's secrets, never a [`Value`]. The daemon writes each one's hex
    /// straight into the answer's wiped buffer.
    Secrets(Arc<SharedSecrets>),
    /// `{ error }`.
    Error(Failure),
    /// Cancelled by main or past its deadline: answered `cancelled`. Every
    /// open ask is cancelled and nothing more is asked, but for what the
    /// method still owes as it ends: an upload's history row ended
    /// `failed`, and a subscription main opened, or opens once its
    /// cancelled open answers, closed ([`Need::Unsubscribe`], which no
    /// cancel ends; its answer comes within its bound).
    Cancelled,
    /// Main broke the protocol: answered -32603 `Internal error`.
    Protocol(Protocol),
}

/// A subscription for main to open ([`Need::Subscribe`]): `kind` and the
/// 32-byte `key` it listens on (the GSOC address, or the PSS topic's
/// hash), and for PSS whether the node sweeps its mailbox for the topic's
/// earlier messages too (`history`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Subscription {
    pub kind: SubscriptionKind,
    pub key: [u8; 32],
    pub history: bool,
}

/// `gsoc` or `pss`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SubscriptionKind {
    Gsoc,
    Pss,
}

impl SubscriptionKind {
    pub fn as_str(self) -> &'static str {
        match self {
            SubscriptionKind::Gsoc => "gsoc",
            SubscriptionKind::Pss => "pss",
        }
    }
}

/// How main broke the protocol.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum Protocol {
    #[error("an answer to no open ask")]
    UnknownAsk,
    #[error("an answer of another kind than its ask")]
    WrongKind,
    #[error("a reply past its cap or outside the header bounds")]
    Bounds,
    #[error("a stream's second head")]
    SecondHead,
    #[error("stream data before the head")]
    BeforeHead,
    #[error("an empty data frame, or one past 65,536 bytes")]
    Frame,
    #[error("stream data past the credit given")]
    BeyondCredit,
    #[error("stream data past max_bytes")]
    PastMax,
    #[error("a part that isn't the length its params gave")]
    PartLength,
}

/// A method the core has no machine for: `swarm_unsubscribe`, which main
/// answers itself and never sends (design 0015, "Methods main calls").
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{0} has no machine in the core")]
pub struct NotBuilt(pub String);

pub(crate) enum Step {
    Wait,
    Done(Outcome),
}

/// A whole call's streamed body, as main has asked for it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum BodyState {
    /// The call's body is inline, or absent.
    None,
    /// It streams, and main hasn't asked for it yet.
    Waiting,
    Open,
}

/// What an open ask expects.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Kind {
    Ready,
    Capabilities,
    Whole {
        max: usize,
        body: BodyState,
    },
    Stream {
        max: u64,
        head: bool,
        received: u64,
        window: u64,
    },
    Hash,
    Part {
        head: bool,
        received: u64,
        window: u64,
    },
    Sign,
    Write,
    Insert,
    Claim,
    Turn,
    Reserve,
    Mine,
    Owner,
    Ownership,
    Encryption,
    Lock,
    Live,
    Subscribe,
    Unsubscribe,
    Chain,
    SignIn,
}

#[derive(Debug)]
struct Open {
    kind: Kind,
    cancelled: bool,
}

#[derive(Debug, Default)]
pub(crate) struct Asks {
    next: u64,
    open: BTreeMap<AskId, Open>,
    effects: Vec<Effect>,
}

impl Asks {
    fn push(&mut self, need: Need, charge: usize) -> AskId {
        self.next += 1;
        let id = AskId(self.next);
        let kind = match &need {
            Need::Ready(ReadyCheck::Capabilities) => Kind::Capabilities,
            Need::Ready(_) => Kind::Ready,
            Need::Node(call) if call.stream() => Kind::Stream {
                max: call.max_bytes as u64,
                head: false,
                received: 0,
                window: node::WINDOW,
            },
            Need::Node(call) => Kind::Whole {
                max: call.max_bytes,
                body: match call.body {
                    Some(Body::Stream { .. }) => BodyState::Waiting,
                    _ => BodyState::None,
                },
            },
            Need::Hash(_) => Kind::Hash,
            Need::Part(_) => Kind::Part {
                head: false,
                received: 0,
                window: node::WINDOW,
            },
            Need::Sign(_) => Kind::Sign,
            Need::Write(StoreWrite::HistoryInsert(_)) => Kind::Insert,
            Need::Write(StoreWrite::StorageClaim(_)) => Kind::Claim,
            Need::Write(_) => Kind::Write,
            Need::Upload => Kind::Turn,
            Need::Reserve => Kind::Reserve,
            Need::Mine(_) => Kind::Mine,
            Need::Owner(_) => Kind::Owner,
            Need::Ownership(_) => Kind::Ownership,
            Need::Encryption { .. } => Kind::Encryption,
            Need::Lock(_) | Need::StorageTurn(_) => Kind::Lock,
            Need::Live => Kind::Live,
            Need::Subscribe(_) => Kind::Subscribe,
            Need::Unsubscribe { .. } => Kind::Unsubscribe,
            Need::Chain(_) => Kind::Chain,
            Need::SignIn(_) => Kind::SignIn,
            Need::SignInRoom => Kind::Reserve,
        };
        self.open.insert(
            id,
            Open {
                kind,
                cancelled: false,
            },
        );
        self.effects.push(Effect::Ask(Ask { id, need, charge }));
        id
    }

    fn cancel(&mut self, id: AskId) {
        if let Some(open) = self.open.get_mut(&id)
            && !open.cancelled
        {
            open.cancelled = true;
            // Work on the hashing pool, a store write and a subscription's
            // close can't be called back; the answer is dropped when it
            // comes (a close's within its bound, or the connection ends).
            if !matches!(
                open.kind,
                Kind::Hash | Kind::Write | Kind::Insert | Kind::Claim | Kind::Unsubscribe
            ) {
                self.effects.push(Effect::Cancel(id));
            }
        }
    }

    fn cancel_all(&mut self) {
        let ids: Vec<AskId> = self.open.keys().copied().collect();
        for id in ids {
            self.cancel(id);
        }
    }

    /// Checks `event` against its ask, and closes the ask on its terminal
    /// answer: whether the machine had cancelled it, or how the answer
    /// breaks the protocol.
    fn admit(&mut self, id: AskId, event: &Event) -> Result<bool, Protocol> {
        let open = self.open.get_mut(&id).ok_or(Protocol::UnknownAsk)?;
        let terminal = match (&mut open.kind, event) {
            // Main refuses a call before any reply (`invalid_argument`): a
            // node call by its grammar, before its reply or its head; a
            // part request before the part's head. Main answers no other
            // ask that way.
            (
                Kind::Whole { .. }
                | Kind::Stream { head: false, .. }
                | Kind::Part { head: false, .. },
                Event::Refused(_),
            ) => true,
            (Kind::Ready, Event::Ready(_)) | (Kind::Capabilities, Event::Capabilities { .. }) => {
                true
            }
            (Kind::Whole { body, .. }, Event::BodyOpen) => {
                if *body != BodyState::Waiting {
                    return Err(Protocol::WrongKind);
                }
                *body = BodyState::Open;
                false
            }
            (Kind::Whole { body, .. }, Event::BodyCredit(bytes)) => {
                if *body != BodyState::Open {
                    return Err(Protocol::WrongKind);
                }
                if *bytes == 0 {
                    return Err(Protocol::Frame);
                }
                false
            }
            (Kind::Whole { max, .. }, Event::Reply(reply)) => {
                let cap = if reply.ok() { *max } else { node::ERROR_BODY };
                if !node::reply_in_bounds(reply.status, &reply.status_text, &reply.headers)
                    || reply.body.len() > cap
                {
                    return Err(Protocol::Bounds);
                }
                true
            }
            (Kind::Whole { .. }, Event::Failed(_)) => true,
            (Kind::Stream { head: false, .. }, Event::Reply(reply)) => {
                if reply.ok()
                    || !node::reply_in_bounds(reply.status, &reply.status_text, &reply.headers)
                    || reply.body.len() > node::ERROR_BODY
                {
                    return Err(Protocol::Bounds);
                }
                true
            }
            (Kind::Stream { head: false, .. }, Event::Failed(_)) => true,
            (Kind::Stream { head, .. }, Event::Head(h)) => {
                if *head {
                    return Err(Protocol::SecondHead);
                }
                if !(200..300).contains(&h.status)
                    || !node::reply_in_bounds(h.status, &h.status_text, &h.headers)
                {
                    return Err(Protocol::Bounds);
                }
                *head = true;
                false
            }
            (
                Kind::Stream {
                    max,
                    head,
                    received,
                    window,
                },
                Event::Data(bytes),
            ) => {
                if !*head {
                    return Err(Protocol::BeforeHead);
                }
                frame(bytes.len(), received, *window)?;
                if *received > *max {
                    return Err(Protocol::PastMax);
                }
                false
            }
            (
                Kind::Part {
                    head,
                    received,
                    window,
                },
                Event::Data(bytes),
            ) => {
                if !*head {
                    return Err(Protocol::BeforeHead);
                }
                frame(bytes.len(), received, *window)?;
                false
            }
            // A file's read error is a part's reason, never a node reply's.
            (Kind::Stream { .. }, Event::Abort(Abort::Unreadable(_))) => {
                return Err(Protocol::WrongKind);
            }
            (Kind::Stream { head, .. } | Kind::Part { head, .. }, Event::End | Event::Abort(_)) => {
                if !*head {
                    return Err(Protocol::BeforeHead);
                }
                true
            }
            (Kind::Part { head, .. }, Event::PartHead(_)) => {
                if *head {
                    return Err(Protocol::SecondHead);
                }
                *head = true;
                false
            }
            (Kind::Part { head: false, .. }, Event::Failed(_)) => true,
            (Kind::Hash, Event::Hashed(_))
            | (Kind::Sign, Event::Signed(_) | Event::NotSigned { .. })
            | (Kind::Write, Event::Written(_))
            | (Kind::Insert, Event::Inserted(_))
            | (Kind::Claim, Event::Claimed(_))
            | (Kind::Turn, Event::Turn)
            | (Kind::Reserve, Event::Reserved)
            | (Kind::Mine, Event::Mined(_))
            | (Kind::Owner, Event::Owner(_))
            | (Kind::Ownership, Event::Ownership(_))
            | (Kind::Encryption, Event::Encryption(_))
            | (Kind::Lock, Event::Locked)
            | (Kind::Live, Event::Live(_))
            | (Kind::Subscribe, Event::Opened(_))
            | (Kind::Unsubscribe, Event::Closed)
            | (Kind::Chain, Event::Chain(_))
            | (Kind::SignIn, Event::SignedIn(_)) => true,
            _ => return Err(Protocol::WrongKind),
        };
        let cancelled = open.cancelled;
        if terminal {
            self.open.remove(&id);
        }
        Ok(cancelled)
    }

    /// Main asked for the body of a call the machine had already cancelled
    /// (its `swarm.body` crossed the cancel): the body still gets its one
    /// terminal, `cancelled`, at once.
    fn terminate_body(&mut self, id: AskId, event: &Event) {
        if *event == Event::BodyOpen {
            self.effects.push(Effect::Body {
                id,
                out: BodyOut::Abort(BodyAbort::Cancelled),
            });
        }
    }

    fn credit(&mut self, id: AskId, bytes: usize) {
        if bytes == 0 {
            return;
        }
        if let Some(open) = self.open.get_mut(&id)
            && let Kind::Stream { window, .. } | Kind::Part { window, .. } = &mut open.kind
        {
            *window += bytes as u64;
            self.effects.push(Effect::Credit { id, bytes });
        }
    }
}

fn frame(len: usize, received: &mut u64, window: u64) -> Result<(), Protocol> {
    if len == 0 || len > node::MAX_FRAME {
        return Err(Protocol::Frame);
    }
    *received += len as u64;
    if *received > window {
        return Err(Protocol::BeyondCredit);
    }
    Ok(())
}

/// What a machine reaches while it handles one answer.
pub(crate) struct Cx<'a, W> {
    pub world: &'a mut W,
    /// `normalizeOrigin(key)`: the key the request reads and charges under.
    pub origin: &'a JsString,
    asks: &'a mut Asks,
}

impl<W: World> Cx<'_, W> {
    /// `getPermission(origin)`: the site has the connection grant.
    pub fn connected(&self) -> bool {
        self.world.connected(self.origin)
    }

    /// The site's ACT grant for `publisher` ([`World::act_grant`]).
    pub fn act_grant(&self, publisher: &[u8; 33]) -> bool {
        self.world.act_grant(self.origin, publisher)
    }

    /// `getReadBudget(origin).maxBytes`.
    pub fn max_bytes(&self) -> u64 {
        budgets::budget(self.connected()).max_bytes
    }

    /// `consumePermissionFreeReadBudget(origin, { requests, bytes })`.
    pub fn consume(&mut self, requests: u64, bytes: u64) -> Result<(), Failure> {
        let connected = self.connected();
        let now = self.world.now();
        self.world
            .budgets()
            .consume(self.origin, connected, now, requests, bytes)
    }

    /// `reservePermissionFreeReadBytes(origin, bytes)`.
    pub fn reserve(&mut self, bytes: u64) -> Result<(), Failure> {
        let connected = self.connected();
        let now = self.world.now();
        self.world
            .budgets()
            .reserve(self.origin, connected, now, bytes)
    }

    pub fn ready(&mut self, check: ReadyCheck) -> AskId {
        self.asks.push(Need::Ready(check), 0)
    }

    /// A whole node call, charged its form's cap.
    pub fn whole(&mut self, call: NodeCall) -> AskId {
        let charge = whole_charge(call.form);
        self.asks.push(Need::Node(call), charge)
    }

    /// A streamed read for the page that may hold `holds` bytes.
    pub fn stream(&mut self, call: NodeCall, holds: u64) -> AskId {
        let charge = stream_charge(usize::try_from(holds).unwrap_or(usize::MAX));
        self.asks.push(Need::Node(call), charge)
    }

    /// `readData`'s leaves: a streamed read that may hold `holds` bytes,
    /// with room beside them for one leaf's own chunk at a time
    /// ([`node::leaves_charge`]).
    pub fn stream_leaves(&mut self, call: NodeCall, holds: u64) -> AskId {
        let charge = node::leaves_charge(usize::try_from(holds).unwrap_or(usize::MAX));
        self.asks.push(Need::Node(call), charge)
    }

    /// A leaf's own chunk, in the room its leaves' stream reserved
    /// ([`Cx::stream_leaves`]), which the request keeps until its answer:
    /// its charge is 0, and the request has at most one out at a time
    /// (design 0015, "The swarm thread's memory").
    pub fn leaf_chunk(&mut self, call: NodeCall) -> AskId {
        self.asks.push(Need::Node(call), 0)
    }

    /// Work for the hashing pool. Its bytes are already held under the
    /// charge of the call that brought them.
    pub fn hash(&mut self, job: Job) -> AskId {
        self.asks.push(Need::Hash(job), 0)
    }

    pub fn credit(&mut self, id: AskId, bytes: usize) {
        self.asks.credit(id, bytes);
    }

    /// A payload part of the request's own params.
    pub fn part(&mut self, part: u32) -> AskId {
        self.asks.push(Need::Part(part), 0)
    }

    /// A streaming upload's turn, with its memory.
    pub fn turn(&mut self) -> AskId {
        self.asks.push(Need::Upload, UPLOAD_CHARGE)
    }

    /// `charge` of the swarm thread's memory, the request's until its
    /// answer has gone.
    pub fn hold_memory(&mut self, charge: usize) -> AskId {
        self.asks.push(Need::Reserve, charge)
    }

    /// A store write.
    pub fn write(&mut self, write: StoreWrite) -> AskId {
        self.asks.push(Need::Write(write), 0)
    }

    /// The next part of call `id`'s streamed body.
    pub fn body(&mut self, id: AskId, out: BodyOut) {
        self.asks.effects.push(Effect::Body { id, out });
    }

    /// The machine no longer waits for ask `id`.
    pub fn cancel(&mut self, id: AskId) {
        self.asks.cancel(id);
    }

    /// `getAutoApprove(origin, capability)`: the site's standing rule.
    pub fn auto_approve(&self, capability: Capability) -> bool {
        self.world.auto_approve(self.origin, capability)
    }

    /// The page's live facts (D1): the name's binding, the document's key
    /// and custody, asked just before an effect.
    pub fn live(&mut self) -> AskId {
        self.asks.push(Need::Live, 0)
    }

    /// Main opens a subscription for the request's document (D16).
    pub fn subscribe(&mut self, subscription: Subscription) -> AskId {
        self.asks.push(Need::Subscribe(subscription), 0)
    }

    /// Main closes subscription `id`, which it opened for this request.
    pub fn unsubscribe(&mut self, id: JsString) -> AskId {
        self.asks.push(Need::close(id), 0)
    }

    /// The vault: a key's owner.
    pub fn owner(&mut self, key: SignKey) -> AskId {
        self.asks.push(Need::Owner(key), 0)
    }

    /// The vault: whether one of Freedom's keys signs as `owner`.
    pub fn ownership(&mut self, owner: [u8; 20]) -> AskId {
        self.asks.push(Need::Ownership(owner), 0)
    }

    /// The vault: the site's encryption key ([`Need::Encryption`]).
    pub fn encryption(&mut self, keys: Option<Vec<[u8; 33]>>) -> AskId {
        self.asks.push(Need::Encryption { keys }, 0)
    }

    /// One of the core's own chain reads: an `eth_call` ([`Need::Chain`]).
    pub fn chain(&mut self, call: EthCall) -> AskId {
        self.asks.push(Need::Chain(call), 0)
    }

    /// The room for a storage sign-in's message, `bytes`, before the
    /// message is built ([`Need::SignInRoom`]): [`SignInAsk::charge_for`]
    /// of [`crate::sign_in::len`] of what [`crate::sign_in::build`] will
    /// write. Answered [`Event::Reserved`].
    pub fn sign_in_room(&mut self, bytes: usize) -> AskId {
        self.asks.push(Need::SignInRoom, bytes)
    }

    /// The vault: a storage sign-in's signature ([`Need::SignIn`]).
    ///
    /// **The caller holds the room first:** it asks
    /// [`Cx::sign_in_room`] for [`SignInAsk::charge_for`] of the message's
    /// [`crate::sign_in::len`], and builds the message
    /// ([`crate::sign_in::build`], which allocates exactly that) only once
    /// that ask is answered [`Event::Reserved`]; then it asks this, which
    /// takes the room over and goes to the vault at once. So the swarm
    /// thread never holds a message its memory doesn't count. A message
    /// whose [`SignInAsk::charge`] is past the room it holds is refused
    /// ([`SignInRefusal::Refused`]) and dropped, and the room goes with it.
    pub fn sign_in(&mut self, ask: SignInAsk) -> AskId {
        self.asks.push(Need::SignIn(ask), 0)
    }

    /// The site's turn among its storage adds and descriptions
    /// ([`Need::StorageTurn`]).
    pub fn storage_turn(&mut self) -> AskId {
        use sha2::Digest;
        let mut hash = sha2::Sha256::new();
        for unit in self.origin.units() {
            hash.update(unit.to_be_bytes());
        }
        let key: [u8; 32] = hash.finalize().into();
        self.asks.push(Need::StorageTurn(key), 0)
    }

    /// The topic's turn among the writes to it.
    pub fn lock(&mut self, topic: [u8; 32]) -> AskId {
        self.asks.push(Need::Lock(topic), 0)
    }

    /// A signature from the vault.
    pub fn sign(&mut self, soc: SignSoc) -> AskId {
        self.asks.push(Need::Sign(soc), 0)
    }

    /// `hasMessagingGrant(origin)`: the site's messaging grant (0012).
    pub fn messaging(&self) -> bool {
        self.world.messaging(self.origin)
    }

    /// A GSOC search on the mining lane.
    pub fn mine(&mut self, job: MineJob) -> AskId {
        self.asks.push(Need::Mine(job), crate::mining::JOB_CHARGE)
    }
}

/// The request's method, running.
enum Running {
    Capabilities(methods::access::Capabilities),
    ReadChunk(methods::chunk_reads::ReadChunk),
    ReadSoc(methods::chunk_reads::ReadSoc),
    ReadData(methods::read_data::ReadData),
    ReadFeed(methods::feed_read::ReadFeed),
    Publish(Box<methods::publish::Publish>),
    UploadStatus(methods::upload_status::UploadStatus),
    Signing(methods::signing::Signing),
    Encryption(methods::encryption::Encryption),
    CreateFeed(methods::create_feed::CreateFeed),
    FeedWrite(Box<methods::feed_write::FeedWrite>),
    SocWrite(methods::soc_write::SocWrite),
    SocPublish(methods::soc_publish::SocPublish),
    OpenAct(methods::open_act::OpenAct),
    Identity(methods::messaging::Identity),
    Pss(methods::messaging::SendPss),
    Gsoc(methods::messaging::SendGsoc),
    Subscribe(methods::messaging::Subscribe),
    StorageOwner(methods::storage::StorageOwner),
    StorageStatus(methods::storage::StorageStatus),
    Describe(methods::add_batch::Describe),
    DescribeFeed(methods::feed_write::Describe),
    Add(Box<methods::add_batch::Add>),
    SignIn(methods::storage::StorageSignIn),
}

impl Running {
    /// The terminal a stream the method writes still needs when the request
    /// ends without its machine: an opened upload body that hasn't ended
    /// ends `cancelled` (`internal` at a protocol error), exactly once
    /// (design 0015, "Streams").
    fn end(&mut self, outcome: &Outcome) -> Option<Effect> {
        match self {
            Running::Publish(m) => m.end(outcome),
            Running::FeedWrite(m) => m.terminal(outcome),
            _ => None,
        }
    }

    /// What a method still writes when the request ends without its
    /// machine (a cancel, the deadline, `busy`, a protocol error): an
    /// upload's history row ends `failed` (design 0015, "Deadlines and
    /// cancel"), at once, or once an insert in flight answers its rowid.
    fn closing(&self, outcome: &Outcome) -> Option<Closing> {
        match self {
            Running::Publish(m) => m.closing(outcome),
            Running::CreateFeed(m) => m.closing(outcome),
            Running::FeedWrite(m) => m.closing(outcome),
            Running::SocWrite(m) => m.closing(outcome),
            Running::SocPublish(m) => m.closing(outcome),
            Running::Subscribe(m) => m.closing(),
            _ => None,
        }
    }
}

/// A method's last write after the request's outcome.
pub(crate) enum Closing {
    /// The history insert `id` is in flight: its rowid is awaited, then
    /// the row is trimmed around and ended `failed` with `text`, at `now`.
    AfterInsert(AfterInsert),
    /// The history row is known: it ends `failed`, now.
    Row(RowEnd),
    /// The machine's own last write of the row is already in flight when
    /// the request ends: nothing more is asked unless it fails, and then
    /// the failed update with the write's error once, if a retry is left.
    InFlight(InFlight),
    /// Main opened subscription `id` for the request: it is closed.
    Unsubscribe(JsString),
    /// Main is opening a subscription (ask `id`): what it opens is closed
    /// once it answers.
    AfterOpen(AskId),
}

/// A row's last write the machine asked before the outcome, still open.
pub(crate) struct InFlight {
    /// The write's ask.
    pub id: AskId,
    pub row: i64,
    /// The clock for the retry's `completed_at`.
    pub now: u64,
    /// Whether a retry is left: not once the write is itself the retry.
    pub retry: bool,
}

/// The row an in-flight history insert makes, to end once it answers.
pub(crate) struct AfterInsert {
    pub id: AskId,
    pub text: JsString,
    pub now: u64,
}

/// A history row to end `failed` with `text`, at `now`.
pub(crate) struct RowEnd {
    pub row: i64,
    pub text: JsString,
    pub now: u64,
}

/// What the request still waits for after its outcome, for its history
/// row: one thing at a time.
enum After {
    /// The insert in flight: its rowid.
    Insert(AfterInsert),
    /// The row's failed update `id` (after the trim keeping the row, for a
    /// row whose insert was in flight), and, until it has been retried,
    /// the row to retry it on: a failed write is followed once by the
    /// failed update with the write's error (`history-retry`), the trim
    /// again first where it had one. A second failure is dropped.
    Write {
        id: AskId,
        retry: Option<(i64, u64, bool)>,
    },
    /// The subscription's open `id`: its `{ id }` is closed.
    Open(AskId),
}

impl After {
    /// What a method's [`Closing`] leaves the request waiting for after its
    /// outcome, asked now where it needs a write.
    fn of(asks: &mut Asks, slot: &mut Option<After>, closing: Option<Closing>) {
        match closing {
            Some(Closing::AfterInsert(after)) => *slot = Some(After::Insert(after)),
            Some(Closing::Row(end)) => After::end_row(asks, slot, end, false),
            Some(Closing::InFlight(write)) => {
                *slot = Some(After::Write {
                    id: write.id,
                    retry: write.retry.then_some((write.row, write.now, false)),
                });
            }
            Some(Closing::Unsubscribe(id)) => {
                asks.push(Need::close(id), 0);
            }
            Some(Closing::AfterOpen(id)) => *slot = Some(After::Open(id)),
            None => {}
        }
    }

    /// Ends a history row `failed` after the outcome (after the trim
    /// keeping it, with `trim`), keeping what its one retry needs.
    fn end_row(asks: &mut Asks, slot: &mut Option<After>, end: RowEnd, trim: bool) {
        if let Some(write) = methods::publish::row_failed(end.row, &end.text, end.now, trim) {
            let id = asks.push(Need::Write(write), 0);
            *slot = Some(After::Write {
                id,
                retry: Some((end.row, end.now, trim)),
            });
        }
    }

    /// An admitted answer after the outcome, for what the history row
    /// waits for: only its own terminal moves it on.
    fn answer(asks: &mut Asks, slot: &mut Option<After>, id: AskId, event: Event) {
        match (slot.take(), event) {
            (Some(After::Insert(insert)), Event::Inserted(Ok(row))) if insert.id == id => {
                let end = RowEnd {
                    row,
                    text: insert.text,
                    now: insert.now,
                };
                After::end_row(asks, slot, end, true);
            }
            // No row was made.
            (Some(After::Insert(insert)), Event::Inserted(Err(_))) if insert.id == id => {}
            // Opened as the request ended: closed at once.
            (Some(After::Open(open)), Event::Opened(Ok(subscription))) if open == id => {
                asks.push(Need::close(subscription), 0);
            }
            (Some(After::Open(open)), Event::Opened(Err(_))) if open == id => {}
            (Some(After::Write { id: write, retry }), Event::Written(result)) if write == id => {
                if let (Err(error), Some((row, now, trim))) = (result, retry)
                    && let Some(again) = methods::publish::row_failed(row, &error, now, trim)
                {
                    let id = asks.push(Need::Write(again), 0);
                    *slot = Some(After::Write { id, retry: None });
                }
            }
            (other, _) => *slot = other,
        }
    }
}

/// `swarm.describe`'s params check (`check: "params"`, design 0015's
/// amendment "A request's params before its prompt"): the refusal the
/// method's own request would give for its params, as its params alone
/// decide it (with the page's key and `now`, the wall clock in
/// milliseconds, for `swarm_signIn`), or `null` where they pass. Main asks
/// it once a site is connected and before any prompt, sheet or grant
/// write, so a request its own params refuse is refused with nothing asked
/// of the user. The method is read as [`Request::start`] reads it, a
/// missing or unknown one answered alike. A pure function of its inputs:
/// it reads no world, asks nothing and makes nothing. `swarm.request`
/// checks it all again.
pub fn check(call: &Call, now: u64) -> Outcome {
    let origin = JsString::from(normalize_origin(call.key.as_str()));
    let checked = method_of(&call.method).and_then(|method| {
        methods::check(&origin, now, method.as_str(), &call.params)
            .map(|()| Outcome::Result(Value::Null))
    });
    checked.unwrap_or_else(|outcome| outcome)
}

/// `executeSwarmMethod`'s checks of the method: a non-empty string, one
/// of [`KNOWN_METHODS`].
fn method_of(method: &Value) -> Result<JsString, Outcome> {
    let method = match method {
        Value::String(s) if !s.is_empty() => s.clone(),
        _ => {
            return Err(Outcome::Error(Failure::bare(
                INVALID_PARAMS,
                "Method is required",
            )));
        }
    };
    if !KNOWN_METHODS.iter().any(|m| method == *m) {
        return Err(Outcome::Error(Failure::bare(
            page::UNSUPPORTED_METHOD,
            crate::js::concat(&[&JsString::from("Unknown method: "), &method]),
        )));
    }
    Ok(method)
}

/// One `swarm.request`.
pub struct Request {
    origin: JsString,
    running: Option<Running>,
    asks: Asks,
    outcome: Option<Outcome>,
    /// After the outcome, what the history row still waits for: an insert
    /// in flight, or its failed update and that update's one retry.
    after: Option<After>,
}

impl Request {
    /// Starts the request: `executeSwarmMethod`'s checks of the method,
    /// then the method's machine, which validates its params in today's
    /// order and makes its first asks.
    pub fn start<W: World>(call: &Call, world: &mut W) -> Result<Request, NotBuilt> {
        let mut request = Request {
            origin: JsString::from(normalize_origin(call.key.as_str())),
            running: None,
            asks: Asks::default(),
            outcome: None,
            after: None,
        };
        let method = match method_of(&call.method) {
            Ok(method) => method,
            Err(outcome) => {
                request.outcome = Some(outcome);
                return Ok(request);
            }
        };
        let origin = request.origin.clone();
        let mut cx = Cx {
            world,
            origin: &origin,
            asks: &mut request.asks,
        };
        let params = &call.params;
        // The owner the user approved, for a request the user approved.
        let approved = call
            .approved_owner
            .filter(|_| call.approval == Some(Approval::User));
        use methods::soc_write;
        use methods::{access, chunk_reads, feed_read, publish, read_data, upload_status};
        use methods::{create_feed, encryption, feed_write, messaging, signing, soc_publish};
        let started = match method.as_str() {
            "swarm_requestAccess" => Err(access::request_access(&mut cx)),
            "swarm_getCapabilities" => {
                access::Capabilities::start(&mut cx).map(Running::Capabilities)
            }
            "swarm_listFeeds" => Err(access::list_feeds(&mut cx)),
            "swarm_readChunk" => {
                chunk_reads::ReadChunk::start(&mut cx, params).map(Running::ReadChunk)
            }
            "swarm_readSingleOwnerChunk" => {
                chunk_reads::ReadSoc::start(&mut cx, params).map(Running::ReadSoc)
            }
            "swarm_readData" => read_data::ReadData::start(&mut cx, params).map(Running::ReadData),
            "swarm_readFeedEntry" => {
                feed_read::ReadFeed::start(&mut cx, params).map(Running::ReadFeed)
            }
            "swarm_publishData" | "swarm_publishFiles" | "swarm_publishChunk" => {
                publish::Publish::start(&mut cx, method.as_str(), params, call.approval)
                    .map(|m| Running::Publish(Box::new(m)))
            }
            "swarm_getUploadStatus" => {
                upload_status::UploadStatus::start(&mut cx, params).map(Running::UploadStatus)
            }
            "swarm_getSigningIdentity" => {
                signing::Signing::start(&mut cx, call.approval).map(Running::Signing)
            }
            "swarm_getEncryptionKey" => {
                encryption::Encryption::key(&mut cx, call.approval).map(Running::Encryption)
            }
            "swarm_deriveSharedSecrets" => {
                encryption::Encryption::secrets(&mut cx, params, call.approval)
                    .map(Running::Encryption)
            }
            "swarm_createFeed" => {
                create_feed::CreateFeed::start(&mut cx, params, call.approval, approved)
                    .map(Running::CreateFeed)
            }
            "swarm_updateFeed" => {
                feed_write::FeedWrite::update(&mut cx, params, call.approval, approved)
                    .map(|m| Running::FeedWrite(Box::new(m)))
            }
            "swarm_writeFeedEntry" => {
                feed_write::FeedWrite::entry(&mut cx, params, call.approval, approved)
                    .map(|m| Running::FeedWrite(Box::new(m)))
            }
            "swarm_writeSingleOwnerChunk" => {
                soc_write::SocWrite::start(&mut cx, params, call.approval, approved)
                    .map(Running::SocWrite)
            }
            "swarm_publishSingleOwnerChunk" => {
                soc_publish::SocPublish::start(&mut cx, params, call.approval)
                    .map(Running::SocPublish)
            }
            "swarm_getMessagingIdentity" => {
                messaging::Identity::start(&mut cx).map(Running::Identity)
            }
            "swarm_openAct" => methods::open_act::OpenAct::start(&mut cx, params, call.approval)
                .map(Running::OpenAct),
            "swarm_sendPss" => {
                messaging::SendPss::start(&mut cx, params, call.approval).map(Running::Pss)
            }
            "swarm_sendGsoc" => {
                messaging::SendGsoc::start(&mut cx, params, call.approval).map(Running::Gsoc)
            }
            "swarm_subscribe" => {
                messaging::Subscribe::start(&mut cx, params, call.approval).map(Running::Subscribe)
            }
            "swarm_getStorageOwner" => {
                methods::storage::StorageOwner::start(&mut cx).map(Running::StorageOwner)
            }
            "swarm_getStorageStatus" => {
                methods::storage::StorageStatus::start(&mut cx).map(Running::StorageStatus)
            }
            "swarm_addBatch" => methods::add_batch::Add::start(&mut cx, params, call.approval)
                .map(|m| Running::Add(Box::new(m))),
            "swarm_signIn" => {
                methods::storage::StorageSignIn::start(&mut cx, params, call.approval)
                    .map(Running::SignIn)
            }
            other => return Err(NotBuilt(other.to_owned())),
        };
        match started {
            Ok(running) => request.running = Some(running),
            Err(outcome) => request.finish(outcome),
        }
        Ok(request)
    }

    /// `swarm.describe` (design 0015's amendments "an add's description",
    /// "a share's description" and "a feed write's publisher before its
    /// prompt"): what a prompt shows of a page's request before the user
    /// has answered it, under the call's key and params, or the refusal
    /// the request would get first. It is there for the methods whose
    /// prompt shows more than the page's own words (an add's batch, a
    /// share, the keys of a shared secret, a fixed feed's publisher), and
    /// for a sign-in's expiry, which main reads again while its prompt is
    /// open; any other is main's bug, answered -32603 `Internal error`.
    pub fn describe<W: World>(call: &Call, world: &mut W) -> Request {
        let mut request = Request {
            origin: JsString::from(normalize_origin(call.key.as_str())),
            running: None,
            asks: Asks::default(),
            outcome: None,
            after: None,
        };
        let method = match &call.method {
            Value::String(name) => name.as_str(),
            _ => "",
        };
        let origin = request.origin.clone();
        let mut cx = Cx {
            world,
            origin: &origin,
            asks: &mut request.asks,
        };
        let described = match method {
            "swarm_addBatch" => match methods::add_batch::Describe::start(&mut cx, &call.params) {
                Ok(machine) => {
                    request.running = Some(Running::Describe(machine));
                    return request;
                }
                Err(outcome) => Err(outcome),
            },
            "swarm_updateFeed" | "swarm_writeFeedEntry" => {
                match methods::feed_write::Describe::start(&mut cx, method, &call.params) {
                    Ok(machine) => {
                        request.running = Some(Running::DescribeFeed(machine));
                        return request;
                    }
                    Err(outcome) => Err(outcome),
                }
            }
            "swarm_openAct" => methods::open_act::describe(&cx, &call.params),
            "swarm_deriveSharedSecrets" => methods::encryption::describe(&cx, &call.params),
            "swarm_signIn" => methods::storage::describe_sign_in(&cx, &call.params),
            _ => Err(Failure::internal_error().into()),
        };
        request.finish(described.map_or_else(|outcome| outcome, Outcome::Result));
        request
    }

    /// Hands the request main's answer (or a part of it) to ask `id`.
    pub fn answer<W: World>(&mut self, world: &mut W, id: AskId, event: Event) {
        if self.outcome.is_some() {
            // Taken and dropped: the request has its answer. An ask stays
            // open until its own terminal answer (a reply, a stream's end
            // or abort, a failure), since what main holds for it is held
            // until then; heads and data before it are taken, never handed
            // to the method. An answer that breaks the protocol now
            // changes nothing. An insert that was in flight still gets its
            // row trimmed around and ended.
            let admitted = self.asks.admit(id, &event);
            if admitted.is_ok() && event == Event::BodyOpen {
                // A body main asked for after the request ended still gets
                // its one terminal.
                self.asks.effects.push(Effect::Body {
                    id,
                    out: BodyOut::Abort(BodyAbort::Cancelled),
                });
            }
            if admitted.is_ok() {
                self.after_answer(id, event);
            }
            return;
        }
        let cancelled = match self.asks.admit(id, &event) {
            Ok(admitted) => admitted,
            Err(protocol) => return self.finish(Outcome::Protocol(protocol)),
        };
        if cancelled {
            self.asks.terminate_body(id, &event);
            return;
        }
        let Some(running) = self.running.as_mut() else {
            return self.finish(Outcome::Protocol(Protocol::UnknownAsk));
        };
        let mut cx = Cx {
            world,
            origin: &self.origin,
            asks: &mut self.asks,
        };
        let step = match running {
            Running::Capabilities(m) => m.on(&mut cx, id, event),
            Running::ReadChunk(m) => m.on(&mut cx, id, event),
            Running::ReadSoc(m) => m.on(&mut cx, id, event),
            Running::ReadData(m) => m.on(&mut cx, id, event),
            Running::ReadFeed(m) => m.on(&mut cx, id, event),
            Running::Publish(m) => m.on(&mut cx, id, event),
            Running::UploadStatus(m) => m.on(&mut cx, id, event),
            Running::Signing(m) => m.on(&mut cx, id, event),
            Running::Encryption(m) => m.on(&mut cx, id, event),
            Running::CreateFeed(m) => m.on(&mut cx, id, event),
            Running::FeedWrite(m) => m.on(&mut cx, id, event),
            Running::SocWrite(m) => m.on(&mut cx, id, event),
            Running::SocPublish(m) => m.on(&mut cx, id, event),
            Running::OpenAct(m) => m.on(&mut cx, id, event),
            Running::Identity(m) => m.on(&mut cx, id, event),
            Running::Pss(m) => m.on(&mut cx, id, event),
            Running::Gsoc(m) => m.on(&mut cx, id, event),
            Running::Subscribe(m) => m.on(&mut cx, id, event),
            Running::StorageOwner(m) => m.on(&mut cx, id, event),
            Running::StorageStatus(m) => m.on(&mut cx, id, event),
            Running::Describe(m) => m.on(&mut cx, id, event),
            Running::DescribeFeed(m) => m.on(&mut cx, id, event),
            Running::Add(m) => m.on(&mut cx, id, event),
            Running::SignIn(m) => m.on(&mut cx, id, event),
        };
        if let Step::Done(outcome) = step {
            self.finish(outcome);
        }
    }

    /// Main cancelled the request, or its deadline passed: every open ask
    /// is cancelled and the request answers `cancelled`; what the method
    /// still owes as it ends is asked then ([`Outcome::Cancelled`]).
    pub fn cancel(&mut self) {
        if self.outcome.is_none() {
            self.finish(Outcome::Cancelled);
        }
    }

    /// A reservation that waited until the request's deadline: the request
    /// ends 4900 `busy` (deviation `busy`).
    pub fn busy(&mut self) {
        if self.outcome.is_none() {
            self.finish(Outcome::Error(Failure::busy()));
        }
    }

    fn finish(&mut self, outcome: Outcome) {
        let mut running = self.running.take();
        if let Some(terminal) = running.as_mut().and_then(|m| m.end(&outcome)) {
            self.asks.effects.push(terminal);
        }
        self.asks.cancel_all();
        let closing = running.and_then(|m| m.closing(&outcome));
        After::of(&mut self.asks, &mut self.after, closing);
        self.outcome = Some(outcome);
    }

    /// An admitted answer after the outcome, for what the history row
    /// waits for: only its own terminal moves it on.
    fn after_answer(&mut self, id: AskId, event: Event) {
        After::answer(&mut self.asks, &mut self.after, id, event);
    }

    /// The effects since the last call, in order.
    pub fn take_effects(&mut self) -> Vec<Effect> {
        std::mem::take(&mut self.asks.effects)
    }

    /// How the request ended, once it has.
    pub fn outcome(&self) -> Option<&Outcome> {
        self.outcome.as_ref()
    }

    /// Asks not yet answered, cancelled ones included.
    pub fn open_asks(&self) -> usize {
        self.asks.open.len()
    }

    /// The key the request reads and charges under.
    pub fn origin(&self) -> &JsString {
        &self.origin
    }
}

/// A step's outcome from a page error.
pub(crate) fn fail(failure: Failure) -> Step {
    Step::Done(Outcome::Error(failure))
}

/// A step's outcome from a result.
pub(crate) fn done(value: Value) -> Step {
    Step::Done(Outcome::Result(value))
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::panic)]

    use super::*;
    use crate::chunks::hex;
    use crate::stores::feeds::FeedStore;
    use crate::stores::manifests::Capability;

    struct Plain {
        now: u64,
        budgets: ReadBudgets,
        feeds: FeedStore,
        tags: TagOwners,
    }

    impl Reads for Plain {
        fn connected(&self, _key: &JsString) -> bool {
            true
        }
        fn messaging(&self, _key: &JsString) -> bool {
            false
        }
        fn storage(&self, _key: &JsString) -> bool {
            false
        }
        fn auto_approve(&self, _key: &JsString, _capability: Capability) -> bool {
            false
        }
        fn feeds(&self) -> &FeedStore {
            &self.feeds
        }
    }

    impl World for Plain {
        fn now(&self) -> u64 {
            self.now
        }
        fn act_grant(&self, _: &JsString, _: &[u8; 33]) -> bool {
            false
        }
        fn budgets(&mut self) -> &mut ReadBudgets {
            &mut self.budgets
        }
        fn tags(&mut self) -> &mut TagOwners {
            &mut self.tags
        }
        fn storage_batches(&self, _key: &JsString) -> Result<Vec<ClaimedBatch>, JsString> {
            Ok(Vec::new())
        }
        fn storage_batch_origin(&self, _batch_id: &str) -> Option<JsString> {
            None
        }
        fn rule_cover(&self, _: &JsString, _: Capability, _: &[u8; 20]) -> RuleCover {
            RuleCover::Off
        }
        fn admitted_rule(&self, _: &JsString, _: Capability, _: SignKey) -> AdmittedRule {
            AdmittedRule::Off
        }
    }

    fn world() -> Plain {
        Plain {
            now: 1000,
            budgets: ReadBudgets::new(),
            feeds: FeedStore::empty(),
            tags: TagOwners::new(),
        }
    }

    fn call(method: &str, params: Value) -> Call {
        Call {
            method: Value::str(method),
            params,
            key: JsString::from("https://a.example"),
            approval: None,
            approved_owner: None,
        }
    }

    /// The bytes of [`joined`]'s entry: three frames, past its stream's
    /// first window.
    const JOINED: usize = 3 * MAX_FRAME;

    /// `readFeedEntry` at index 0, past its update (a SOC that wraps the
    /// root of an entry of [`JOINED`] bytes): the request and its `bytes`
    /// ask.
    fn joined(w: &mut Plain) -> (Request, AskId) {
        let key = k256::ecdsa::SigningKey::from_slice(&[7; 32]).unwrap();
        let topic = [0xab; 32];
        let params = Value::object([
            ("topic", Value::str(&hex(&topic))),
            ("owner", Value::str(&hex(&fc_evm::address_of(&key)))),
            ("index", Value::int(0)),
        ]);
        let mut r = Request::start(&call("swarm_readFeedEntry", params), w).unwrap();
        let Some(Effect::Ask(ready)) = r.take_effects().pop() else {
            panic!("the ready check")
        };
        assert_eq!(ready.need, Need::Ready(ReadyCheck::Reachable));
        r.answer(w, ready.id, Event::Ready(Ok(())));
        let Some(Effect::Ask(ask)) = r.take_effects().pop() else {
            panic!("the update")
        };
        let id = fc_swarm::verify::feed_update_id(&topic, 0);
        let payload = [0x11; 64];
        let signed = fc_swarm::sign_soc(&key, &id, Some(JOINED as u64), &payload).unwrap();
        let soc = fc_swarm::soc::body(&id, &signed, &payload).unwrap();
        r.answer(
            w,
            ask.id,
            Event::Reply(Reply {
                status: 200,
                status_text: "OK".into(),
                headers: Vec::new(),
                body: soc,
            }),
        );
        let Some(Effect::Ask(ask)) = r.take_effects().pop() else {
            panic!("the stream")
        };
        let Need::Node(node) = &ask.need else {
            panic!("a node call")
        };
        assert_eq!(node.form, Form::Bytes);
        assert_eq!(node.max_bytes, JOINED);
        assert_eq!(ask.charge, stream_charge(JOINED));
        (r, ask.id)
    }

    fn head() -> Event {
        Event::Head(Head {
            status: 200,
            status_text: "OK".into(),
            headers: Vec::new(),
        })
    }

    /// A storage sign-in reserves its message's room before the message
    /// exists, and the sign-in takes that room over: a valid message whose
    /// nonce fills nearly the request's 1 MiB frame (main bounds the nonce
    /// only by its grammar) is charged at least its own bytes, by the room
    /// asked before it is built (design 0015, "The swarm thread's memory").
    #[test]
    fn a_sign_in_reserves_its_room_before_its_message() {
        use crate::sign_in::{SignIn, WebOrigin, build, len, read};
        let parts = SignIn {
            origin: WebOrigin::of("https://storage.example").unwrap(),
            address: "0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266".to_owned(),
            nonce: "a".repeat((1 << 20) - 1024),
            issued_at: "2026-11-29T12:00:00Z".to_owned(),
            expiration_time: None,
        };
        let mut w = world();
        let origin = JsString::from("https://storage.example");
        let mut asks = Asks::default();
        let mut cx = Cx {
            world: &mut w,
            origin: &origin,
            asks: &mut asks,
        };
        let room = SignInAsk::charge_for(len(&parts));
        let reserve = cx.sign_in_room(room);
        let Some(Effect::Ask(ask)) = asks.effects.pop() else {
            panic!("the room")
        };
        assert_eq!(
            (ask.id, &ask.need, ask.charge),
            (reserve, &Need::SignInRoom, room)
        );
        // Answered as a reservation.
        assert_eq!(asks.admit(reserve, &Event::Reserved), Ok(false));
        // Built once reserved, within the room to the byte.
        let message = build(&parts);
        assert!(read(&message).is_some());
        assert!(message.len() > (1 << 20) - 1024, "{}", message.len());
        let mut cx = Cx {
            world: &mut w,
            origin: &origin,
            asks: &mut asks,
        };
        let sign_in = SignInAsk {
            message,
            approval: Approval::User,
            agent: false,
        };
        assert_eq!(sign_in.charge(), room);
        let id = cx.sign_in(sign_in);
        let Some(Effect::Ask(ask)) = asks.effects.pop() else {
            panic!("the sign-in")
        };
        // The room carries it: the ask asks no memory of its own.
        assert!(matches!(ask.need, Need::SignIn(_)));
        assert_eq!((ask.id, ask.charge), (id, 0));
    }

    /// The secrets never grow their buffer, which would leave the earlier
    /// ones in the old one unwiped; they print as their count; they compare
    /// by their bytes; and an event or outcome cloned shares them.
    #[test]
    fn shared_secrets_stay_in_their_one_buffer() {
        let mut secrets = SharedSecrets::with_capacity(2);
        let room = secrets.0.capacity();
        let at = secrets.as_slice().as_ptr();
        for n in 0..room {
            assert!(secrets.push(&[n as u8; 32]));
        }
        assert!(!secrets.push(&[0xee; 32]));
        assert_eq!((secrets.len(), secrets.0.capacity()), (room, room));
        assert_eq!(secrets.as_slice().as_ptr(), at);
        assert_eq!(secrets.as_slice()[1], [1; 32]);

        let shared = Arc::new(secrets);
        let event = Event::Encryption(Ok(Some(Encryption::Secrets(Arc::clone(&shared)))));
        let printed = format!("{event:?} {:?}", Outcome::Secrets(Arc::clone(&shared)));
        assert_eq!(
            printed,
            format!(
                "Encryption(Ok(Some(Secrets(SharedSecrets({room}))))) Secrets(SharedSecrets({room}))"
            )
        );
        let Event::Encryption(Ok(Some(Encryption::Secrets(cloned)))) = event.clone() else {
            panic!("{event:?}");
        };
        assert!(Arc::ptr_eq(&cloned, &shared));

        let mut other = SharedSecrets::with_capacity(room);
        for n in 0..room {
            let mut secret = [n as u8; 32];
            if n + 1 == room {
                secret[31] ^= 1;
            }
            assert!(other.push(&secret));
        }
        assert_ne!(*shared, other);
        let mut same = SharedSecrets::with_capacity(room);
        for secret in shared.as_slice() {
            assert!(same.push(secret));
        }
        assert_eq!(*shared, same);
    }

    #[test]
    fn answers_are_read_strictly() {
        let mut w = world();
        let (mut r, id) = joined(&mut w);
        r.answer(&mut w, AskId(99), Event::End);
        assert_eq!(r.outcome(), Some(&Outcome::Protocol(Protocol::UnknownAsk)));

        let (mut r, id2) = joined(&mut w);
        assert_eq!(id, id2);
        r.answer(&mut w, id, Event::Data(vec![1]));
        assert_eq!(r.outcome(), Some(&Outcome::Protocol(Protocol::BeforeHead)));

        let (mut r, _) = joined(&mut w);
        r.answer(&mut w, id, head());
        r.answer(&mut w, id, Event::Data(vec![0; MAX_FRAME + 1]));
        assert_eq!(r.outcome(), Some(&Outcome::Protocol(Protocol::Frame)));

        let (mut r, _) = joined(&mut w);
        r.answer(&mut w, id, Event::Ready(Ok(())));
        assert_eq!(r.outcome(), Some(&Outcome::Protocol(Protocol::WrongKind)));
    }

    #[test]
    fn credit_follows_what_the_machine_takes() {
        let mut w = world();
        let (mut r, id) = joined(&mut w);
        r.answer(&mut w, id, head());
        // Past the first window (two frames): each frame credited back as
        // the machine takes it.
        for _ in 0..JOINED / MAX_FRAME {
            r.answer(&mut w, id, Event::Data(vec![7; MAX_FRAME]));
            assert_eq!(
                r.take_effects(),
                vec![Effect::Credit {
                    id,
                    bytes: MAX_FRAME
                }]
            );
        }
        r.answer(&mut w, id, Event::End);
        let Some(Outcome::Result(value)) = r.outcome() else {
            panic!("{:?}", r.outcome())
        };
        assert_eq!(value.get("index"), &Value::int(0));
        assert_eq!(value.get("nextIndex"), &Value::int(1));
    }

    #[test]
    fn a_cancel_ends_it_and_drops_what_comes_after() {
        let mut w = world();
        for terminal in [Event::End, Event::Abort(Abort::Cancelled)] {
            let (mut r, id) = joined(&mut w);
            r.cancel();
            assert_eq!(r.take_effects(), vec![Effect::Cancel(id)]);
            assert_eq!(r.outcome(), Some(&Outcome::Cancelled));
            // What was in flight is taken, and the ask stays open, until
            // its terminal answer.
            assert_eq!(r.open_asks(), 1);
            r.answer(&mut w, id, head());
            assert_eq!(r.open_asks(), 1);
            r.answer(&mut w, id, Event::Data(vec![1; 10]));
            assert_eq!(r.open_asks(), 1);
            assert!(r.take_effects().is_empty(), "no credit after the outcome");
            r.answer(&mut w, id, terminal);
            assert_eq!(r.open_asks(), 0);
            assert_eq!(r.outcome(), Some(&Outcome::Cancelled));
            r.busy();
            assert_eq!(r.outcome(), Some(&Outcome::Cancelled));
        }
        // A whole call cancelled before its reply closes on the reply.
        let (mut r, id) = joined(&mut w);
        r.cancel();
        r.answer(&mut w, id, Event::Failed(Failed::Error));
        assert_eq!(r.open_asks(), 0);

        let (mut r, _) = joined(&mut w);
        r.busy();
        assert_eq!(r.outcome(), Some(&Outcome::Error(Failure::busy())));
    }

    #[test]
    fn a_stopped_node_answers_the_references_text() {
        let mut w = world();
        let (mut r, id) = joined(&mut w);
        r.answer(&mut w, id, Event::Failed(Failed::Stopped));
        assert_eq!(
            r.outcome(),
            Some(&Outcome::Error(Failure::internal(
                "Swarm node is not ready"
            )))
        );
    }

    /// The latest entry's lookup is read whole, so a node that answers it
    /// with more than a chunk (one that ignores `swarm-only-root-chunk`)
    /// fails the read (deviation `reply-bounds`).
    #[test]
    fn a_lookup_past_its_cap_fails_the_read() {
        let mut w = world();
        let params = Value::object([
            ("topic", Value::str(&"ab".repeat(32))),
            ("owner", Value::str(&"cd".repeat(20))),
        ]);
        let mut r = Request::start(&call("swarm_readFeedEntry", params), &mut w).unwrap();
        let Some(Effect::Ask(ready)) = r.take_effects().pop() else {
            panic!("the ready check")
        };
        r.answer(&mut w, ready.id, Event::Ready(Ok(())));
        let Some(Effect::Ask(lookup)) = r.take_effects().pop() else {
            panic!("the lookup")
        };
        assert!(matches!(&lookup.need, Need::Node(call) if call.form == Form::FeedHead));
        r.answer(&mut w, lookup.id, Event::Failed(Failed::TooLarge));
        assert_eq!(
            r.outcome(),
            Some(&Outcome::Error(Failure::internal(
                "Swarm node reply too large"
            )))
        );
    }

    #[test]
    fn main_refuses_only_a_call_before_its_reply() {
        let mut w = world();
        // A ready check is never refused by a grammar rule.
        let params = Value::object([("reference", Value::str(&"ab".repeat(32)))]);
        let mut r = Request::start(&call("swarm_readChunk", params), &mut w).unwrap();
        let Some(Effect::Ask(ready)) = r.take_effects().pop() else {
            panic!("the ready check")
        };
        r.answer(&mut w, ready.id, Event::Refused(Rule::Value));
        assert_eq!(r.outcome(), Some(&Outcome::Protocol(Protocol::WrongKind)));
        // A stream past its head is no call main can refuse any more.
        let (mut r, id) = joined(&mut w);
        r.answer(&mut w, id, head());
        r.answer(&mut w, id, Event::Refused(Rule::Value));
        assert_eq!(r.outcome(), Some(&Outcome::Protocol(Protocol::WrongKind)));
    }

    /// `validateEmptyOptions` over bytes: a `Buffer`'s and a
    /// `Uint8Array`'s own keys are their indices; an `ArrayBuffer` has none.
    #[test]
    fn options_that_are_bytes_have_javascripts_keys() {
        use crate::value::{Bytes, BytesKind, Source};

        let mut w = world();
        for (kind, len, refused) in [
            (BytesKind::Buffer, 1, true),
            (BytesKind::Uint8Array, 1, true),
            (BytesKind::ArrayBuffer, 1, false),
            (BytesKind::Buffer, 0, false),
        ] {
            let options = Value::Bytes(Bytes {
                len,
                kind,
                source: Source::Inline(vec![1; len as usize]),
                data: false,
            });
            let params = Value::object([
                ("reference", Value::str(&"ab".repeat(32))),
                ("options", options),
            ]);
            let mut r = Request::start(&call("swarm_readChunk", params), &mut w).unwrap();
            if refused {
                assert_eq!(
                    r.outcome(),
                    Some(&Outcome::Error(Failure::invalid_params_with(
                        "Unsupported option: 0",
                        "unsupported_option",
                        vec![("option", Value::str("0"))],
                    ))),
                    "{kind:?}"
                );
            } else {
                assert_eq!(r.outcome(), None, "{kind:?}");
                let effects = r.take_effects();
                assert!(
                    matches!(
                        &effects[..],
                        [Effect::Ask(Ask {
                            need: Need::Ready(ReadyCheck::Reachable),
                            ..
                        })]
                    ),
                    "{kind:?}: {effects:?}"
                );
            }
        }
    }

    #[test]
    fn a_refused_call_is_an_internal_error() {
        let mut w = world();
        let (mut r, id) = joined(&mut w);
        r.answer(&mut w, id, Event::Refused(Rule::Value));
        assert_eq!(
            r.outcome(),
            Some(&Outcome::Error(Failure::internal_error()))
        );
    }

    #[test]
    fn the_method_comes_first() {
        let mut w = world();
        let r = Request::start(&call("", Value::Undefined), &mut w).unwrap();
        assert_eq!(
            r.outcome(),
            Some(&Outcome::Error(Failure::bare(-32602, "Method is required")))
        );
        let r = Request::start(&call("toString", Value::Undefined), &mut w).unwrap();
        assert_eq!(
            r.outcome(),
            Some(&Outcome::Error(Failure::bare(
                4200,
                "Unknown method: toString"
            )))
        );
        assert_eq!(
            Request::start(&call("swarm_unsubscribe", Value::Undefined), &mut w).err(),
            Some(NotBuilt("swarm_unsubscribe".into()))
        );
    }

    /// Every method the provider knows is classed once, a read or a
    /// change (freedom-core #697), and nothing else is: a new method fails
    /// here until it is.
    #[test]
    fn every_known_method_is_a_read_or_a_change() {
        for method in KNOWN_METHODS {
            let classed = usize::from(READ_METHODS.contains(&method))
                + usize::from(CHANGE_METHODS.contains(&method));
            assert_eq!(classed, 1, "{method}");
        }
        for method in READ_METHODS.iter().chain(CHANGE_METHODS.iter()) {
            assert!(KNOWN_METHODS.contains(method), "{method}");
        }
    }
}
