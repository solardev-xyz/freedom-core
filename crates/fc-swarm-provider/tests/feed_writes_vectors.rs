//! The feed and SOC writes against vectors/swarm.json (design 0015, SWM-3
//! part 3c): every `methods` case of `createFeed`, `updateFeed`,
//! `writeFeedEntry`, `writeSingleOwnerChunk` and `getSigningIdentity` but
//! the ones [`LEFT_OUT`] names; the `stamps` and `errors` cases these
//! machines reach (a feed write's batch choice, the SOC upload's error
//! texts, a bee-js upload's and an explicit index's); and SW-1's
//! interleaving gate on the machine.
//!
//! **What the core sees.** Each step went through main's page dispatcher,
//! which recorded what it handed the service (`service`: the key and how
//! main approved it). Before the hand-off main made its own writes, which
//! the core makes for it from SWM-6 on (`swarm.identities`): a feed
//! prompt's pick of identity and the feed grant (`grantFeedIdentity`), an
//! "always allow" rule, an unlock; then the case's `at_execute` changes
//! (the vault locked, the feed grant or the connection revoked). The test
//! replays them on the core's store, through SW-1's keeper, as the swarm
//! thread will.
//!
//! **Main, the vault and the node.** A scripted swarm thread answers the
//! core's asks: the publish readiness from the case; the vault's owners and
//! signatures from keys.json's test keys, refusing while locked; main's
//! recheck before each effect from the case's custody and the node's
//! scripted world changes; the store writes through the keeper and SQLite;
//! a node over the case's declarative `node` (the generator's own answers:
//! rules first, then the probes, the stored chunks and feeds, and the
//! uploads stored as a node stores them), held to main's rules. Upload
//! bodies stream under main's credit, and a part's bytes under the core's.
//!
//! **What is checked,** each step: the result or error (the case's `core`
//! where a deviation changes it); the core's node calls against the
//! grammar's honest scenario for the step, exactly, query, headers and
//! bodies included (the signature in `sig` is the vault's, so the
//! reference's own); the calls against the row's ready check, forms and
//! counts; each call's charge; the signatures the vault made against the
//! step's `sign_soc` events (key, identifier, payload, span, the
//! authorization); one recheck for each `effect` event and one ready check
//! for each `readiness` event. Each case: `swarm-feeds.json`'s text after,
//! and the history's rows (`getEntries()`).

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use std::collections::{BTreeMap, BTreeSet, HashSet, VecDeque};

use common::write_node::{WorldChange, WriteNode, WriteRule};
use common::*;
use fc_json::index::{Index, Kind, Value as V};
use fc_json::{JsString, JsValue};
use fc_swarm::verify;
use fc_swarm_provider::budgets::ReadBudgets;
use fc_swarm_provider::machine::keeper::{ChangeAnswer, ChangeError, HoldId, Keeper, Ran, Ticket};
use fc_swarm_provider::machine::node::{BodyOut, WINDOW};
use fc_swarm_provider::machine::{
    AdmittedRule, Approval, Ask, AskId, Body, Call, Effect, Event, Failed, Failure, Form, Live,
    Need, NodeCall, Outcome, Reads, ReadyCheck, Reply, Request, RuleCover, SignKey, SignSoc,
    Signed, StoreWrite, TagOwners, UPLOAD_CHARGE, World, whole_charge,
};
use fc_swarm_provider::stores::feeds::{FeedChange, FeedStore, Source};
use fc_swarm_provider::stores::history::{self, Bind, Cell, Statement};
use fc_swarm_provider::stores::manifests::Capability;
use fc_swarm_provider::value::Value;

/// The methods this part's machines answer: the feeds and SOC writes, and
/// the site's encryption key under the same grant.
const FIVE: [&str; 7] = [
    "swarm_createFeed",
    "swarm_updateFeed",
    "swarm_writeFeedEntry",
    "swarm_writeSingleOwnerChunk",
    "swarm_getSigningIdentity",
    "swarm_getEncryptionKey",
    "swarm_deriveSharedSecrets",
];

/// Cases of the five methods this test doesn't play, each with why. The
/// test fails on any case of the five it neither plays nor names here.
const LEFT_OUT: &[(&str, &str)] = &[(
    "write-soc-no-page",
    "`executeSwarmMethod` called with no page (`page: false`) reaches `pageSocSigner`'s refusal \
         after the history row; the core's `swarm.request` is always a page's (0011), so no raw \
         SOC reaches it without one, and main's own SOCs (`swarm.feed`) sign only feed updates \
         under the Bee wallet key",
)];

/// The deviations a case of the five marks, and what the core answers.
fn core_answer(deviation: &str, core: V<'_, '_>) -> Want {
    if let Some(want) = shared_answer(deviation, core) {
        return want;
    }
    let text = string(core);
    match deviation {
        "index-probe" => assert_eq!(
            text,
            "feed_head with swarm-only-root-chunk instead of the whole latest payload; the same index"
        ),
        "feed-wrap-root" => assert!(
            text == "the same index; the SOC wraps the core's own root, with no GET /chunks"
                || text == "the SOC wraps the core's own root, with no GET /chunks",
            "{text}"
        ),
        "stamps-one-read" => assert_eq!(text, "one GET /stamps; the same error"),
        other => panic!("a deviation this part doesn't answer: {other}"),
    }
    Want::Reference
}

// ---------------------------------------------------------------------------
// The world the machines read.

struct WriteWorld {
    now: u64,
    grants: BTreeSet<JsString>,
    /// `(key, capability)` pairs whose auto-approve rule is on.
    rules: BTreeSet<(JsString, String)>,
    keeper: Keeper,
    budgets: ReadBudgets,
    /// Agent custody, as main reads it live.
    custody: bool,
    /// The page's name still answers and its document holds its key.
    live: bool,
    tags: TagOwners,
    /// The live facts asked ([`Need::Live`]): one in each effect's guard,
    /// one before each signature, one before a write's record.
    guards: std::cell::Cell<usize>,
    /// Whether the rule covers a write's signer, where a test says; else
    /// the reference's rule, which covers whatever signer the site has.
    cover: Option<RuleCover>,
    /// The rule as a request finds it when it comes, where a test says;
    /// else the reference's, on for the owner of the key the write signs
    /// with.
    admitted: Option<AdmittedRule>,
}

impl Reads for WriteWorld {
    fn connected(&self, key: &JsString) -> bool {
        self.grants.contains(key)
    }
    fn messaging(&self, _key: &JsString) -> bool {
        false
    }
    fn storage(&self, _key: &JsString) -> bool {
        false
    }
    fn auto_approve(&self, key: &JsString, capability: Capability) -> bool {
        self.rules
            .contains(&(key.clone(), capability.key().to_owned()))
    }
    fn feeds(&self) -> &FeedStore {
        self.keeper.store()
    }
}

impl World for WriteWorld {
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
    fn storage_batches(
        &self,
        _key: &JsString,
    ) -> Result<Vec<fc_swarm_provider::machine::ClaimedBatch>, JsString> {
        Ok(Vec::new())
    }
    fn storage_batch_origin(&self, _batch_id: &str) -> Option<JsString> {
        None
    }
    fn admitted_rule(
        &self,
        key: &JsString,
        capability: Capability,
        signer: SignKey,
    ) -> AdmittedRule {
        match self.admitted {
            Some(admitted) => admitted,
            None if self.auto_approve(key, capability) => {
                common::test_owner(signer).map_or(AdmittedRule::Unbound, AdmittedRule::Owner)
            }
            None => AdmittedRule::Off,
        }
    }
    fn rule_cover(&self, key: &JsString, capability: Capability, _owner: &[u8; 20]) -> RuleCover {
        match self.cover {
            Some(cover) => cover,
            None if self.auto_approve(key, capability) => RuleCover::Covers,
            None => RuleCover::Off,
        }
    }
}

impl WriteWorld {
    /// Main's answer to [`Need::Live`], as the synchronous reads it
    /// replaces read the world, counted.
    fn live(&self) -> Live {
        self.guards.set(self.guards.get() + 1);
        Live {
            name: self.live,
            live: self.live,
            agent: self.custody,
        }
    }

    fn new(now: u64, feeds: FeedStore) -> WriteWorld {
        WriteWorld {
            now,
            grants: BTreeSet::new(),
            rules: BTreeSet::new(),
            keeper: Keeper::new(feeds),
            budgets: ReadBudgets::new(),
            custody: false,
            live: true,
            tags: TagOwners::new(),
            guards: std::cell::Cell::new(0),
            cover: None,
            admitted: None,
        }
    }

    fn of(case: V<'_, '_>) -> WriteWorld {
        let feeds = case
            .get("feeds")
            .filter(|f| f.kind() == Kind::String)
            .map(string);
        let store = match &feeds {
            Some(text) => FeedStore::load(Some(text.as_bytes()), 0, |_| false).store,
            None => FeedStore::empty(),
        };
        let mut world = WriteWorld::new(number(get(case, "clock")) as u64, store);
        for (key, grant) in get(case, "grants").members() {
            let key = js(key);
            world.grants.insert(key.clone());
            if let Some(rules) = grant.get("autoApprove") {
                for (capability, on) in rules.members() {
                    if on.kind() == Kind::True {
                        world.rules.insert((key.clone(), string(capability)));
                    }
                }
            }
        }
        world
    }
}

// ---------------------------------------------------------------------------
// The vault: keys.json's test keys, counting signatures.

struct Vault<'k> {
    keys: &'k Keys,
    unlocked: bool,
    signed: Vec<SignSoc>,
    /// The vault replaced with another seed: every key now derives this
    /// owner, and the vault signs nothing a request expects of another, as
    /// the daemon's does (design 0015, "The rule's signer").
    replaced: Option<[u8; 20]>,
}

impl Vault<'_> {
    fn key(&self, key: SignKey) -> &k256::ecdsa::SigningKey {
        match key {
            SignKey::BeeWallet => &self.keys.bee,
            SignKey::Publisher(index) => &self.keys.publishers[&u64::from(index)],
            SignKey::SitePublisher(key) => self.keys.site(key),
        }
    }

    fn owner(&self, key: SignKey) -> Event {
        Event::Owner(Ok(self.unlocked.then(|| fc_evm::address_of(self.key(key)))))
    }

    /// The site's encryption key's answer, from keys.json.
    fn encryption(&self, site: &str, keys: Option<&[[u8; 33]]>) -> Event {
        Event::Encryption(Ok(self.unlocked.then(|| self.keys.encryption(site, keys))))
    }

    fn sign(&mut self, soc: &SignSoc) -> Event {
        if !self.unlocked {
            return Event::Signed(Err(JsString::from("Vault is locked")));
        }
        // As the daemon's vault: the owner of the key it would sign with
        // (another seed's, where a test replaced the vault), compared with
        // the owner the request expects, on every request.
        let actual = self
            .replaced
            .unwrap_or_else(|| fc_evm::address_of(self.key(soc.key)));
        if let Some(expect) = soc.expect
            && actual != expect
        {
            return Event::NotSigned { owner: actual };
        }
        self.signed.push(soc.clone());
        let signed = fc_swarm::sign_soc(
            self.key(soc.key),
            &soc.identifier,
            Some(soc.span),
            &soc.payload,
        )
        .unwrap();
        Event::Signed(Ok(Signed {
            signature: signed.signature,
            owner: signed.owner,
        }))
    }
}

/// Main's answer to a whole call, under main's rules: an error status
/// whole with at most 8 KiB of body, a 2xx past `max_bytes` failed
/// `too_large`, the headers the core reads forwarded.
fn whole_answer(spec: &ReplySpec, call: &NodeCall) -> Vec<Event> {
    if spec.hang_up {
        return vec![Event::Failed(Failed::Error)];
    }
    let mut headers: Vec<(String, String)> = spec
        .headers
        .iter()
        .filter(|(k, _)| READ_HEADERS.contains(&k.as_str()))
        .cloned()
        .collect();
    if !(200..300).contains(&spec.status) {
        let mut body = spec.body.clone();
        body.truncate(8192);
        return vec![Event::Reply(Reply {
            status: spec.status,
            status_text: spec.status_text.clone(),
            headers,
            body,
        })];
    }
    if spec.body.len() > call.max_bytes {
        return vec![Event::Failed(Failed::TooLarge)];
    }
    headers.push(("content-length".to_owned(), spec.body.len().to_string()));
    vec![Event::Reply(Reply {
        status: spec.status,
        status_text: spec.status_text.clone(),
        headers,
        body: spec.body.clone(),
    })]
}

// ---------------------------------------------------------------------------
// The swarm thread, scripted.

/// A part main streams to the core.
struct PartStream {
    id: AskId,
    data: Vec<u8>,
    sent: usize,
    window: usize,
}

struct Thread<'k> {
    world: WriteWorld,
    vault: Vault<'k>,
    /// The request's site, whose encryption key the vault answers.
    site: JsString,
    readiness: Result<(), JsString>,
    node: WriteNode,
    db: rusqlite::Connection,
    /// Every feed-store write fails (the gate's write failures).
    fail_writes: bool,
    /// History writes that fail, from the next one on.
    failing_history: usize,
    parts_data: BTreeMap<u32, Vec<u8>>,
    request: Option<Request>,
    queue: VecDeque<Effect>,
    parts: Vec<PartStream>,
    /// A streamed upload's call, its charge, the length its head gave and
    /// the body so far.
    uploads: BTreeMap<AskId, (NodeCall, usize, Option<u64>, Vec<u8>)>,
    cancelled: HashSet<AskId>,
    holds: Vec<HoldId>,
    tickets: u64,
    // What happened.
    ready: Vec<(ReadyCheck, usize)>,
    calls: Vec<Logged>,
    /// Each streamed upload's body, by its index in `calls`.
    bodies: BTreeMap<usize, Vec<u8>>,
    answers: Vec<(Ticket, Result<ChangeAnswer, ChangeError>)>,
    cancels_after_outcome: usize,
    /// Node calls asked and not yet answered with their terminal, counted
    /// as the request emits them, and the most at once.
    open_calls: BTreeSet<AskId>,
    most_open: usize,
    /// Writes the request asked after its outcome.
    post_outcome_writes: usize,
}

impl<'k> Thread<'k> {
    fn new(world: WriteWorld, keys: &'k Keys, node: WriteNode) -> Thread<'k> {
        let db = rusqlite::Connection::open_in_memory().unwrap();
        db.execute_batch(history::DDL).unwrap();
        Thread {
            world,
            vault: Vault {
                keys,
                unlocked: true,
                signed: Vec::new(),
                replaced: None,
            },
            site: JsString::default(),
            readiness: Ok(()),
            node,
            db,
            fail_writes: false,
            failing_history: 0,
            parts_data: BTreeMap::new(),
            request: None,
            queue: VecDeque::new(),
            parts: Vec::new(),
            uploads: BTreeMap::new(),
            cancelled: HashSet::new(),
            holds: Vec::new(),
            tickets: 0,
            ready: Vec::new(),
            calls: Vec::new(),
            bodies: BTreeMap::new(),
            answers: Vec::new(),
            cancels_after_outcome: 0,
            open_calls: BTreeSet::new(),
            most_open: 0,
            post_outcome_writes: 0,
        }
    }

    /// Clears what one request left in the logs.
    fn reset_logs(&mut self) {
        self.ready.clear();
        self.calls.clear();
        self.bodies.clear();
        self.world.guards.set(0);
        self.vault.signed.clear();
        self.node.soc_posts = 0;
        self.cancels_after_outcome = 0;
        self.open_calls.clear();
        self.most_open = 0;
        self.post_outcome_writes = 0;
        self.cancelled.clear();
        self.parts.clear();
        self.uploads.clear();
    }

    fn write_store(fail: bool) -> impl FnMut(&str) -> Result<bool, JsString> {
        move |text: &str| {
            assert!(text.len() <= fc_swarm_provider::stores::feeds::MAX_HELD_BYTES);
            if fail {
                Err(JsString::from("EIO: the write failed"))
            } else {
                Ok(true)
            }
        }
    }

    /// A store change from outside the request (the chrome's
    /// `swarm.identities`, main's grant writes), through the keeper.
    fn change(&mut self, change: FeedChange) -> Ran {
        self.tickets += 1;
        let mut write = Self::write_store(self.fail_writes);
        self.world
            .keeper
            .change(Ticket(self.tickets), change, self.world.now, &mut write)
    }

    fn start(&mut self, call: &Call) {
        let mut request = Request::start(call, &mut self.world).expect("a method this part brings");
        self.site = request.origin().clone();
        let effects = request.take_effects();
        self.take(effects);
        self.request = Some(request);
    }

    /// The request's effects, queued, each node call it asks counted as
    /// open from then until main's terminal answer to it.
    fn take(&mut self, effects: Vec<Effect>) {
        track_calls(&effects, &mut self.open_calls, &mut self.most_open);
        self.queue.extend(effects);
    }

    fn outcome(&self) -> Option<&Outcome> {
        self.request.as_ref().and_then(Request::outcome)
    }

    fn give(&mut self, id: AskId, event: Event) {
        let Some(request) = self.request.as_mut() else {
            return;
        };
        let done = request.outcome().is_some();
        let terminal = matches!(
            event,
            Event::Reply(_) | Event::Failed(_) | Event::End | Event::Abort(_) | Event::Refused(_)
        );
        request.answer(&mut self.world, id, event);
        let effects = request.take_effects();
        let ended = !done && request.outcome().is_some();
        if terminal {
            self.open_calls.remove(&id);
        }
        self.take(effects);
        if ended {
            self.end_holds();
        }
    }

    /// The request ended: its holds end with it.
    fn end_holds(&mut self) {
        let mut write = Self::write_store(self.fail_writes);
        for hold in std::mem::take(&mut self.holds) {
            let answers = self.world.keeper.release(hold, self.world.now, &mut write);
            self.answers.extend(answers);
        }
    }

    /// Main's cancel, or the request's deadline.
    fn cancel(&mut self) {
        if let Some(request) = self.request.as_mut() {
            request.cancel();
            let effects = request.take_effects();
            self.take(effects);
        }
        self.end_holds();
    }

    /// Runs until the request's outcome, or until an ask `stop` picks,
    /// which is taken (a signature's hold begins) but not answered.
    fn run_until(&mut self, stop: impl Fn(&Need) -> bool) -> Option<Ask> {
        loop {
            if self.outcome().is_some() {
                while let Some(effect) = self.queue.pop_front() {
                    match effect {
                        Effect::Cancel(_) => self.cancels_after_outcome += 1,
                        // The writes a request still makes as it ends (its
                        // history row's), answered as any write is.
                        Effect::Ask(
                            ask @ Ask {
                                need: Need::Write(_),
                                ..
                            },
                        ) => {
                            self.post_outcome_writes += 1;
                            self.answer(ask);
                        }
                        _ => {}
                    }
                }
                return None;
            }
            if let Some(effect) = self.queue.pop_front() {
                match effect {
                    Effect::Ask(ask) => {
                        if let Need::Sign(soc) = &ask.need
                            && let Some(key) = &soc.hold
                        {
                            let hold = HoldId(ask.id.0);
                            self.world.keeper.hold(hold, key.clone());
                            self.holds.push(hold);
                        }
                        if stop(&ask.need) {
                            return Some(ask);
                        }
                        self.answer(ask);
                    }
                    Effect::Cancel(id) => {
                        self.cancelled.insert(id);
                        self.parts.retain(|p| p.id != id);
                    }
                    Effect::Credit { id, bytes } => {
                        if let Some(part) = self.parts.iter_mut().find(|p| p.id == id) {
                            part.window += bytes;
                        }
                    }
                    Effect::Body { id, out } => match out {
                        BodyOut::Head { bytes } => {
                            self.uploads.get_mut(&id).unwrap().2 = Some(bytes);
                        }
                        BodyOut::Data(bytes) => {
                            assert!(!bytes.is_empty() && bytes.len() <= 65536);
                            let len = bytes.len();
                            let upload = self.uploads.get_mut(&id).unwrap();
                            assert!(upload.2.is_some(), "data before the body's head");
                            upload.3.extend(bytes);
                            // Main credits each frame as the node takes it.
                            self.give(id, Event::BodyCredit(len));
                        }
                        BodyOut::End => self.uploaded(id),
                        BodyOut::Abort(_) => {
                            self.uploads.remove(&id);
                        }
                    },
                }
                continue;
            }
            // A part's next frame, within the core's credit.
            if let Some(part) = self
                .parts
                .iter_mut()
                .find(|p| p.window > 0 && p.sent < p.data.len())
            {
                let n = part.window.min(65536).min(part.data.len() - part.sent);
                let frame = part.data[part.sent..part.sent + n].to_vec();
                part.sent += n;
                part.window -= n;
                let id = part.id;
                let ended = part.sent == part.data.len();
                if ended {
                    self.parts.retain(|p| p.id != id);
                }
                self.give(id, Event::Data(frame));
                if ended {
                    self.give(id, Event::End);
                }
                continue;
            }
            panic!("the request waits with nothing asked");
        }
    }

    fn run(&mut self) -> Outcome {
        assert!(self.run_until(|_| false).is_none());
        self.outcome().unwrap().clone()
    }

    /// `swarm.describe` of `call`, in the world the request would start
    /// in: it asks the vault for at most one owner and nothing else, writes
    /// nothing, and leaves no ask open.
    fn describe(&mut self, call: &Call) -> Outcome {
        let call = Call {
            approval: None,
            approved_owner: None,
            ..call.clone()
        };
        let before = self.world.keeper.store().text();
        let mut request = Request::describe(&call, &mut self.world);
        let mut queue: VecDeque<Effect> = request.take_effects().into();
        let mut owners = 0;
        while request.outcome().is_none() {
            match queue.pop_front() {
                Some(Effect::Ask(Ask {
                    id,
                    need: Need::Owner(key),
                    charge: 0,
                })) => {
                    owners += 1;
                    request.answer(&mut self.world, id, self.vault.owner(key));
                    queue.extend(request.take_effects());
                }
                other => panic!("a description asks only an owner: {other:?}"),
            }
        }
        assert!(
            owners <= 1,
            "a description asks one owner at most: {owners}"
        );
        assert!(queue.is_empty() && request.take_effects().is_empty());
        assert_eq!(request.open_asks(), 0);
        assert_eq!(self.world.keeper.store().text(), before, "nothing written");
        request.outcome().unwrap().clone()
    }

    /// Answers an ask as the thread does.
    fn answer(&mut self, ask: Ask) {
        match ask.need {
            Need::Ready(check) => {
                assert_eq!(ask.charge, 0);
                assert_eq!(check, ReadyCheck::Publish);
                self.ready.push((check, self.calls.len()));
                let answer = self.readiness.clone();
                self.give(ask.id, Event::Ready(answer));
            }
            Need::Owner(key) => {
                assert_eq!(ask.charge, 0);
                let answer = self.vault.owner(key);
                self.give(ask.id, answer);
            }
            Need::Encryption { keys } => {
                assert_eq!(ask.charge, 0);
                let answer = self.vault.encryption(self.site.as_str(), keys.as_deref());
                self.give(ask.id, answer);
            }
            Need::Sign(soc) => {
                assert_eq!(ask.charge, 0);
                let answer = self.vault.sign(&soc);
                self.give(ask.id, answer);
                // The vault answered: the hold ends.
                let hold = HoldId(ask.id.0);
                if let Some(at) = self.holds.iter().position(|h| *h == hold) {
                    self.holds.remove(at);
                    let mut write = Self::write_store(self.fail_writes);
                    let answers = self.world.keeper.release(hold, self.world.now, &mut write);
                    self.answers.extend(answers);
                }
            }
            Need::Upload => {
                assert_eq!(ask.charge, UPLOAD_CHARGE);
                self.give(ask.id, Event::Turn);
            }
            Need::Lock(_) => {
                assert_eq!(ask.charge, 0);
                self.give(ask.id, Event::Locked);
            }
            Need::Live => {
                assert_eq!(ask.charge, 0);
                let live = self.world.live();
                self.give(ask.id, Event::Live(live));
            }
            Need::Write(write) => {
                assert_eq!(ask.charge, 0);
                let answer = match write {
                    StoreWrite::Feeds(change) => match self.change(change) {
                        Ran::Applied(Ok(_)) => Event::Written(Ok(())),
                        Ran::Applied(Err(err)) => Event::Written(Err(err.message())),
                        Ran::Deferred => panic!("a request's own change deferred"),
                    },
                    StoreWrite::HistoryInsert(insert) => {
                        execute(&self.db, &insert);
                        Event::Inserted(Ok(self.db.last_insert_rowid()))
                    }
                    StoreWrite::History(_) if self.failing_history > 0 => {
                        self.failing_history -= 1;
                        Event::Written(Err(JsString::from("SQLITE_FULL: database or disk is full")))
                    }
                    StoreWrite::History(statements) => {
                        for statement in &statements {
                            execute(&self.db, statement);
                        }
                        Event::Written(Ok(()))
                    }
                    StoreWrite::StorageClaim(_) => panic!("a batch claim"),
                };
                self.give(ask.id, answer);
            }
            Need::Part(part) => {
                assert_eq!(ask.charge, 0);
                let data = self.parts_data[&part].clone();
                let len = data.len() as u64;
                self.parts.push(PartStream {
                    id: ask.id,
                    data,
                    sent: 0,
                    window: WINDOW as usize,
                });
                self.give(ask.id, Event::PartHead(len));
            }
            Need::Node(call) => {
                if let Some(Body::Stream { .. }) = call.body {
                    assert_eq!(ask.charge, whole_charge(call.form));
                    self.uploads
                        .insert(ask.id, (call, ask.charge, None, Vec::new()));
                    self.give(ask.id, Event::BodyOpen);
                    return;
                }
                assert_eq!(ask.charge, whole_charge(call.form), "{}", call.path);
                let body = match &call.body {
                    Some(Body::Base64(bytes)) => bytes.clone(),
                    _ => Vec::new(),
                };
                let (spec, change) = self.node.reply(&call, &body);
                self.world_change(change);
                let events = whole_answer(&spec, &call);
                let reply = events.iter().find_map(|e| match e {
                    Event::Reply(r) if r.ok() => Some(r.body.clone()),
                    _ => None,
                });
                self.calls.push(Logged {
                    call,
                    charge: ask.charge,
                    body: reply,
                });
                if spec.abort_page {
                    self.cancel();
                }
                for event in events {
                    self.give(ask.id, event);
                }
            }
            other => panic!("an ask these machines don't make: {other:?}"),
        }
    }

    /// A streamed upload's body is whole: the node's answer.
    fn uploaded(&mut self, id: AskId) {
        let (call, charge, head, body) = self.uploads.remove(&id).unwrap();
        if let Some(Body::Stream { bytes }) = call.body {
            assert_eq!(body.len() as u64, bytes, "the body is its declared length");
            assert_eq!(head, Some(bytes), "the body's head");
        }
        let (spec, change) = self.node.reply(&call, &body);
        self.world_change(change);
        let events = whole_answer(&spec, &call);
        let reply = events.iter().find_map(|e| match e {
            Event::Reply(r) if r.ok() => Some(r.body.clone()),
            _ => None,
        });
        self.bodies.insert(self.calls.len(), body);
        self.calls.push(Logged {
            call,
            charge,
            body: reply,
        });
        for event in events {
            self.give(id, event);
        }
    }

    fn world_change(&mut self, change: Option<WorldChange>) {
        match change {
            None => {}
            Some(WorldChange::Custody) => self.world.custody = true,
            Some(WorldChange::RuleOff(capability)) => {
                self.world.rules.retain(|(_, c)| *c != capability);
            }
            Some(WorldChange::NameMoved) => self.world.live = false,
        }
    }

    /// The history's rows, as `getEntries()` answers them.
    fn history(&self) -> JsValue {
        let rows = query(&self.db, &history::get_entries());
        history::entries(&rows).unwrap()
    }
}

fn sql_value(bind: &Bind) -> rusqlite::types::Value {
    match bind {
        Bind::Null => rusqlite::types::Value::Null,
        Bind::Integer(n) => rusqlite::types::Value::Integer(*n),
        Bind::Real(n) => rusqlite::types::Value::Real(*n),
        Bind::Text(t) => rusqlite::types::Value::Text(t.clone()),
    }
}

fn execute(conn: &rusqlite::Connection, statement: &Statement) -> usize {
    conn.execute(
        statement.sql,
        rusqlite::params_from_iter(statement.params.iter().map(sql_value)),
    )
    .unwrap()
}

fn query(conn: &rusqlite::Connection, statement: &Statement) -> Vec<Vec<Cell>> {
    let mut prepared = conn.prepare(statement.sql).unwrap();
    let columns = prepared.column_count();
    let rows = prepared
        .query_map(
            rusqlite::params_from_iter(statement.params.iter().map(sql_value)),
            |row| {
                (0..columns)
                    .map(|i| {
                        Ok(match row.get_ref(i)? {
                            rusqlite::types::ValueRef::Null => Cell::Null,
                            rusqlite::types::ValueRef::Integer(n) => Cell::Integer(n),
                            rusqlite::types::ValueRef::Real(n) => Cell::Real(n),
                            rusqlite::types::ValueRef::Text(t) => {
                                Cell::Text(String::from_utf8(t.to_vec()).unwrap())
                            }
                            rusqlite::types::ValueRef::Blob(b) => Cell::Blob(b.to_vec()),
                        })
                    })
                    .collect()
            },
        )
        .unwrap();
    rows.collect::<Result<_, _>>().unwrap()
}

/// Counts each node call in `effects` open as the request emits it, and
/// the most open at once; [`Thread::give`] closes one on main's terminal
/// answer (a reply, a failure, a refusal, a stream's end or abort).
fn track_calls(effects: &[Effect], open: &mut BTreeSet<AskId>, most: &mut usize) {
    for effect in effects {
        if let Effect::Ask(Ask {
            id,
            need: Need::Node(_),
            ..
        }) = effect
        {
            open.insert(*id);
            *most = (*most).max(open.len());
        }
    }
}

/// The grammar's "one call at a time per parent" (design 0015, "The
/// rules"): no write's row has `readData`'s eight.
fn assert_one_call_at_a_time(id: &str, most_open: usize) {
    assert!(most_open <= 1, "{id}: {most_open} node calls open at once");
}

// ---------------------------------------------------------------------------
// Main's side of a step: its grant writes, then what it handed the core.

/// Main's writes before it hands the step over, made on the core's store:
/// an unlock, a feed prompt's identity and the feed grant
/// (`grantFeedIdentity`), "always allow" and a connect (`grant` events);
/// then the case's `at_execute` changes.
fn main_writes(thread: &mut Thread<'_>, case: V<'_, '_>, step: V<'_, '_>, key: &JsString) {
    let events: Vec<_> = step
        .get("events")
        .map(|e| e.children().collect())
        .unwrap_or_default();
    for event in &events {
        if event.get("service").is_some() {
            break;
        }
        if let Some(prompt) = event.get("prompt") {
            let answer = get(prompt, "answer");
            if answer.get("approve").is_none_or(|a| a.kind() != Kind::True) {
                continue;
            }
            match string(get(prompt, "kind")).as_str() {
                "vault.unlock" => thread.vault.unlocked = true,
                "swarm.feed" => {
                    let picked = string(get(get(answer, "choices"), "identity"));
                    let new_id = string(get(get(get(prompt, "view"), "newIdentity"), "id"));
                    let options = fc_json::parse(r#"{"activate":true,"source":"user"}"#).unwrap();
                    let change = if picked == "bee-wallet" {
                        FeedChange::EnsureAntWalletIdentity {
                            key: key.clone(),
                            options,
                            source: Source::User,
                        }
                    } else if picked == new_id {
                        let index = thread.world.keeper.store().next_publisher_key_index();
                        FeedChange::CreateAppScopedIdentityAt {
                            key: key.clone(),
                            index: JsValue::Number(index),
                            options,
                            source: Source::User,
                        }
                    } else {
                        FeedChange::ActivateIdentity {
                            key: key.clone(),
                            identity_id: JsValue::string(picked.as_str()),
                            source: Source::User,
                        }
                    };
                    assert!(matches!(thread.change(change), Ran::Applied(Ok(_))));
                    if !thread.world.keeper.store().has_feed_grant(key) {
                        let grant = FeedChange::GrantFeedAccess {
                            key: key.clone(),
                            source: Source::User,
                        };
                        assert!(matches!(thread.change(grant), Ran::Applied(Ok(_))));
                    }
                }
                other => panic!("a prompt {other}"),
            }
        }
        if let Some(grant) = event.get("grant") {
            let change = get(grant, "change");
            match string(get(change, "op")).as_str() {
                "flag" => {
                    thread
                        .world
                        .rules
                        .insert((key.clone(), string(get(change, "flag"))));
                }
                "connect" => {
                    thread.world.grants.insert(key.clone());
                }
                other => panic!("a grant change {other}"),
            }
        }
    }
    if let Some(changes) = case.get("at_execute") {
        for (what, how) in changes.members() {
            match (string(what).as_str(), string(how).as_str()) {
                ("vault", "locked") => thread.vault.unlocked = false,
                ("feed_access", "revoked") => {
                    let revoke = FeedChange::RevokeFeedAccess {
                        key: key.clone(),
                        source: Source::User,
                    };
                    assert!(matches!(thread.change(revoke), Ran::Applied(Ok(_))));
                }
                ("connection", "revoked") => {
                    thread.world.grants.remove(key);
                }
                (what, how) => panic!("at_execute {what}: {how}"),
            }
        }
    }
}

/// How main approved the step's request (`service.approval`).
fn approval_of(step: V<'_, '_>) -> Option<Approval> {
    let service = step
        .get("events")?
        .children()
        .find_map(|e| e.get("service"))?;
    match service.get("approval").map(string).as_deref() {
        Some("auto") => Some(Approval::Auto),
        Some("user") => Some(Approval::User),
        _ => None,
    }
}

/// The step's parts (`parts[i]`), their bytes from the seed.
fn parts_of(step: V<'_, '_>) -> BTreeMap<u32, Vec<u8>> {
    step.get("parts")
        .map(|parts| {
            parts
                .children()
                .map(|p| {
                    let bytes = content(&string(get(p, "seed")), number(get(p, "length")) as usize);
                    assert_eq!(sha(&bytes), string(get(p, "sha256")));
                    (number(get(p, "part")) as u32, bytes)
                })
                .collect()
        })
        .unwrap_or_default()
}

// ---------------------------------------------------------------------------
// The checks.

/// The grammar's row for a step's request.
fn row_of(method: &str) -> &'static str {
    match method {
        "swarm_createFeed" => "createFeed",
        "swarm_updateFeed" => "updateFeed",
        "swarm_writeFeedEntry" => "writeFeedEntry",
        "swarm_writeSingleOwnerChunk" => "writeSingleOwnerChunk",
        "swarm_getSigningIdentity" => "getSigningIdentity",
        "swarm_getEncryptionKey" => "getEncryptionKey",
        "swarm_deriveSharedSecrets" => "deriveSharedSecrets",
        other => panic!("{other}"),
    }
}

/// The core's calls against the honest scenario's, exactly: form, method,
/// path, query, the row's headers (main adds its own), the body, `feed`.
fn check_calls(id: &str, scenario: V<'_, '_>, thread: &Thread<'_>, earlier: bool) {
    check_call_list(
        id,
        get(scenario, "calls").children().collect(),
        thread,
        earlier,
    );
}

/// The core's calls against `wants`, each a scenario's call or a recorded
/// request (own-keys' `core.requests`).
fn check_call_list(id: &str, wants: Vec<V<'_, '_>>, thread: &Thread<'_>, earlier: bool) {
    let main_headers = ["accept", "accept-encoding"];
    let paths = || {
        thread
            .calls
            .iter()
            .map(|c| c.call.path.clone())
            .collect::<Vec<_>>()
    };
    if earlier {
        // The core's own error ends the request at a call the scenario
        // goes past.
        assert!(thread.calls.len() <= wants.len(), "{id}: {:?}", paths());
    } else {
        assert_eq!(wants.len(), thread.calls.len(), "{id}: {:?}", paths());
    }
    for (at, (want, logged)) in wants.iter().zip(&thread.calls).enumerate() {
        let call = &logged.call;
        let what = format!("{id}: call {at} {}", call.path);
        assert!(get(*want, "form").is_str(call.form.as_str()), "{what}");
        assert!(get(*want, "method").is_str(call.method()), "{what}");
        assert!(get(*want, "path").is_str(&call.path), "{what}");
        let query: Vec<(String, String)> = want
            .get("query")
            .map(|q| {
                q.children()
                    .map(|pair| {
                        let mut it = pair.children();
                        (string(it.next().unwrap()), string(it.next().unwrap()))
                    })
                    .collect()
            })
            .unwrap_or_default();
        assert_eq!(query, call.query, "{what}: query");
        let headers: Vec<(String, String)> = get(*want, "headers")
            .children()
            .filter_map(|h| {
                let mut it = h.children();
                let (k, v) = (string(it.next().unwrap()), string(it.next().unwrap()));
                (!main_headers.contains(&k.as_str())).then_some((k, v))
            })
            .collect();
        assert_eq!(headers, call.headers, "{what}: headers");
        let body = match &call.body {
            None => None,
            Some(Body::Base64(bytes)) => Some(bytes.clone()),
            Some(Body::Stream { .. }) => Some(thread.bodies[&at].clone()),
        };
        match (want.get("body"), body) {
            (None, None) => {}
            (Some(w), Some(got)) => {
                assert_eq!(number(get(w, "bytes")) as usize, got.len(), "{what}: body");
                match (w.get("base64"), w.get("sha256")) {
                    (Some(b), _) => assert_eq!(b64(&string(b)), got, "{what}: body"),
                    (None, Some(d)) => assert_eq!(sha(&got), string(d), "{what}: body"),
                    _ => panic!("{what}: a body spec"),
                }
            }
            (w, got) => panic!("{what}: body {:?} against {:?}", w.map(|w| w.raw()), got),
        }
        match (want.get("feed"), call.feed) {
            (None, None) => {}
            (Some(f), Some(feed)) => {
                assert!(get(f, "owner").is_str(&hex(&feed.owner)), "{what}: feed");
                assert_eq!(number(get(f, "index")) as u64, feed.index, "{what}: feed");
            }
            _ => panic!("{what}: feed"),
        }
        assert!(call.tree.is_none(), "{what}");
        if let Some(m) = want.get("max_bytes") {
            assert_eq!(number(m) as usize, call.max_bytes, "{what}");
        }
    }
}

/// The values the row binds, beyond the scenario's exact calls: the topic
/// and one owner throughout a feed row, each feed `chunk` at the address
/// main builds from its `feed`, a feed write's `<id>` at the index its
/// last `feed` asked (or the next one), a raw SOC's `<id>` the page's,
/// and a large entry's SOC wrapping `bytes_up`'s reference.
fn check_binds(
    id: &str,
    row: &str,
    key: &JsString,
    params: &Value,
    outcome: &Outcome,
    thread: &Thread<'_>,
) {
    let feed_row = matches!(row, "createFeed" | "updateFeed" | "writeFeedEntry");
    let name = params
        .get(if row == "updateFeed" {
            "feedId"
        } else {
            "name"
        })
        .as_js_string()
        .map(|n| n.as_str().to_owned());
    let topic = name.map(|n| fc_swarm::feed::topic(&format!("{}/{n}", key.as_str())));
    let mut owner: Option<String> = None;
    // The indexes whose update a probe found.
    let mut probed: Vec<u64> = Vec::new();
    let mut uploaded: Option<String> = None;
    for logged in &thread.calls {
        let call = &logged.call;
        let segments: Vec<&str> = call.path.split('/').collect();
        let named_owner = match call.form {
            Form::FeedHead | Form::FeedManifest | Form::SocUp => Some(segments[2].to_owned()),
            Form::Chunk => call.feed.map(|f| hex(&f.owner)),
            _ => None,
        };
        if feed_row && let Some(o) = named_owner {
            assert_eq!(owner.get_or_insert(o.clone()), &o, "{id}: one <o>");
        }
        match call.form {
            Form::FeedHead | Form::FeedManifest => {
                assert_eq!(segments[3], hex(&topic.unwrap()), "{id}: <t>");
            }
            Form::Chunk => {
                let feed = call.feed.unwrap_or_else(|| panic!("{id}: a feed chunk"));
                let address = verify::feed_update_address(&feed.owner, &topic.unwrap(), feed.index);
                assert_eq!(call.path, format!("/chunks/{}", hex(&address)), "{id}");
                if logged.body.is_some() {
                    // An update that exists.
                    probed.push(feed.index);
                }
            }
            Form::BytesUp => {
                let reply = logged
                    .body
                    .as_ref()
                    .map(|b| String::from_utf8_lossy(b).into_owned());
                uploaded = reply.and_then(|r| {
                    let parsed = fc_json::parse(&r).ok()?;
                    Some(parsed.get("reference")?.as_str()?.to_owned())
                });
            }
            Form::SocUp => {
                let body = match &call.body {
                    Some(Body::Base64(bytes)) => bytes.clone(),
                    other => panic!("{id}: a SOC body {other:?}"),
                };
                if row == "writeSingleOwnerChunk" {
                    let identifier = params.get("identifier").as_js_string().unwrap();
                    assert_eq!(
                        segments[3],
                        identifier.as_str().to_lowercase(),
                        "{id}: <id>"
                    );
                    continue;
                }
                // The identifier is keccak256(<t> ‖ the write's index): the
                // explicit one, or the lookup's, which a write that went
                // through answers; and past every probe that found its
                // update.
                let index = match (params.get("index"), outcome) {
                    (Value::Number(n), _) => Some(*n as u64),
                    (_, Outcome::Result(result)) => match result.get("index") {
                        Value::Number(n) => Some(*n as u64),
                        _ => None,
                    },
                    _ => None,
                };
                if let Some(index) = index {
                    assert_eq!(
                        segments[3],
                        hex(&verify::feed_update_id(&topic.unwrap(), index)),
                        "{id}: <id>"
                    );
                    assert!(probed.iter().all(|p| *p < index), "{id}: {probed:?}");
                }
                if body.len() > 8 + 4096 || uploaded.is_some() {
                    let span: [u8; 8] = body[..8].try_into().unwrap();
                    let address = verify::address_of(&span, &body[8..]).unwrap();
                    assert_eq!(
                        Some(hex(&address)),
                        uploaded,
                        "{id}: the root bytes_up named"
                    );
                }
            }
            _ => {}
        }
    }
}

/// The vault's signatures against the step's `sign_soc` events; where the
/// core ends the request earlier than the reference (a deviation's own
/// error), a prefix of them.
fn check_signatures(
    id: &str,
    step: V<'_, '_>,
    approval: Option<Approval>,
    thread: &Thread<'_>,
    earlier: bool,
) {
    let wants: Vec<_> = step
        .get("events")
        .map(|e| e.children().filter_map(|e| e.get("sign_soc")).collect())
        .unwrap_or_default();
    if earlier {
        assert!(thread.vault.signed.len() <= wants.len(), "{id}: signatures");
    } else {
        assert_eq!(wants.len(), thread.vault.signed.len(), "{id}: signatures");
    }
    for (want, soc) in wants.iter().zip(&thread.vault.signed) {
        let key = get(*want, "key");
        match soc.key {
            SignKey::BeeWallet => assert!(get(key, "kind").is_str("bee_wallet"), "{id}"),
            SignKey::Publisher(index) => {
                assert!(get(key, "kind").is_str("publisher"), "{id}");
                assert_eq!(number(get(key, "origin_index")), f64::from(index), "{id}");
            }
            SignKey::SitePublisher(site) => {
                assert!(get(key, "kind").is_str("site_publisher"), "{id}");
                let named = fc_swarm_provider::site_keys::SiteKey::publisher(
                    &string(get(key, "site")),
                    number(get(key, "index")),
                );
                assert_eq!(named, site, "{id}: the site's own key");
            }
        }
        assert!(
            get(*want, "identifier").is_str(&hex(&soc.identifier)),
            "{id}: identifier"
        );
        let payload = get(*want, "payload");
        assert_eq!(
            number(get(payload, "bytes")) as usize,
            soc.payload.len(),
            "{id}"
        );
        match (payload.get("hex"), payload.get("sha256")) {
            (Some(h), _) => assert_eq!(string(h), hex(&soc.payload), "{id}: payload"),
            (None, Some(d)) => assert_eq!(string(d), sha(&soc.payload), "{id}: payload"),
            _ => panic!("{id}: a payload spec"),
        }
        match want.get("span") {
            Some(span) => assert_eq!(string(span), soc.span.to_string(), "{id}: span"),
            None => assert_eq!(soc.span, soc.payload.len() as u64, "{id}: span"),
        }
        let authorization = get(*want, "authorization");
        assert!(get(authorization, "soc").is_str(soc.kind.as_str()), "{id}");
        let swarm = match approval {
            Some(Approval::Auto) => "auto",
            _ => "user",
        };
        assert!(get(authorization, "swarm").is_str(swarm), "{id}");
        // A raw SOC holds its site's key until the vault answers; a feed
        // write signs under no hold.
        assert_eq!(
            soc.hold.is_some(),
            soc.kind == fc_swarm_provider::machine::SocKind::Raw,
            "{id}"
        );
    }
}

/// The rows the core leaves: the reference's, but where a deviation gives
/// the core's own error (`core`), the step's row is failed with the core's
/// text, or absent where the core refuses before it (`core_before`).
fn expected_history(case: V<'_, '_>, want: Want) -> JsValue {
    let rows = fc_json::parse(
        &get(get(case, "after"), "history").stringify(fc_json::index::KeyOrder::Property),
    )
    .unwrap();
    let core_error = match want {
        Want::Exact => get(case, "core")
            .get("error")
            .map(|e| string(get(e, "message"))),
        Want::Transport => Some(fc_swarm_provider::machine::node::ERROR_TEXT.to_owned()),
        // The page's timer (`deadlines`): a request that ends without its
        // machine ends its row failed with `cancelled` (design 0015, the
        // amendment "SWM-3's publish").
        Want::Cancelled => Some("cancelled".to_owned()),
        Want::Reference => None,
    };
    let Some(message) = core_error else {
        return rows;
    };
    let mut rows = rows.as_array().unwrap().to_vec();
    // getEntries() answers the latest first: the step's row.
    if case.get("core_before").is_some() {
        rows.remove(0);
        return JsValue::Array(rows);
    }
    let row = &mut rows[0];
    row.set("status", JsValue::string("failed"));
    row.set("errorMessage", JsValue::string(message.as_str()));
    for field in ["reference", "bzzUrl", "batchIdUsed"] {
        row.set(field, JsValue::Null);
    }
    let timestamp = row.get("timestamp").cloned().unwrap();
    row.set("completedAt", timestamp);
    JsValue::Array(rows)
}

fn count(step: V<'_, '_>, name: &str) -> usize {
    step.get("events")
        .map(|e| e.children().filter(|e| e.get(name).is_some()).count())
        .unwrap_or(0)
}

// ---------------------------------------------------------------------------
// The test.

struct Vectors {
    text: String,
    grammar: String,
    keys: String,
}

fn vectors() -> Vectors {
    Vectors {
        text: text_of("swarm.json"),
        grammar: text_of("swarm-grammar.json"),
        keys: text_of("keys.json"),
    }
}

#[test]
fn feed_and_soc_writes() {
    let v = vectors();
    let index = Index::new(&v.text).unwrap();
    let grammar_index = Index::new(&v.grammar).unwrap();
    let grammar = grammar_index.root();
    let keys_index = Index::new(&v.keys).unwrap();
    let keys = keys(&keys_index);
    let scenarios = scenarios(grammar);

    let mut played = 0usize;
    let mut main_answered = 0usize;
    let mut descriptions: BTreeMap<&'static str, usize> = BTreeMap::new();
    let mut scenarios_used = BTreeSet::new();
    let mut left_out_seen = BTreeSet::new();
    let mut deviations = BTreeSet::new();
    for case in get(index.root(), "methods").children() {
        let id = string(get(case, "id"));
        let steps: Vec<_> = get(case, "steps").children().collect();
        let methods: Vec<Option<String>> =
            steps.iter().map(|s| s.get("method").map(string)).collect();
        if !methods
            .iter()
            .any(|m| m.as_ref().is_some_and(|m| FIVE.contains(&m.as_str())))
        {
            continue;
        }
        if let Some((_, why)) = LEFT_OUT.iter().find(|(l, _)| *l == id) {
            assert!(!why.is_empty());
            left_out_seen.insert(id.clone());
            continue;
        }
        assert!(
            methods
                .iter()
                .all(|m| m.as_ref().is_some_and(|m| FIVE.contains(&m.as_str()))),
            "{id}: a case that mixes in another piece's method"
        );
        if case.get("at_execute").is_some() {
            assert_eq!(steps.len(), 1, "{id}");
        }

        let deviation = case.get("deviation").map(string);
        // own-keys (`create-feed-own-key-to-string`): the reference answers
        // an inherited property as an existing feed and makes no call; the
        // core's name is an own key, an ordinary new feed: its readiness
        // check, calls, store and history are `core`'s.
        let own_key = deviation.as_deref() == Some("own-keys");
        let want = match &deviation {
            Some(d) => {
                deviations.insert(d.clone());
                core_answer(d, get(case, "core"))
            }
            None => {
                assert!(case.get("core").is_none(), "{id}");
                Want::Reference
            }
        };
        if let Some(also) = case.get("also") {
            for d in also.children() {
                deviations.insert(string(d));
            }
        }
        let origin = js(get(case, "origin"));
        let mut thread = Thread::new(WriteWorld::of(case), &keys, WriteNode::of(case, &keys));
        thread.vault.unlocked = get(case, "vault").is_str("unlocked");
        thread.world.custody = get(case, "custody").kind() == Kind::True;
        thread.readiness = publish_readiness(case);

        for (k, step) in steps.iter().enumerate() {
            let sid = if steps.len() > 1 {
                format!("{id}/{k}")
            } else {
                id.clone()
            };
            if let Some(clock) = step.get("clock") {
                thread.world.now = number(clock) as u64;
            }
            // The core never sees a step main answered itself.
            let mut probe = TestWorld::new(thread.world.now);
            let Some(handoff) = handoff(*step, &origin, &mut probe) else {
                assert_eq!(get(*step, "requests").children().count(), 0, "{sid}");
                main_answered += 1;
                continue;
            };
            main_writes(&mut thread, case, *step, &handoff.key);
            thread.reset_logs();
            thread.parts_data = parts_of(*step);
            let approval = approval_of(*step);
            let call = Call {
                method: handoff.method.clone(),
                params: handoff.params.clone(),
                key: handoff.key.clone(),
                approval,
                approved_owner: None,
            };
            let fixed = handoff
                .name
                .as_deref()
                .is_some_and(|m| m == "swarm_updateFeed" || m == "swarm_writeFeedEntry");
            let described = fixed.then(|| thread.describe(&call));
            thread.start(&call);
            let outcome = thread.run();
            played += 1;
            if let Some(described) = &described {
                let tally = described_as(&sid, described, &call, &outcome, &thread);
                *descriptions.entry(tally).or_insert(0) += 1;
            }

            let last = k + 1 == steps.len();
            check_outcome(&sid, want, last, case, *step, &outcome);
            if want == Want::Cancelled && last {
                assert!(
                    thread.cancels_after_outcome > 0,
                    "{sid}: its open call cancelled"
                );
                assert!(thread.vault.signed.is_empty(), "{sid}: nothing signed");
                assert_eq!(thread.node.soc_posts, 0, "{sid}: nothing uploaded");
            }

            let name = handoff.name.clone().unwrap();
            let row = row_of(&name);
            let shape = common::Ran {
                outcome: outcome.clone(),
                ready: thread.ready.clone(),
                calls: thread.calls.clone(),
                cancels_after_outcome: thread.cancels_after_outcome,
                most_open: thread.most_open,
            };
            assert_one_call_at_a_time(&sid, thread.most_open);
            check_row_shape(&sid, grammar, row, &shape);
            check_binds(&sid, row, &handoff.key, &handoff.params, &outcome, &thread);
            // The core's own error ends the request where the reference
            // went on.
            let earlier = last
                && (want == Want::Cancelled
                    || (want == Want::Exact && get(case, "core").get("error").is_some()));
            match scenarios.get(&sid) {
                // The core refuses before any node call (`core_before`):
                // the scenario's calls are the reference's.
                Some(_) if case.get("core_before").is_some() => {
                    assert!(get(case, "core_before").is_str("any node call"), "{sid}");
                    assert!(thread.calls.is_empty() && thread.ready.is_empty(), "{sid}");
                    scenarios_used.insert(sid.clone());
                }
                Some(scenario) => {
                    assert!(get(*scenario, "row").is_str(row), "{sid}");
                    check_calls(&sid, *scenario, &thread, earlier);
                    scenarios_used.insert(sid.clone());
                }
                None if own_key => check_call_list(
                    &sid,
                    get(get(case, "core"), "requests").children().collect(),
                    &thread,
                    false,
                ),
                None => assert!(
                    thread.calls.is_empty(),
                    "{sid}: calls, and no honest scenario"
                ),
            }
            check_signatures(&sid, *step, approval, &thread, earlier);
            // A name check in each effect's guard, before each signature,
            // and before a write's record (`afterEffect`).
            let records = usize::from(
                matches!(outcome, Outcome::Result(_))
                    && thread.calls.iter().any(|c| {
                        c.call.form == Form::FeedManifest
                            || (name == "swarm_updateFeed" && c.call.form == Form::SocUp)
                    }),
            );
            let checks = count(*step, "effect") + count(*step, "sign_soc") + records;
            if earlier {
                assert!(thread.world.guards.get() <= checks, "{sid}: name checks");
                assert!(thread.ready.len() <= count(*step, "readiness"), "{sid}");
            } else {
                assert_eq!(thread.world.guards.get(), checks, "{sid}: name checks");
                assert_eq!(
                    thread.ready.len(),
                    count(*step, "readiness") + usize::from(own_key),
                    "{sid}: readiness"
                );
            }
            assert_eq!(
                thread.node.soc_posts,
                thread
                    .calls
                    .iter()
                    .filter(|c| c.call.form == Form::SocUp)
                    .count(),
                "{sid}"
            );
        }

        // The stores after.
        let after = if own_key {
            get(get(case, "core"), "after")
        } else {
            get(case, "after")
        };
        let feeds_after = after
            .get("feeds")
            .filter(|f| f.kind() == Kind::String)
            .map(string);
        let text = thread.world.keeper.store().text().unwrap();
        match feeds_after {
            Some(want) => assert_eq!(text, want, "{id}: swarm-feeds.json"),
            None => assert_eq!(
                *thread.world.keeper.store(),
                FeedStore::empty(),
                "{id}: no swarm-feeds.json"
            ),
        }
        let history = thread.history();
        assert_eq!(
            history.stringify(),
            if own_key {
                fc_json::parse(&get(after, "history").stringify(fc_json::index::KeyOrder::Property))
                    .unwrap()
            } else {
                expected_history(case, want)
            }
            .stringify(),
            "{id}: history"
        );
    }
    let left_out: BTreeSet<String> = LEFT_OUT.iter().map(|(id, _)| (*id).to_owned()).collect();
    assert_eq!(left_out_seen, left_out, "every case left out exists");
    // Every honest scenario of these rows is one a step played, but the
    // cases left out.
    for (sid, scenario) in &scenarios {
        let from = string(get(*scenario, "from"));
        let Some(case_id) = from.strip_prefix("methods/") else {
            continue;
        };
        let row = string(get(*scenario, "row"));
        if !FIVE.iter().any(|m| row_of(m) == row) || left_out.contains(case_id) {
            continue;
        }
        assert!(
            scenarios_used.contains(sid),
            "{sid}: an honest scenario no step played"
        );
    }
    for d in [
        "index-probe",
        "feed-wrap-root",
        "feed-entry-bound",
        "reference-check",
        "stamps-one-read",
        "reply-syntax",
        "transport-error-text",
        "own-keys",
    ] {
        assert!(deviations.contains(d), "{d}: no case played");
    }
    assert_eq!(
        (played, main_answered),
        (204, 27),
        "steps played and main's own"
    );
    assert_eq!(scenarios_used.len(), 102);
    // Every update and entry that reached the core, described first.
    let descriptions: Vec<_> = descriptions.into_iter().collect();
    assert_eq!(
        descriptions, DESCRIPTIONS,
        "the descriptions, by how they held"
    );
}

/// How the descriptions of the vector's 91 updates and entries that
/// reached the core held against their requests ([`described_as`]): 27
/// refused exactly as their request (the params', `feed_not_found`, #89's,
/// a locked vault's, the empty entries' and `feed-entry-bound`'s), 55
/// passed with the owner the request went on with, and 9 were refused first
/// by a check the description leaves out: the feed grant revoked as the
/// request came (`write-feed-feed-access-revoked-at-service`), and the
/// eight readiness cases.
const DESCRIPTIONS: [(&str, usize); 4] = [
    ("feed grant", 1),
    ("passed", 55),
    ("readiness", 8),
    ("refused", 27),
];

/// The refusals a feed write's description gives, by reason, where the
/// request gives them: its params', the feed's record's, the owner's
/// against the record, an empty entry's and the connection's.
const DESCRIBED_REASONS: [&str; 7] = [
    "invalid_params",
    "invalid_feed_name",
    "invalid_reference",
    "feed_not_found",
    "feed_owner_changed",
    "payload_too_large",
    "not_connected",
];

/// `swarm.describe` of an update or entry (design 0015's amendment "A feed
/// write's publisher before its prompt") against the request that
/// followed it in the same world, and which of the ways it held:
/// - `refused`: the description refused, and so did the request, with
///   exactly that (code, message, data);
/// - `feed grant`, `readiness`: the description refused or passed where the
///   request was refused first by a check the description leaves out (the
///   feed grant, which the prompt gives; the node's readiness);
/// - `passed`: the description named the publisher and its owner, and the
///   request got past every check the description makes: a result, or a
///   refusal none of them gives. Whatever the vault signed for it, it
///   signed as that owner.
fn described_as(
    sid: &str,
    described: &Outcome,
    call: &Call,
    outcome: &Outcome,
    thread: &Thread<'_>,
) -> &'static str {
    let reason = |outcome: &Outcome| match outcome {
        Outcome::Error(Failure {
            data: Some(data), ..
        }) => match data.get("reason") {
            Value::String(reason) => Some(reason.as_str().to_owned()),
            _ => None,
        },
        _ => None,
    };
    // Refused first by a check the description leaves out.
    if reason(outcome).as_deref() == Some("feed_not_granted") {
        return "feed grant";
    }
    if matches!(outcome, Outcome::Error(f) if f.code == 4900)
        && thread.ready.len() == 1
        && thread.calls.is_empty()
        && thread.vault.signed.is_empty()
    {
        return "readiness";
    }
    match described {
        Outcome::Error(_) => {
            assert_eq!(
                described, outcome,
                "{sid}: the description is the request's refusal"
            );
            "refused"
        }
        Outcome::Result(value) => {
            let owner = match value.get("owner") {
                Value::String(owner) => owner.as_str().to_owned(),
                other => panic!("{sid}: {other:?}"),
            };
            // The identity the feed's writes sign with, read from the store
            // as the case left it: the one the feed's record names while
            // the site still has it, else the site's active one.
            let store = thread.world.keeper.store();
            let key = call.key.clone();
            let name = match (call.method.as_js_string(), &call.params) {
                (Some(m), params) if m.as_str() == "swarm_updateFeed" => params.get("feedId"),
                (_, params) => params.get("name"),
            };
            let Value::String(name) = name else {
                panic!("{sid}: no feed name");
            };
            let entry = store.origin_entry(&key).expect("the site's entry");
            let identities = entry.get("identities");
            let held = |id: &str| identities.and_then(|m| m.get(id)).filter(|i| i.truthy());
            let recorded = store
                .feed(&key, name)
                .and_then(|feed| {
                    feed.get("identityId")
                        .and_then(JsValue::as_str)
                        .map(str::to_owned)
                })
                .filter(|id| held(id).is_some());
            let expected = recorded.unwrap_or_else(|| {
                entry
                    .get("activeIdentityId")
                    .and_then(JsValue::as_str)
                    .expect("an active identity")
                    .to_owned()
            });
            assert_eq!(
                *value.get("identityId"),
                Value::str(&expected),
                "{sid}: the identity"
            );
            // Whatever the vault signed for the request, it signed with that
            // identity's key.
            let identity = held(&expected).expect("the identity the site holds");
            let want_key = match identity.get("mode").and_then(JsValue::as_str) {
                Some("bee-wallet") => Some(SignKey::BeeWallet),
                Some("app-scoped") => match identity.get("publisherKeyIndex") {
                    Some(JsValue::Number(n)) => Some(SignKey::Publisher(*n as u32)),
                    _ => None,
                },
                other => panic!("{sid}: a described identity of mode {other:?}"),
            };
            for soc in &thread.vault.signed {
                match want_key {
                    Some(key) => assert_eq!(soc.key, key, "{sid}: signed with its key"),
                    None => assert!(matches!(soc.key, SignKey::SitePublisher(_)), "{sid}"),
                }
            }
            if let Outcome::Error(failure) = outcome {
                assert!(
                    !reason(outcome).is_some_and(|r| DESCRIBED_REASONS.contains(&r.as_str())),
                    "{sid}: the request refused what the description passed: {failure:?}"
                );
                let text = failure.message.as_str();
                assert!(
                    !text.starts_with("Vault ") && !text.starts_with("Ethereum wallet"),
                    "{sid}: {text}"
                );
            }
            for soc in &thread.vault.signed {
                let signer =
                    fc_evm::checksum_address(&fc_evm::address_of(thread.vault.key(soc.key)));
                assert_eq!(signer, owner, "{sid}: signed as the described owner");
            }
            "passed"
        }
        other => panic!("{sid}: {other:?}"),
    }
}

// ---------------------------------------------------------------------------
// The stamps and errors cases these machines reach.

/// A connected site with a feed and its grant, under the Bee wallet.
fn feed_site() -> (JsString, FeedStore) {
    let key = JsString::from("https://app.example");
    let text = r#"{"version":2,"nextPublisherKeyIndex":1,"origins":{"https://app.example":{"activeIdentityId":"app-scoped:0","identities":{"app-scoped:0":{"id":"app-scoped:0","mode":"app-scoped","publisherKeyIndex":0,"walletIndex":null,"label":"App-scoped identity 1","createdAt":1767225550123,"lastUsedAt":null},"bee-wallet":{"id":"bee-wallet","mode":"bee-wallet","publisherKeyIndex":null,"walletIndex":null,"label":"Bee wallet identity","createdAt":1767225550123,"lastUsedAt":null}},"feedGranted":true,"grantedAt":1767225550123,"feeds":{}}}}"#;
    (
        key,
        FeedStore::load(Some(text.as_bytes()), 0, |_| false).store,
    )
}

fn site_world(key: &JsString, store: FeedStore) -> WriteWorld {
    let mut world = WriteWorld::new(1_767_225_600_123, store);
    world.grants.insert(key.clone());
    world
}

/// `stamps.select`'s `feed-4096` cases through `createFeed`'s batch choice:
/// one `/stamps` read, then the manifest under the chosen batch, or the
/// write's error through `nodeWriteError`.
#[test]
fn a_feed_writes_batch_is_select_best_batch() {
    let v = vectors();
    let index = Index::new(&v.text).unwrap();
    let keys_index = Index::new(&v.keys).unwrap();
    let keys = keys(&keys_index);
    let mut played = 0;
    for case in get(get(index.root(), "stamps"), "select").children() {
        let id = string(get(case, "id"));
        if !id.ends_with("/feed-4096") {
            continue;
        }
        assert_eq!(number(get(case, "size")), 4096.0, "{id}");
        assert_eq!(get(case, "options").members().count(), 0, "{id}");
        let (key, store) = feed_site();
        let mut node = WriteNode::new();
        node.stamps = Some(get(case, "stamps").stringify(fc_json::index::KeyOrder::Property));
        let mut thread = Thread::new(site_world(&key, store), &keys, node);
        thread.start(&Call {
            method: Value::str("swarm_createFeed"),
            params: Value::object([("name", Value::str("blog"))]),
            key: key.clone(),
            approval: Some(Approval::User),
            approved_owner: None,
        });
        let outcome = thread.run();
        let forms: Vec<Form> = thread.calls.iter().map(|c| c.call.form).collect();
        // One `/stamps` read, the core's where the reference made two.
        assert_eq!(
            forms.iter().filter(|f| **f == Form::Stamps).count(),
            1,
            "{id}: stamps-one-read"
        );
        if let Some(error) = case.get("error") {
            assert_eq!(forms, [Form::Stamps], "{id}");
            assert_eq!(
                outcome,
                Outcome::Error(Failure::internal(js(get(error, "message")))),
                "{id}"
            );
        } else if get(case, "result").kind() == Kind::Null {
            // No batch with room: the pre-flight's `no-usable-stamps`.
            assert_eq!(forms, [Form::Stamps], "{id}");
            assert_eq!(
                outcome,
                Outcome::Error(Failure {
                    data: Some(Value::object([("reason", Value::str("no-usable-stamps"))])),
                    ..Failure::bare(4900, fc_swarm_provider::errors::NO_USABLE_BATCH_MESSAGE)
                }),
                "{id}"
            );
        } else {
            assert_eq!(forms, [Form::Stamps, Form::FeedManifest], "{id}");
            let header = thread.calls[1]
                .call
                .headers
                .iter()
                .find(|(k, _)| k == "swarm-postage-batch-id")
                .map(|(_, v)| v.clone());
            assert_eq!(header, Some(string(get(case, "result"))), "{id}");
            assert!(matches!(outcome, Outcome::Result(_)), "{id}");
        }
        played += 1;
    }
    assert_eq!(played, 11);
}

/// A node error case's body and reply.
fn error_reply(case: V<'_, '_>) -> ReplySpec {
    let status = number(get(case, "status")) as u16;
    let body = get(case, "body");
    let bytes = match (body.get("base64"), body.get("data")) {
        (Some(b), _) => b64(&string(b)),
        (None, Some(data)) => data_of(data),
        (None, None) => Vec::new(),
    };
    assert_eq!(bytes.len() as f64, number(get(body, "length")));
    ReplySpec {
        status,
        status_text: string(get(case, "status_text")),
        headers: Vec::new(),
        body: bytes,
        ..ReplySpec::ok(Vec::new(), "")
    }
}

/// `errors`' `soc-upload` cases through `writeSingleOwnerChunk`, the
/// `bee-js-json` ones at 500 through `createFeed`'s manifest, and the
/// `bee-js-arraybuffer` ones through `writeFeedEntry`'s existence check:
/// the page's -32603 is the site's error text (the first 8 KiB's where the
/// case's `core` says so, deviation `error-body-bound`).
#[test]
fn write_errors_read_as_each_site() {
    let v = vectors();
    let index = Index::new(&v.text).unwrap();
    let keys_index = Index::new(&v.keys).unwrap();
    let keys = keys(&keys_index);
    let mut played = BTreeMap::<&str, usize>::new();
    for case in get(index.root(), "errors").children() {
        let id = string(get(case, "id"));
        if !get(case, "kind").is_str("http_error") {
            continue;
        }
        let site = string(get(case, "site"));
        let status = number(get(case, "status"));
        let (method, params, prefix, site_name) = match site.as_str() {
            "soc-upload" => (
                "swarm_writeSingleOwnerChunk",
                Value::object([
                    ("identifier", Value::str(&"42".repeat(32))),
                    ("data", Value::str("x")),
                ]),
                "/soc/",
                "soc-upload",
            ),
            "bee-js-json" if status == 500.0 => (
                "swarm_createFeed",
                Value::object([("name", Value::str("blog"))]),
                "/feeds/",
                "bee-js-json",
            ),
            "bee-js-arraybuffer" => (
                "swarm_writeFeedEntry",
                Value::object([
                    ("name", Value::str("blog")),
                    ("data", Value::str("x")),
                    ("index", Value::Number(3.0)),
                ]),
                "/chunks/",
                "bee-js-arraybuffer",
            ),
            _ => continue,
        };
        let (key, mut store) = feed_site();
        if method == "swarm_writeFeedEntry" {
            let data = fc_json::parse(&format!(
                r#"{{"topic":"{}","owner":"0x6Fac4D18c912343BF86fa7049364Dd4E424Ab9C0","manifestReference":"{}","identityId":"bee-wallet"}}"#,
                "00".repeat(32),
                "cd".repeat(32)
            ))
            .unwrap();
            store
                .set_feed(&key, &JsString::from("blog"), &data, 1)
                .unwrap();
        }
        let mut node = WriteNode::new();
        node.stamps = Some(
            r#"{"stamps":[{"batchID":"a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1","utilization":0,"usable":true,"label":"freedom","depth":22,"amount":"100000000000","bucketDepth":16,"blockNumber":1000,"immutableFlag":true,"exists":true,"batchTTL":864000}]}"#
                .to_owned(),
        );
        node.rules.push(WriteRule {
            method: None,
            path: None,
            prefix: Some(prefix.to_owned()),
            reply: error_reply(case),
            world: None,
        });
        let mut thread = Thread::new(site_world(&key, store), &keys, node);
        thread.start(&Call {
            method: Value::str(method),
            params,
            key: key.clone(),
            approval: Some(Approval::User),
            approved_owner: None,
        });
        let outcome = thread.run();
        let want = get(case.get("core").unwrap_or(case), "error");
        let Outcome::Error(failure) = &outcome else {
            panic!("{id}: {outcome:?}")
        };
        let message = match want.get("message") {
            Some(m) => js(m),
            None => {
                let digest = get(want, "message_digest");
                assert_eq!(
                    failure.message.utf16_len() as f64,
                    number(get(digest, "units")),
                    "{id}"
                );
                assert_eq!(
                    sha(failure.message.as_bytes()),
                    string(get(digest, "sha256")),
                    "{id}"
                );
                failure.message.clone()
            }
        };
        assert_eq!(failure.message, message, "{id}");
        assert_eq!(failure.code, -32603, "{id}");
        // The history row keeps the same text.
        let rows = thread.history();
        let rows = rows.as_array().unwrap();
        assert_eq!(rows.len(), 1, "{id}");
        // `errorMessage || null`: an empty text is no message.
        assert_eq!(
            rows[0].get("errorMessage").and_then(JsValue::as_js_string),
            (!message.is_empty()).then_some(&message),
            "{id}"
        );
        *played.entry(site_name).or_default() += 1;
    }
    assert_eq!(
        played.into_iter().collect::<Vec<_>>(),
        [
            ("bee-js-arraybuffer", 18),
            ("bee-js-json", 36),
            ("soc-upload", 18)
        ]
    );
}

// ---------------------------------------------------------------------------
// SW-1's interleaving gate (design 0015, "SW-1 in the core"), on the
// machine: each case a fixed script, the vault counting signatures and the
// node counting `POST /soc`.

const A: &str = "https://a.example";
const B: &str = "https://b.example";

/// Site `a` holds app-scoped index 0, exclusive, with its feed grant and a
/// Bee wallet identity beside it; site `b` uses the Bee wallet. The counter
/// is behind the held index (F-8), as only stored data can make it.
fn gate_store() -> FeedStore {
    let text = format!(
        r#"{{"version":2,"nextPublisherKeyIndex":0,"origins":{{"{A}":{{"activeIdentityId":"app-scoped:0","identities":{{"app-scoped:0":{{"id":"app-scoped:0","mode":"app-scoped","publisherKeyIndex":0,"walletIndex":null,"label":"A","createdAt":1,"lastUsedAt":null}},"bee-wallet":{{"id":"bee-wallet","mode":"bee-wallet","publisherKeyIndex":null,"walletIndex":null,"label":"Bee","createdAt":1,"lastUsedAt":null}}}},"feedGranted":true,"grantedAt":1,"feeds":{{}}}},"{B}":{{"activeIdentityId":"bee-wallet","identities":{{"bee-wallet":{{"id":"bee-wallet","mode":"bee-wallet","publisherKeyIndex":null,"walletIndex":null,"label":"Bee","createdAt":1,"lastUsedAt":null}}}},"feedGranted":true,"grantedAt":1,"feeds":{{}}}}}}}}"#
    );
    FeedStore::load(Some(text.as_bytes()), 0, |_| false).store
}

fn gate_thread(keys: &Keys) -> Thread<'_> {
    let mut world = WriteWorld::new(1_767_225_600_123, gate_store());
    world.grants.insert(JsString::from(A));
    world.grants.insert(JsString::from(B));
    let mut node = WriteNode::new();
    node.stamps = Some(
        r#"{"stamps":[{"batchID":"a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1","utilization":0,"usable":true,"label":"freedom","depth":22,"amount":"100000000000","bucketDepth":16,"blockNumber":1000,"immutableFlag":true,"exists":true,"batchTTL":864000}]}"#
            .to_owned(),
    );
    Thread::new(world, keys, node)
}

fn raw_soc(thread: &mut Thread<'_>) {
    thread.reset_logs();
    thread.start(&Call {
        method: Value::str("swarm_writeSingleOwnerChunk"),
        params: Value::object([
            ("identifier", Value::str(&"42".repeat(32))),
            ("data", Value::str("x")),
        ]),
        key: JsString::from(A),
        approval: Some(Approval::User),
        approved_owner: None,
    });
}

/// Another site takes `a`'s publisher index: a set with an explicit index.
fn take_index() -> FeedChange {
    FeedChange::SetOriginEntry {
        key: JsString::from(B),
        data: fc_json::parse(r#"{"identityMode":"app-scoped","publisherKeyIndex":0}"#).unwrap(),
    }
}

fn switch_to_shared() -> FeedChange {
    FeedChange::ActivateIdentity {
        key: JsString::from(A),
        identity_id: JsValue::string("bee-wallet"),
        source: Source::User,
    }
}

fn revoke() -> FeedChange {
    FeedChange::RevokeFeedAccess {
        key: JsString::from(A),
        source: Source::User,
    }
}

fn is_owner(need: &Need) -> bool {
    matches!(need, Need::Owner(_))
}

fn is_sign(need: &Need) -> bool {
    matches!(need, Need::Sign(_))
}

fn shared_identity() -> Outcome {
    Outcome::Error(fc_swarm_provider::methods::soc_write::shared_identity())
}

/// The change wins: paused after the first SW-1 check (at the vault's
/// owner), the change lands; the re-check refuses: no signature, no upload.
#[test]
fn gate_the_change_wins() {
    let text = text_of("keys.json");
    let index = Index::new(&text).unwrap();
    let keys = keys(&index);
    let cases: [(FeedChange, Outcome); 3] = [
        (take_index(), shared_identity()),
        (switch_to_shared(), shared_identity()),
        (
            revoke(),
            Outcome::Error(Failure::not_authorized("feed_not_granted")),
        ),
    ];
    for (change, want) in cases {
        let mut thread = gate_thread(&keys);
        raw_soc(&mut thread);
        let owner = thread.run_until(is_owner).expect("paused at the vault");
        // No hold yet: the change completes at once.
        assert!(
            matches!(thread.change(change.clone()), Ran::Applied(Ok(_))),
            "{change:?}"
        );
        thread.answer(owner);
        assert_eq!(thread.run(), want, "{change:?}");
        assert!(thread.vault.signed.is_empty(), "{change:?}: no signature");
        assert_eq!(thread.node.soc_posts, 0, "{change:?}: no upload");
        let rows = thread.history();
        assert_eq!(
            rows.as_array().unwrap()[0]
                .get("status")
                .and_then(JsValue::as_str),
            Some("failed")
        );
    }
}

/// The change waits: paused after the re-check, the vault's answer held
/// back, the other site's change doesn't complete and writes nothing; the
/// vault released, the change applies and its caller is answered, then the
/// already signed SOC is uploaded; the site's next raw SOC is refused.
#[test]
fn gate_the_change_waits() {
    let text = text_of("keys.json");
    let index = Index::new(&text).unwrap();
    let keys = keys(&index);
    for change in [take_index(), switch_to_shared()] {
        let mut thread = gate_thread(&keys);
        raw_soc(&mut thread);
        let sign = thread.run_until(is_sign).expect("paused at the signature");
        let before = thread.world.keeper.store().clone();
        let mut wrote = false;
        thread.tickets += 1;
        let ran = thread.world.keeper.change(
            Ticket(thread.tickets),
            change.clone(),
            thread.world.now,
            &mut |_: &str| {
                wrote = true;
                Ok(true)
            },
        );
        assert_eq!(ran, Ran::Deferred, "{change:?}");
        assert!(!wrote, "{change:?}: nothing written");
        assert_eq!(*thread.world.keeper.store(), before, "{change:?}");
        // Another site's store writes go on.
        let other = if change.key().map(JsString::as_str) == Some(B) {
            A
        } else {
            B
        };
        let other = FeedChange::GrantFeedAccess {
            key: JsString::from(other),
            source: Source::User,
        };
        assert!(matches!(thread.change(other), Ran::Applied(Ok(_))));
        thread.answer(sign);
        assert_eq!(thread.world.keeper.deferred(), 0, "{change:?}: applied");
        assert!(
            matches!(thread.answers.as_slice(), [(Ticket(t), Ok(_))] if *t == thread.tickets - 1),
            "{change:?}: the change's caller answered"
        );
        let outcome = thread.run();
        assert!(
            matches!(outcome, Outcome::Result(_)),
            "{change:?}: {outcome:?}"
        );
        assert_eq!(thread.vault.signed.len(), 1, "{change:?}");
        assert_eq!(thread.node.soc_posts, 1, "{change:?}");
        // The site's next raw SOC is refused at today's check.
        raw_soc(&mut thread);
        assert_eq!(thread.run(), shared_identity(), "{change:?}");
        assert!(thread.vault.signed.is_empty() && thread.node.soc_posts == 0);
    }
}

/// A revoke during the hold goes on at once, written: it changes no
/// identity or index, so SW-1's answer holds. The vault's signature, asked
/// before it, may come; the upload's guard reads the grant revoked and
/// refuses the SOC, as it refuses one signed just before a revoke; the
/// site's next raw SOC is refused at today's check.
#[test]
fn gate_a_revoke_goes_on_through_the_hold() {
    let text = text_of("keys.json");
    let index = Index::new(&text).unwrap();
    let keys = keys(&index);
    let mut thread = gate_thread(&keys);
    raw_soc(&mut thread);
    let sign = thread.run_until(is_sign).expect("paused at the signature");
    assert!(matches!(thread.change(revoke()), Ran::Applied(Ok(_))));
    assert_eq!(thread.world.keeper.deferred(), 0);
    assert!(
        !thread
            .world
            .keeper
            .store()
            .has_feed_grant(&JsString::from(A))
    );
    thread.answer(sign);
    assert!(thread.answers.is_empty(), "nothing waited");
    assert_eq!(
        thread.run(),
        Outcome::Error(Failure::not_authorized("feed_not_granted"))
    );
    assert_eq!(thread.vault.signed.len(), 1);
    assert_eq!(thread.node.soc_posts, 0, "nothing uploaded");
    raw_soc(&mut thread);
    assert_eq!(
        thread.run(),
        Outcome::Error(Failure::not_authorized("feed_not_granted"))
    );
}

/// Cancel during the hold, and the deadline passing during it: the
/// deferred change completes at once, the late signature is dropped, and
/// nothing is uploaded.
#[test]
fn gate_cancel_during_the_hold() {
    let text = text_of("keys.json");
    let index = Index::new(&text).unwrap();
    let keys = keys(&index);
    for _deadline in [false, true] {
        let mut thread = gate_thread(&keys);
        raw_soc(&mut thread);
        let sign = thread.run_until(is_sign).expect("paused at the signature");
        assert_eq!(thread.change(take_index()), Ran::Deferred);
        // Main's cancel, or the deadline: the same call (deviation
        // `deadlines`).
        thread.cancel();
        assert_eq!(thread.world.keeper.deferred(), 0, "completed at once");
        assert_eq!(thread.answers.len(), 1);
        assert_eq!(thread.world.keeper.holds(), 0);
        // The vault's late answer is taken and dropped.
        thread.answer(sign);
        assert_eq!(thread.run(), Outcome::Cancelled);
        assert_eq!(thread.node.soc_posts, 0, "nothing uploaded");
        assert!(thread.calls.is_empty());
        raw_soc(&mut thread);
        assert_eq!(thread.run(), shared_identity());
    }
}

/// A write failure during the hold: the deferred change's write fails, so
/// its caller gets the store's error, the store is unchanged, and the next
/// raw SOC passes. Another store write that fails during the hold leaves
/// the hold and the SOC as they were.
#[test]
fn gate_a_write_failure_during_the_hold() {
    let text = text_of("keys.json");
    let index = Index::new(&text).unwrap();
    let keys = keys(&index);
    // The deferred change's own write fails.
    let mut thread = gate_thread(&keys);
    raw_soc(&mut thread);
    let sign = thread.run_until(is_sign).expect("paused at the signature");
    assert_eq!(thread.change(take_index()), Ran::Deferred);
    let before = thread.world.keeper.store().clone();
    thread.fail_writes = true;
    thread.answer(sign);
    thread.fail_writes = false;
    let [(_, Err(err))] = thread.answers.as_slice() else {
        panic!("{:?}", thread.answers)
    };
    assert_eq!(err.message(), "EIO: the write failed");
    assert_eq!(*thread.world.keeper.store(), before, "the store unchanged");
    assert!(matches!(thread.run(), Outcome::Result(_)));
    assert_eq!(thread.node.soc_posts, 1);
    raw_soc(&mut thread);
    assert!(
        matches!(thread.run(), Outcome::Result(_)),
        "the next raw SOC passes"
    );
    assert_eq!((thread.vault.signed.len(), thread.node.soc_posts), (1, 1));

    // Another store write fails during the hold.
    let mut thread = gate_thread(&keys);
    raw_soc(&mut thread);
    let sign = thread.run_until(is_sign).expect("paused at the signature");
    thread.fail_writes = true;
    let other = FeedChange::GrantFeedAccess {
        key: JsString::from(B),
        source: Source::User,
    };
    let other_revoke = FeedChange::RevokeFeedAccess {
        key: JsString::from(B),
        source: Source::User,
    };
    assert!(matches!(thread.change(other_revoke), Ran::Applied(Err(_))));
    assert!(matches!(thread.change(other), Ran::Applied(Err(_))));
    thread.fail_writes = false;
    assert_eq!(thread.world.keeper.holds(), 1, "the hold stands");
    thread.answer(sign);
    assert!(matches!(thread.run(), Outcome::Result(_)));
    assert_eq!((thread.vault.signed.len(), thread.node.soc_posts), (1, 1));
}

/// Allocation: another site's new identity is its own (#1155), and with the
/// counter at or below the held index an allocation during the hold takes a
/// fresh one; neither is deferred.
#[test]
fn gate_allocation_during_the_hold() {
    let text = text_of("keys.json");
    let index = Index::new(&text).unwrap();
    let keys = keys(&index);
    let mut thread = gate_thread(&keys);
    raw_soc(&mut thread);
    let sign = thread.run_until(is_sign).expect("paused at the signature");
    let create = FeedChange::CreateAppScopedIdentity {
        key: JsString::from(B),
        options: JsValue::Undefined,
        source: Source::User,
    };
    let Ran::Applied(Ok(made)) = thread.change(create) else {
        panic!("not deferred")
    };
    assert_eq!(
        made.value.get("activeIdentityId").and_then(JsValue::as_str),
        Some("app-scoped:site:0"),
        "its own"
    );
    let Ran::Applied(Ok(index)) = thread.change(FeedChange::AllocatePublisherKeyIndex) else {
        panic!("not deferred")
    };
    assert_eq!(index.value, JsValue::Number(1.0));
    thread.answer(sign);
    assert!(matches!(thread.run(), Outcome::Result(_)));
    assert_eq!((thread.vault.signed.len(), thread.node.soc_posts), (1, 1));
    raw_soc(&mut thread);
    assert!(
        matches!(thread.run(), Outcome::Result(_)),
        "still exclusive"
    );
}

/// SW-1's cases at today's check, with today's errors in today's order:
/// the Bee wallet, a shared index, an exclusive index, a missing index,
/// and #89's identity first.
#[test]
fn sw1_cases() {
    let text = text_of("keys.json");
    let index = Index::new(&text).unwrap();
    let keys = keys(&index);
    // Each identity under its own id: one under another key is left out
    // at load (deviation `store-shapes`).
    let store = |a_identity: &str, a_active: &str, b_identity: &str| {
        let b_active = fc_json::parse(b_identity).unwrap();
        let b_active = b_active.get("id").and_then(JsValue::as_str).unwrap();
        let text = format!(
            r#"{{"version":2,"nextPublisherKeyIndex":5,"origins":{{"{A}":{{"activeIdentityId":"{a_active}","identities":{{"{a_active}":{a_identity}}},"feedGranted":true,"grantedAt":1,"feeds":{{}}}},"{B}":{{"activeIdentityId":"{b_active}","identities":{{"{b_active}":{b_identity}}},"feedGranted":true,"grantedAt":1,"feeds":{{}}}}}}}}"#
        );
        FeedStore::load(Some(text.as_bytes()), 0, |_| false).store
    };
    let bee = r#"{"id":"bee-wallet","mode":"bee-wallet","publisherKeyIndex":null}"#;
    let app = |i: &str| {
        format!(r#"{{"id":"app-scoped:{i}","mode":"app-scoped","publisherKeyIndex":{i}}}"#)
    };
    let eth = r#"{"id":"ethereum-wallet:0","mode":"ethereum-wallet","walletIndex":0}"#;
    let cases: Vec<(&str, FeedStore, Option<Outcome>)> = vec![
        (
            "the Bee wallet",
            store(bee, "bee-wallet", bee),
            Some(shared_identity()),
        ),
        (
            "a shared index",
            store(&app("1"), "app-scoped:1", &app("1")),
            Some(shared_identity()),
        ),
        (
            "an exclusive index",
            store(&app("1"), "app-scoped:1", &app("2")),
            None,
        ),
        (
            "a missing index",
            store(
                r#"{"id":"app-scoped:x","mode":"app-scoped"}"#,
                "app-scoped:x",
                bee,
            ),
            Some(shared_identity()),
        ),
        (
            "#89's identity first",
            store(eth, "ethereum-wallet:0", eth),
            Some(Outcome::Error(Failure::internal(
                fc_swarm_provider::stores::feeds::ETHEREUM_WALLET_UNAVAILABLE,
            ))),
        ),
    ];
    for (what, store, want) in cases {
        let mut world = WriteWorld::new(1_767_225_600_123, store);
        world.grants.insert(JsString::from(A));
        let mut thread = gate_thread(&keys);
        thread.world = world;
        raw_soc(&mut thread);
        let outcome = thread.run();
        match want {
            Some(want) => {
                assert_eq!(outcome, want, "{what}");
                assert!(thread.calls.is_empty() && thread.ready.is_empty(), "{what}");
                assert!(thread.history().as_array().unwrap().is_empty(), "{what}");
            }
            None => {
                assert!(matches!(outcome, Outcome::Result(_)), "{what}: {outcome:?}");
                assert_eq!(thread.node.soc_posts, 1, "{what}");
                assert_eq!(thread.vault.signed[0].key, SignKey::Publisher(1), "{what}");
            }
        }
    }
}

/// The feed store's change reaches no request mid-write: a change refused
/// by the store (`store-refusal`) changes nothing a request then reads.
#[test]
fn a_refused_change_changes_nothing_a_request_reads() {
    let text = text_of("keys.json");
    let index = Index::new(&text).unwrap();
    let keys = keys(&index);
    let mut thread = gate_thread(&keys);
    let before = thread.world.keeper.store().clone();
    let refused = FeedChange::CreateAppScopedIdentity {
        key: JsString::from(B),
        options: fc_json::parse(&format!(r#"{{"label":"{}"}}"#, "x".repeat(81))).unwrap(),
        source: Source::User,
    };
    assert!(matches!(thread.change(refused), Ran::Applied(Err(_))));
    assert_eq!(*thread.world.keeper.store(), before);
    raw_soc(&mut thread);
    assert!(matches!(thread.run(), Outcome::Result(_)));
}

/// Writes to one topic go one at a time (`withWriteLock`): a feed write
/// asks for its topic's turn once its batch is chosen, and asks nothing
/// more until the turn is its own; the index lookup comes after.
#[test]
fn a_feed_write_waits_for_its_topics_turn() {
    let text = text_of("keys.json");
    let index = Index::new(&text).unwrap();
    let keys = keys(&index);
    let (key, mut store) = feed_site();
    let record = fc_json::parse(&format!(
        r#"{{"topic":"t","owner":"o","manifestReference":"{}","identityId":"bee-wallet"}}"#,
        "cd".repeat(32)
    ))
    .unwrap();
    store
        .set_feed(&key, &JsString::from("blog"), &record, 1)
        .unwrap();
    let mut thread = Thread::new(site_world(&key, store), &keys, WriteNode::new());
    thread.node.stamps = Some(
        r#"{"stamps":[{"batchID":"a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1","utilization":0,"usable":true,"label":"freedom","depth":22,"amount":"100000000000","bucketDepth":16,"blockNumber":1000,"immutableFlag":true,"exists":true,"batchTTL":864000}]}"#
            .to_owned(),
    );
    thread.start(&Call {
        method: Value::str("swarm_updateFeed"),
        params: Value::object([
            ("feedId", Value::str("blog")),
            ("reference", Value::str(&"ef".repeat(32))),
        ]),
        key: key.clone(),
        approval: Some(Approval::User),
        approved_owner: None,
    });
    let lock = thread
        .run_until(|need| matches!(need, Need::Lock(_)))
        .expect("the topic's turn");
    assert_eq!(
        lock.need,
        Need::Lock(fc_swarm::feed::topic("https://app.example/blog"))
    );
    let forms =
        |thread: &Thread<'_>| -> Vec<Form> { thread.calls.iter().map(|c| c.call.form).collect() };
    assert_eq!(forms(&thread), [Form::Stamps]);
    assert!(thread.queue.is_empty(), "nothing more asked meanwhile");
    thread.answer(lock);
    assert!(matches!(thread.run(), Outcome::Result(_)));
    assert_eq!(
        forms(&thread),
        [Form::Stamps, Form::FeedHead, Form::Chunk, Form::SocUp]
    );
}

/// After a change of the wallet a feed's identity is another key: a write
/// under it would go where none of the feed's readers look. Its
/// description, asked first, refuses it in the same words, or names the
/// Bee wallet's identity and owner the write then signs as.
#[test]
fn a_feed_of_another_wallet_is_not_written() {
    let text = text_of("keys.json");
    let index = Index::new(&text).unwrap();
    let keys = keys(&index);
    let ours = "0x6Fac4D18c912343BF86fa7049364Dd4E424Ab9C0";
    for (owner, is_ours) in [
        (ours, true),
        (&ours.to_ascii_lowercase(), true),
        // What says nothing about the owner is no reason to refuse.
        ("o", true),
        ("0x9858EfFD232B4033E47d90003D41EC34EcaEda94", false),
        // Without its `0x`, as its readers take it.
        (&ours[2..], true),
        ("9858effd232b4033e47d90003d41ec34ecaeda94", false),
    ] {
        for (method, params) in [
            (
                "swarm_updateFeed",
                Value::object([
                    ("feedId", Value::str("blog")),
                    ("reference", Value::str(&"ef".repeat(32))),
                ]),
            ),
            (
                "swarm_writeFeedEntry",
                Value::object([("name", Value::str("blog")), ("data", Value::str("x"))]),
            ),
        ] {
            let (key, mut store) = feed_site();
            let record = fc_json::parse(&format!(
                r#"{{"topic":"t","owner":"{owner}","manifestReference":"{}","identityId":"bee-wallet"}}"#,
                "cd".repeat(32)
            ))
            .unwrap();
            store
                .set_feed(&key, &JsString::from("blog"), &record, 1)
                .unwrap();
            let mut thread = Thread::new(site_world(&key, store.clone()), &keys, WriteNode::new());
            thread.node.stamps = Some(STAMPS.to_owned());
            let call = Call {
                method: Value::str(method),
                params,
                key,
                approval: Some(Approval::User),
                approved_owner: None,
            };
            let described = thread.describe(&call);
            thread.start(&call);
            let outcome = thread.run();
            if is_ours {
                assert!(matches!(outcome, Outcome::Result(_)), "{outcome:?}");
                let publisher = Value::object([
                    ("identityId", Value::str("bee-wallet")),
                    ("owner", Value::str(ours)),
                ]);
                assert_eq!(described, Outcome::Result(publisher), "{method}");
                assert_eq!(thread.vault.signed.len(), 1, "{method}");
                assert_eq!(thread.vault.signed[0].key, SignKey::BeeWallet, "{method}");
                continue;
            }
            let refused = Failure::invalid_params(
                "This feed belongs to another wallet: blog",
                "feed_owner_changed",
            );
            assert_eq!(described, Outcome::Error(refused.clone()), "{method}");
            assert_eq!(outcome, Outcome::Error(refused), "{method}");
            assert_eq!(thread.calls.len(), 0, "{method}");
            assert_eq!(thread.history().as_array().unwrap().len(), 0, "{method}");
            assert_eq!(*thread.world.keeper.store(), store, "{method}");
        }
    }
}

/// A feed made under the Bee wallet, of a site whose active identity is now
/// an app-scoped one and which has no feed grant yet (main's prompt gives
/// it): the description names the feed's own identity and its owner, never
/// the active one, and the grant doesn't enter into it. The write then
/// goes, after the grant, for that very owner (`approved_owner`), signed
/// with the Bee wallet's key.
#[test]
fn a_non_active_publisher_is_described_before_the_feed_grant() {
    let text = text_of("keys.json");
    let index = Index::new(&text).unwrap();
    let keys = keys(&index);
    let key = JsString::from("https://app.example");
    let bee = fc_evm::checksum_address(&fc_evm::address_of(&keys.bee));
    let store = format!(
        r#"{{"version":2,"nextPublisherKeyIndex":1,"origins":{{"https://app.example":{{"activeIdentityId":"app-scoped:0","identities":{{"app-scoped:0":{{"id":"app-scoped:0","mode":"app-scoped","publisherKeyIndex":0,"walletIndex":null,"label":"A","createdAt":1,"lastUsedAt":null}},"bee-wallet":{{"id":"bee-wallet","mode":"bee-wallet","publisherKeyIndex":null,"walletIndex":null,"label":"Bee","createdAt":1,"lastUsedAt":null}}}},"feedGranted":false,"feeds":{{"blog":{{"topic":"t","owner":"{bee}","manifestReference":"{}","identityId":"bee-wallet"}}}}}}}}}}"#,
        "cd".repeat(32)
    );
    let store = FeedStore::load(Some(store.as_bytes()), 0, |_| false).store;
    assert!(!store.has_feed_grant(&key));
    let mut thread = Thread::new(site_world(&key, store), &keys, WriteNode::new());
    thread.node.stamps = Some(STAMPS.to_owned());
    let call = |approved_owner| Call {
        method: Value::str("swarm_writeFeedEntry"),
        params: Value::object([("name", Value::str("blog")), ("data", Value::str("x"))]),
        key: key.clone(),
        approval: Some(Approval::User),
        approved_owner,
    };
    let publisher = Value::object([
        ("identityId", Value::str("bee-wallet")),
        ("owner", Value::str(&bee)),
    ]);
    assert_eq!(thread.describe(&call(None)), Outcome::Result(publisher));
    // The write itself, before the prompt's grant: the grant's refusal.
    thread.start(&call(None));
    assert_eq!(
        thread.run(),
        Outcome::Error(Failure::not_authorized("feed_not_granted"))
    );
    // The prompt's grant, then the write for the owner it showed.
    thread.change(FeedChange::GrantFeedAccess {
        key: key.clone(),
        source: Source::User,
    });
    assert_eq!(
        thread.describe(&call(None)),
        Outcome::Result(Value::object([
            ("identityId", Value::str("bee-wallet")),
            ("owner", Value::str(&bee))
        ]))
    );
    thread.reset_logs();
    let mut approved = [0u8; 20];
    approved.copy_from_slice(&fc_evm::address_of(&keys.bee));
    thread.start(&call(Some(approved)));
    assert!(matches!(thread.run(), Outcome::Result(_)));
    assert_eq!(thread.vault.signed.len(), 1);
    assert_eq!(thread.vault.signed[0].key, SignKey::BeeWallet);
    assert_eq!(thread.vault.signed[0].expect, Some(approved));
}

/// A locked vault, as a feed write's description and the write itself
/// give it: the Bee wallet's words and a publisher key's. Main reads
/// these two texts as the vault's lock, unlocks and describes again
/// (freedom-browser's page-swarm.js `lockFailure`): they carry no reason
/// of their own, the write's refusal being the reference's.
#[test]
fn a_locked_vault_reads_alike_in_a_description_and_its_write() {
    let text = text_of("keys.json");
    let index = Index::new(&text).unwrap();
    let keys = keys(&index);
    for (identity, words) in [
        ("bee-wallet", "Vault is locked"),
        (
            "app-scoped:0",
            "Vault must be unlocked to derive publisher keys",
        ),
    ] {
        let (key, mut store) = feed_site();
        let record = fc_json::parse(&format!(
            r#"{{"topic":"t","owner":"o","manifestReference":"{}","identityId":"{identity}"}}"#,
            "cd".repeat(32)
        ))
        .unwrap();
        store
            .set_feed(&key, &JsString::from("blog"), &record, 1)
            .unwrap();
        let mut thread = Thread::new(site_world(&key, store), &keys, WriteNode::new());
        thread.node.stamps = Some(STAMPS.to_owned());
        thread.vault.unlocked = false;
        let call = Call {
            method: Value::str("swarm_writeFeedEntry"),
            params: Value::object([("name", Value::str("blog")), ("data", Value::str("x"))]),
            key,
            approval: Some(Approval::User),
            approved_owner: None,
        };
        let locked = Outcome::Error(Failure::internal(words));
        assert_eq!(thread.describe(&call), locked, "{identity}");
        thread.start(&call);
        assert_eq!(thread.run(), locked, "{identity}");
    }
}

/// `swarm.describe` names a publisher only for the writes whose signer the
/// feed decides before the prompt: a new feed's and a raw SOC's signer is
/// the identity the user picks on it, and the other writes sign nothing a
/// prompt names. Each of those is main's bug, -32603 `Internal error`, as
/// before, with nothing asked.
#[test]
fn only_a_fixed_feed_write_is_described_by_its_publisher() {
    let text = text_of("keys.json");
    let index = Index::new(&text).unwrap();
    let keys = keys(&index);
    let (key, store) = feed_site();
    let mut thread = Thread::new(site_world(&key, store), &keys, WriteNode::new());
    for method in [
        "swarm_createFeed",
        "swarm_writeSingleOwnerChunk",
        "swarm_getSigningIdentity",
        "swarm_publishData",
        "swarm_publishSingleOwnerChunk",
        "swarm_sendGsoc",
    ] {
        let call = Call {
            method: Value::str(method),
            params: Value::object([("name", Value::str("blog"))]),
            key: key.clone(),
            approval: None,
            approved_owner: None,
        };
        assert_eq!(
            thread.describe(&call),
            Outcome::Error(Failure::internal_error()),
            "{method}"
        );
    }
}

/// A feed store at its bound (design 0015, Budgets: `store_full`): the
/// feed's record would pass it, so the write fails -32603 `Swarm feed store
/// is full`, its row with the same text, and the store stays as it was.
#[test]
fn a_full_feed_store_refuses_the_record() {
    use fc_swarm_provider::stores::feeds::MAX_FILE_BYTES;
    let text = text_of("keys.json");
    let index = Index::new(&text).unwrap();
    let keys = keys(&index);
    let store_of = |filler: usize| {
        let text = format!(
            r#"{{"version":2,"nextPublisherKeyIndex":0,"origins":{{"https://app.example":{{"activeIdentityId":"bee-wallet","identities":{{"bee-wallet":{{"id":"bee-wallet","mode":"bee-wallet","publisherKeyIndex":null,"walletIndex":null,"label":"Bee wallet identity","createdAt":1,"lastUsedAt":null}}}},"feedGranted":true,"grantedAt":1,"feeds":{{"big":{{"topic":"{}"}}}}}}}}}}"#,
            "x".repeat(filler)
        );
        FeedStore::load(Some(text.as_bytes()), 0, |_| false).store
    };
    // Ten bytes under the bound.
    let probe = store_of(1000).text().unwrap().len();
    let store = store_of(1000 + MAX_FILE_BYTES - 10 - probe);
    assert_eq!(store.text().unwrap().len(), MAX_FILE_BYTES - 10);
    let key = JsString::from("https://app.example");
    let mut thread = Thread::new(site_world(&key, store.clone()), &keys, WriteNode::new());
    thread.node.stamps = Some(STAMPS.to_owned());
    thread.start(&Call {
        method: Value::str("swarm_createFeed"),
        params: Value::object([("name", Value::str("blog"))]),
        key,
        approval: Some(Approval::User),
        approved_owner: None,
    });
    let full = Failure::internal("Swarm feed store is full");
    assert_eq!(thread.run(), Outcome::Error(full));
    assert_eq!(*thread.world.keeper.store(), store, "the store unchanged");
    let rows = thread.history();
    let row = &rows.as_array().unwrap()[0];
    assert_eq!(row.get("status").and_then(JsValue::as_str), Some("failed"));
    assert_eq!(
        row.get("errorMessage").and_then(JsValue::as_str),
        Some("Swarm feed store is full")
    );
}

/// A usable batch, as the cases' nodes answer `/stamps`.
const STAMPS: &str = r#"{"stamps":[{"batchID":"a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1","utilization":0,"usable":true,"label":"freedom","depth":22,"amount":"100000000000","bucketDepth":16,"blockNumber":1000,"immutableFlag":true,"exists":true,"batchTTL":864000}]}"#;

/// `bytes_up`'s `swarm-tag`, read as bee-js 13.2.0's `bytes.upload` reads
/// it (`makeTagUid`: `z.coerce.number().min(0)`): a header that isn't a
/// non-negative number fails the write with zod's text, the texts below
/// being what the reference's install throws for each; a missing or empty
/// one is no tag, and the write goes on.
#[test]
fn a_large_entrys_tag_reads_as_bee_js() {
    let text = text_of("keys.json");
    let index = Index::new(&text).unwrap();
    let keys = keys(&index);
    let nan = "[\n  {\n    \"expected\": \"number\",\n    \"code\": \"invalid_type\",\n    \"received\": \"NaN\",\n    \"path\": [],\n    \"message\": \"Invalid input: expected number, received NaN\"\n  }\n]";
    let infinity = "[\n  {\n    \"expected\": \"number\",\n    \"code\": \"invalid_type\",\n    \"received\": \"Infinity\",\n    \"path\": [],\n    \"message\": \"Invalid input: expected number, received Infinity\"\n  }\n]";
    let small = "[\n  {\n    \"origin\": \"number\",\n    \"code\": \"too_small\",\n    \"minimum\": 0,\n    \"inclusive\": true,\n    \"path\": [],\n    \"message\": \"Too small: expected number to be >=0\"\n  }\n]";
    let data = content("tag/5000", 5000);
    let root = hex(&fc_swarm::chunker::root_of(&data).unwrap().address());
    let cases: [(Option<&str>, Option<&str>); 9] = [
        (Some("abc"), Some(nan)),
        (Some("1, 2"), Some(nan)),
        (Some("Infinity"), Some(infinity)),
        (Some("-1"), Some(small)),
        (None, None),
        (Some(""), None),
        (Some("0x10"), None),
        (Some(" 7 "), None),
        (Some("-0"), None),
    ];
    for (tag, want) in cases {
        let (key, mut store) = feed_site();
        let record = fc_json::parse(&format!(
            r#"{{"topic":"t","owner":"o","manifestReference":"{}","identityId":"bee-wallet"}}"#,
            "cd".repeat(32)
        ))
        .unwrap();
        store
            .set_feed(&key, &JsString::from("blog"), &record, 1)
            .unwrap();
        let mut node = WriteNode::new();
        node.stamps = Some(STAMPS.to_owned());
        let mut reply = ReplySpec::ok(
            format!(r#"{{"reference":"{root}"}}"#).into_bytes(),
            "application/json; charset=utf-8",
        );
        reply.status = 201;
        reply.status_text = "Created".to_owned();
        if let Some(tag) = tag {
            reply.headers.push(("swarm-tag".to_owned(), tag.to_owned()));
        }
        node.rules.push(WriteRule {
            method: Some("POST".to_owned()),
            path: Some("/bytes".to_owned()),
            prefix: None,
            reply,
            world: None,
        });
        let mut thread = Thread::new(site_world(&key, store), &keys, node);
        thread.start(&Call {
            method: Value::str("swarm_writeFeedEntry"),
            params: Value::object([
                ("name", Value::str("blog")),
                (
                    "data",
                    Value::Bytes(fc_swarm_provider::value::Bytes {
                        len: data.len() as u64,
                        kind: fc_swarm_provider::value::BytesKind::Uint8Array,
                        source: fc_swarm_provider::value::Source::Inline(data.clone()),
                        data: true,
                    }),
                ),
            ]),
            key,
            approval: Some(Approval::User),
            approved_owner: None,
        });
        let outcome = thread.run();
        match want {
            Some(text) => {
                assert_eq!(outcome, Outcome::Error(Failure::internal(text)), "{tag:?}");
                assert!(thread.vault.signed.is_empty(), "{tag:?}: nothing signed");
                assert_eq!(thread.node.soc_posts, 0, "{tag:?}");
            }
            None => {
                assert_eq!(
                    outcome,
                    Outcome::Result(Value::object([("index", Value::int(0))])),
                    "{tag:?}"
                );
                assert_eq!(thread.node.soc_posts, 1, "{tag:?}");
            }
        }
    }
}

/// A request that ends while its history insert is in flight: once the
/// insert answers, its row is trimmed around and ended `failed` with
/// `cancelled` (part 3b's `after_insert`), and nothing is signed.
#[test]
fn a_cancel_during_the_insert_ends_its_row() {
    let text = text_of("keys.json");
    let index = Index::new(&text).unwrap();
    let keys = keys(&index);
    let mut thread = gate_thread(&keys);
    raw_soc(&mut thread);
    let insert = thread
        .run_until(|need| matches!(need, Need::Write(StoreWrite::HistoryInsert(_))))
        .expect("the row's insert");
    thread.cancel();
    thread.answer(insert);
    assert_eq!(thread.run(), Outcome::Cancelled);
    let rows = thread.history();
    let row = &rows.as_array().unwrap()[0];
    assert_eq!(row.get("status").and_then(JsValue::as_str), Some("failed"));
    assert_eq!(
        row.get("errorMessage").and_then(JsValue::as_str),
        Some("cancelled")
    );
    assert!(thread.vault.signed.is_empty() && thread.node.soc_posts == 0);
}

/// A large entry's body cut by the request's end gets its one terminal,
/// `cancelled`, and its row ends `failed`.
#[test]
fn a_cancel_mid_body_ends_the_body_once() {
    let text = text_of("keys.json");
    let index = Index::new(&text).unwrap();
    let keys = keys(&index);
    let (key, mut store) = feed_site();
    let record = fc_json::parse(&format!(
        r#"{{"topic":"t","owner":"o","manifestReference":"{}","identityId":"bee-wallet"}}"#,
        "cd".repeat(32)
    ))
    .unwrap();
    store
        .set_feed(&key, &JsString::from("blog"), &record, 1)
        .unwrap();
    let mut node = WriteNode::new();
    node.stamps = Some(STAMPS.to_owned());
    let mut thread = Thread::new(site_world(&key, store), &keys, node);
    let data = content("cut/70000", 70_000);
    thread.parts_data.insert(0, data.clone());
    thread.start(&Call {
        method: Value::str("swarm_writeFeedEntry"),
        params: Value::object([
            ("name", Value::str("blog")),
            (
                "data",
                Value::Bytes(fc_swarm_provider::value::Bytes {
                    len: data.len() as u64,
                    kind: fc_swarm_provider::value::BytesKind::Uint8Array,
                    source: fc_swarm_provider::value::Source::Part(0),
                    data: true,
                }),
            ),
        ]),
        key,
        approval: Some(Approval::User),
        approved_owner: None,
    });
    // Paused as the body asks for its part: the body is open, not ended.
    thread
        .run_until(|need| matches!(need, Need::Part(0)))
        .expect("the part");
    let upload = *thread.uploads.keys().next().expect("the body open");
    thread.cancel();
    let terminals: Vec<&Effect> = thread
        .queue
        .iter()
        .filter(|e| matches!(e, Effect::Body { id, out: BodyOut::Abort(_) } if *id == upload))
        .collect();
    assert_eq!(
        terminals,
        [&Effect::Body {
            id: upload,
            out: BodyOut::Abort(fc_swarm_provider::machine::node::BodyAbort::Cancelled)
        }]
    );
    assert_eq!(thread.run(), Outcome::Cancelled);
    let rows = thread.history();
    assert_eq!(
        rows.as_array().unwrap()[0]
            .get("errorMessage")
            .and_then(JsValue::as_str),
        Some("cancelled")
    );
    assert!(thread.vault.signed.is_empty() && thread.node.soc_posts == 0);
}

/// The row's last update fails: after the `completed` update (inside the
/// reference's `try`), the row ends `failed` with the write's message and
/// the page reads `nodeWriteError` of it; if that fails too, the
/// provider's catch answers its message.
#[test]
fn a_failed_last_update_ends_the_row_failed() {
    let text = text_of("keys.json");
    let index = Index::new(&text).unwrap();
    let keys = keys(&index);
    for failing in [1, 2] {
        let mut thread = gate_thread(&keys);
        raw_soc(&mut thread);
        // Fail the history writes from the completed update on (the trim
        // after the insert is the first history write).
        let insert = thread
            .run_until(|need| matches!(need, Need::Write(StoreWrite::HistoryInsert(_))))
            .unwrap();
        thread.answer(insert);
        let trim = thread
            .run_until(|need| matches!(need, Need::Write(StoreWrite::History(_))))
            .unwrap();
        thread.answer(trim);
        thread.failing_history = failing;
        let outcome = thread.run();
        assert_eq!(
            outcome,
            Outcome::Error(Failure::internal("SQLITE_FULL: database or disk is full")),
            "{failing}"
        );
        assert_eq!(thread.node.soc_posts, 1, "the SOC went up");
        let rows = thread.history();
        let row = &rows.as_array().unwrap()[0];
        let (status, message) = if failing == 1 {
            ("failed", Some("SQLITE_FULL: database or disk is full"))
        } else {
            ("uploading", None)
        };
        assert_eq!(row.get("status").and_then(JsValue::as_str), Some(status));
        assert_eq!(row.get("errorMessage").and_then(JsValue::as_str), message);
    }
}

/// The one-call check counts a node call open from the effect that asks
/// it to its terminal answer: a machine that asked `bytes_up` and `soc_up`
/// together would show two open, and fail the check.
#[test]
#[should_panic(expected = "2 node calls open at once")]
fn two_node_calls_at_once_fail_the_check() {
    let ask = |id: u64, form: Form, path: &str| {
        Effect::Ask(Ask {
            id: AskId(id),
            need: Need::Node(NodeCall {
                form,
                path: path.to_owned(),
                query: Vec::new(),
                headers: Vec::new(),
                body: None,
                max_bytes: 65_536,
                feed: None,
                tree: None,
            }),
            charge: whole_charge(form),
        })
    };
    let mut open = BTreeSet::new();
    let mut most = 0;
    track_calls(&[ask(1, Form::BytesUp, "/bytes")], &mut open, &mut most);
    // Answered before the next: one at a time.
    open.remove(&AskId(1));
    track_calls(&[ask(2, Form::SocUp, "/soc/o/id")], &mut open, &mut most);
    assert_one_call_at_a_time("in turn", most);
    open.remove(&AskId(2));
    // Two asked together.
    track_calls(
        &[
            ask(3, Form::BytesUp, "/bytes"),
            ask(4, Form::SocUp, "/soc/o/id"),
        ],
        &mut open,
        &mut most,
    );
    assert_one_call_at_a_time("together", most);
}

/// A request that ends without its machine ends its row `failed` after the
/// outcome; a failed write of that update is followed once by the failed
/// update with the write's error (`history-retry`), and a second failure
/// is dropped, leaving the row `uploading`.
#[test]
fn a_failed_post_outcome_write_is_retried_once() {
    let text = text_of("keys.json");
    let index = Index::new(&text).unwrap();
    let keys = keys(&index);
    for failing in [0, 1, 2] {
        let mut thread = gate_thread(&keys);
        raw_soc(&mut thread);
        let sign = thread.run_until(is_sign).expect("paused at the signature");
        thread.failing_history = failing;
        thread.cancel();
        thread.answer(sign);
        assert_eq!(thread.run(), Outcome::Cancelled, "{failing}");
        assert_eq!(thread.failing_history, 0, "{failing}: every failure taken");
        let rows = thread.history();
        let row = &rows.as_array().unwrap()[0];
        let (status, message) = match failing {
            0 => ("failed", Some("cancelled")),
            // The retry carries the failed write's error.
            1 => ("failed", Some("SQLITE_FULL: database or disk is full")),
            _ => ("uploading", None),
        };
        assert_eq!(
            row.get("status").and_then(JsValue::as_str),
            Some(status),
            "{failing}"
        );
        assert_eq!(
            row.get("errorMessage").and_then(JsValue::as_str),
            message,
            "{failing}"
        );
        assert!(thread.node.soc_posts == 0, "{failing}: nothing uploaded");
    }
}

/// The request ends while the row's own last write is in flight: nothing
/// more is asked unless it fails, and then the failed update with the
/// write's error once (`history-retry`); with the machine's own retry in
/// flight, nothing more at all.
#[test]
fn an_end_racing_the_rows_last_write_keeps_its_retry() {
    let text = text_of("keys.json");
    let index = Index::new(&text).unwrap();
    let keys = keys(&index);
    let is_history = |need: &Need| matches!(need, Need::Write(StoreWrite::History(_)));
    let full = "SQLITE_FULL: database or disk is full";
    // (failures of the completed update before the cancel, failures after
    // it, post-outcome asks, the row's status and text)
    let cases: [(usize, usize, usize, &str, Option<&str>); 5] = [
        (0, 0, 0, "completed", None),
        (0, 1, 1, "failed", Some(full)),
        (0, 2, 1, "uploading", None),
        // The machine's own retry is in flight at the end.
        (1, 0, 0, "failed", Some(full)),
        (1, 1, 0, "uploading", None),
    ];
    for (before, after, asked, status, message) in cases {
        let what = format!("{before} then {after}");
        let mut thread = gate_thread(&keys);
        raw_soc(&mut thread);
        // The bound's trim after the insert, then the completed update.
        let trim = thread.run_until(is_history).expect("the trim");
        thread.answer(trim);
        let mut last = thread.run_until(is_history).expect("the completed update");
        assert_eq!(thread.node.soc_posts, 1, "{what}: the SOC went up");
        if before > 0 {
            thread.failing_history = before;
            thread.answer(last);
            last = thread.run_until(is_history).expect("the machine's retry");
        }
        thread.failing_history = after;
        thread.cancel();
        thread.answer(last);
        assert_eq!(thread.run(), Outcome::Cancelled, "{what}");
        assert_eq!(thread.failing_history, 0, "{what}: every failure taken");
        assert_eq!(
            thread.post_outcome_writes, asked,
            "{what}: asked after the end"
        );
        let rows = thread.history();
        let row = &rows.as_array().unwrap()[0];
        assert_eq!(
            row.get("status").and_then(JsValue::as_str),
            Some(status),
            "{what}"
        );
        assert_eq!(
            row.get("errorMessage").and_then(JsValue::as_str),
            message,
            "{what}"
        );
    }
}

/// A feed write a site's rule approved is admitted by its guard, where the
/// reference admits it: custody taken between main's check and the
/// hand-off answers `agent_custody` there, after the readiness check, the
/// row's insert and `/stamps`; no manifest is uploaded, nothing is signed,
/// the feed store is unchanged, and the row ends `failed`. A rule already
/// off at the hand-off (design 0015, "The rule's signer": the request
/// found no owner it was on for) is refused as soon as the manifest's
/// owner is known, after the readiness check alone: no row, no node call.
#[test]
fn an_auto_feed_write_is_admitted_at_its_guard() {
    let text = text_of("keys.json");
    let index = Index::new(&text).unwrap();
    let keys = keys(&index);
    for (what, custody, rule_on, want) in [
        ("custody taken", true, true, "agent_custody"),
        ("rule turned off", false, false, "not_auto_approved"),
    ] {
        let (key, store) = feed_site();
        let mut world = site_world(&key, store.clone());
        world.custody = custody;
        if rule_on {
            world.rules.insert((key.clone(), "feeds".to_owned()));
        }
        let mut thread = Thread::new(world, &keys, WriteNode::new());
        thread.node.stamps = Some(STAMPS.to_owned());
        thread.start(&Call {
            method: Value::str("swarm_createFeed"),
            params: Value::object([("name", Value::str("blog"))]),
            key,
            approval: Some(Approval::Auto),
            approved_owner: None,
        });
        assert_eq!(
            thread.run(),
            Outcome::Error(Failure::not_authorized(want)),
            "{what}"
        );
        assert_eq!(thread.ready.len(), 1, "{what}: the readiness first");
        let forms: Vec<Form> = thread.calls.iter().map(|c| c.call.form).collect();
        assert!(thread.vault.signed.is_empty(), "{what}: nothing signed");
        assert_eq!(
            *thread.world.keeper.store(),
            store,
            "{what}: the store unchanged"
        );
        let rows = thread.history();
        if !rule_on {
            assert!(forms.is_empty(), "{what}: no node call");
            assert!(rows.as_array().unwrap().is_empty(), "{what}: no row");
            continue;
        }
        assert_eq!(forms, vec![Form::Stamps], "{what}: no manifest uploaded");
        let row = &rows.as_array().unwrap()[0];
        assert_eq!(
            row.get("status").and_then(JsValue::as_str),
            Some("failed"),
            "{what}"
        );
        assert_eq!(
            row.get("errorMessage").and_then(JsValue::as_str),
            Some("The origin is not authorized for this operation"),
            "{what}"
        );
    }
}

/// Each feed and SOC write, and `getSigningIdentity`, admits a rule's
/// approval at its own guard, where the reference does: custody taken
/// between main's check and the hand-off answers `agent_custody` after the
/// waits before the guard, and nothing after it runs.
/// - `updateFeed` and `writeFeedEntry`: `/stamps`, the index lookup and
///   the SOC's signature, then the refusal; no SOC upload, the store
///   unchanged.
/// - `writeSingleOwnerChunk`: the signature and `/stamps`, then the
///   refusal; no SOC upload.
/// - `getSigningIdentity`: the signer's owner resolved, then the refusal.
///
/// The rule already off at the hand-off is no longer the reference's
/// order for a write (design 0015, "The rule's signer": the request found
/// no owner the rule was on for): it is refused `not_auto_approved` as soon
/// as the key's owner is known, with no row, no node call and no
/// signature. `getSigningIdentity`, which signs nothing, keeps the flag's
/// guard.
fn admits_auto_at_its_guard(only: &str) {
    let text = text_of("keys.json");
    let index = Index::new(&text).unwrap();
    let keys = keys(&index);
    let blog = |store: &mut FeedStore, key: &JsString| {
        let record = fc_json::parse(&format!(
            r#"{{"topic":"t","owner":"o","manifestReference":"{}","identityId":"app-scoped:0"}}"#,
            "cd".repeat(32)
        ))
        .unwrap();
        store
            .set_feed(key, &JsString::from("blog"), &record, 1)
            .unwrap();
    };
    let data = || {
        Value::Bytes(fc_swarm_provider::value::Bytes {
            len: 2,
            kind: fc_swarm_provider::value::BytesKind::Uint8Array,
            source: fc_swarm_provider::value::Source::Inline(b"hi".to_vec()),
            data: true,
        })
    };
    let methods: [(&str, &str, Value); 4] = [
        (
            "swarm_updateFeed",
            "feeds",
            Value::object([
                ("feedId", Value::str("blog")),
                ("reference", Value::str(&"ef".repeat(32))),
            ]),
        ),
        (
            "swarm_writeFeedEntry",
            "feeds",
            Value::object([("name", Value::str("blog")), ("data", data())]),
        ),
        (
            "swarm_writeSingleOwnerChunk",
            "signing",
            Value::object([
                ("identifier", Value::str(&"ab".repeat(32))),
                ("data", data()),
            ]),
        ),
        (
            "swarm_getSigningIdentity",
            "signing",
            Value::object::<&str>([]),
        ),
    ];
    for (method, rule, params) in methods {
        if method != only {
            continue;
        }
        for (change, custody, rule_on, want) in [
            ("custody taken", true, true, "agent_custody"),
            ("rule turned off", false, false, "not_auto_approved"),
        ] {
            let what = format!("{method}, {change}");
            let (key, mut store) = feed_site();
            blog(&mut store, &key);
            let mut world = site_world(&key, store.clone());
            world.custody = custody;
            if rule_on {
                world.rules.insert((key.clone(), rule.to_owned()));
            }
            let mut thread = Thread::new(world, &keys, WriteNode::new());
            thread.node.stamps = Some(STAMPS.to_owned());
            thread.start(&Call {
                method: Value::str(method),
                params: params.clone(),
                key: key.clone(),
                approval: Some(Approval::Auto),
                approved_owner: None,
            });
            let refused = Outcome::Error(Failure::not_authorized(want));
            let forms = |thread: &Thread<'_>| -> Vec<Form> {
                thread.calls.iter().map(|c| c.call.form).collect()
            };
            if method == "swarm_getSigningIdentity" {
                // The signer's owner is resolved first, then the guard.
                let owner = thread
                    .run_until(|need| matches!(need, Need::Owner(_)))
                    .unwrap_or_else(|| panic!("{what}: the owner first"));
                thread.answer(owner);
                assert_eq!(thread.run(), refused, "{what}");
                assert!(forms(&thread).is_empty(), "{what}: no node call");
                assert!(thread.vault.signed.is_empty(), "{what}: nothing signed");
                continue;
            }
            assert_eq!(thread.run(), refused, "{what}");
            // The rule already off at the hand-off (design 0015, "The
            // rule's signer"): refused as soon as the key's owner is known,
            // before any row, any node call past the readiness check, any
            // signature.
            if !rule_on {
                let ready = usize::from(method != "swarm_writeSingleOwnerChunk");
                assert_eq!(
                    thread.ready.len(),
                    ready,
                    "{what}: no more than the readiness"
                );
                assert!(forms(&thread).is_empty(), "{what}: no node call");
                assert!(thread.vault.signed.is_empty(), "{what}: nothing signed");
                assert_eq!(thread.node.soc_posts, 0, "{what}: no SOC upload");
                assert_eq!(*thread.world.keeper.store(), store, "{what}");
                assert!(
                    thread.history().as_array().unwrap().is_empty(),
                    "{what}: no row"
                );
                continue;
            }
            assert_eq!(thread.ready.len(), 1, "{what}: the readiness first");
            let want_forms: &[Form] = match method {
                "swarm_writeSingleOwnerChunk" => &[Form::Stamps],
                _ => &[Form::Stamps, Form::FeedHead, Form::Chunk],
            };
            assert_eq!(forms(&thread), want_forms, "{what}: nothing past the guard");
            assert_eq!(
                thread.vault.signed.len(),
                1,
                "{what}: signed before the guard"
            );
            assert_eq!(thread.node.soc_posts, 0, "{what}: no SOC upload");
            assert_eq!(
                *thread.world.keeper.store(),
                store,
                "{what}: the store unchanged"
            );
            let rows = thread.history();
            let row = &rows.as_array().unwrap()[0];
            assert_eq!(
                row.get("status").and_then(JsValue::as_str),
                Some("failed"),
                "{what}"
            );
            assert_eq!(
                row.get("errorMessage").and_then(JsValue::as_str),
                Some("The origin is not authorized for this operation"),
                "{what}"
            );
        }
    }
}

#[test]
fn update_feed_admits_auto_at_its_guard() {
    admits_auto_at_its_guard("swarm_updateFeed");
}

#[test]
fn write_feed_entry_admits_auto_at_its_guard() {
    admits_auto_at_its_guard("swarm_writeFeedEntry");
}

#[test]
fn write_single_owner_chunk_admits_auto_at_its_guard() {
    admits_auto_at_its_guard("swarm_writeSingleOwnerChunk");
}

#[test]
fn get_signing_identity_admits_auto_at_its_guard() {
    admits_auto_at_its_guard("swarm_getSigningIdentity");
}

/// The automatic writes Codex's review of #753 names, each a feed's
/// update or inline entry, or a raw SOC, with the params `kind` names.
fn signer_cases() -> Vec<(&'static str, &'static str, Value)> {
    let data = || {
        Value::Bytes(fc_swarm_provider::value::Bytes {
            len: 2,
            kind: fc_swarm_provider::value::BytesKind::Uint8Array,
            source: fc_swarm_provider::value::Source::Inline(b"hi".to_vec()),
            data: true,
        })
    };
    vec![
        (
            "swarm_updateFeed",
            "feeds",
            Value::object([
                ("feedId", Value::str("blog")),
                ("reference", Value::str(&"ef".repeat(32))),
            ]),
        ),
        (
            "swarm_writeFeedEntry",
            "feeds",
            Value::object([("name", Value::str("blog")), ("data", data())]),
        ),
        (
            "swarm_writeSingleOwnerChunk",
            "signing",
            Value::object([
                ("identifier", Value::str(&"ab".repeat(32))),
                ("data", data()),
            ]),
        ),
    ]
}

/// A site whose `blog` feed was made under `app-scoped:0`, connected, its
/// `rule` (feeds or signing) on, and a thread for an automatic `method`.
fn signer_thread<'k>(
    keys: &'k Keys,
    method: &str,
    rule: &str,
    params: &Value,
) -> (Thread<'k>, FeedStore) {
    signer_thread_admitted(keys, method, rule, params, None)
}

/// [`signer_thread`], the rule as the request finds it when it comes set
/// to `admitted` before the machine starts (else the reference's, on for
/// the owner of the key the write signs with).
fn signer_thread_admitted<'k>(
    keys: &'k Keys,
    method: &str,
    rule: &str,
    params: &Value,
    admitted: Option<AdmittedRule>,
) -> (Thread<'k>, FeedStore) {
    signer_thread_in(keys, method, rule, params, admitted, feed_site())
}

/// [`signer_thread_admitted`] over `site`'s feed store.
fn signer_thread_in<'k>(
    keys: &'k Keys,
    method: &str,
    rule: &str,
    params: &Value,
    admitted: Option<AdmittedRule>,
    site: (JsString, FeedStore),
) -> (Thread<'k>, FeedStore) {
    let (key, mut store) = site;
    let record = fc_json::parse(&format!(
        r#"{{"topic":"t","owner":"o","manifestReference":"{}","identityId":"app-scoped:0"}}"#,
        "cd".repeat(32)
    ))
    .unwrap();
    store
        .set_feed(&key, &JsString::from("blog"), &record, 1)
        .unwrap();
    let mut world = site_world(&key, store.clone());
    world.rules.insert((key.clone(), rule.to_owned()));
    world.admitted = admitted;
    let mut thread = Thread::new(world, keys, WriteNode::new());
    thread.node.stamps = Some(STAMPS.to_owned());
    thread.start(&Call {
        method: Value::str(method),
        params: params.clone(),
        key,
        approval: Some(Approval::Auto),
        approved_owner: None,
    });
    (thread, store)
}

/// `rule`'s refusal of a write that signs as `actual`, where the rule names
/// `expected`, or none.
fn refused_for(rule: &str, expected: Option<[u8; 20]>, actual: [u8; 20]) -> Outcome {
    let text = |owner: [u8; 20]| Value::str(&format!("0x{}", hex(&owner)));
    Outcome::Error(Failure {
        data: Some(Value::object([
            ("reason", Value::str("not_auto_approved")),
            ("rule", Value::str(rule)),
            ("expected", expected.map_or(Value::Null, text)),
            ("actual", text(actual)),
        ])),
        ..Failure::not_authorized("not_auto_approved")
    })
}

/// The owner of the `blog` feed's identity (`app-scoped:0`), which the
/// site's active identity also is.
fn blog_owner(keys: &Keys) -> [u8; 20] {
    fc_evm::address_of(&keys.publishers[&0])
}

/// Design 0015, "The rule's signer": an automatic write whose rule is on
/// for another owner than the key it signs with (the feed's own identity
/// for a feed write, the active one for a raw SOC), or for none, is
/// refused as soon as that key's owner is known: nothing signed, nothing
/// uploaded, no history row, and the refusal names the rule and both
/// owners, so main can ask and retry.
#[test]
fn a_write_under_a_rule_for_another_owner_is_refused_at_its_owner() {
    let text = text_of("keys.json");
    let index = Index::new(&text).unwrap();
    let keys = keys(&index);
    let owner = blog_owner(&keys);
    for (method, rule, params) in signer_cases() {
        for expected in [Some([0x99; 20]), None] {
            let what = format!("{method}, the rule for {expected:?}");
            let admitted = expected.map_or(AdmittedRule::Unbound, AdmittedRule::Owner);
            let (mut thread, store) =
                signer_thread_admitted(&keys, method, rule, &params, Some(admitted));
            thread.world.cover = Some(RuleCover::Other(expected));
            assert_eq!(thread.run(), refused_for(rule, expected, owner), "{what}");
            assert!(thread.vault.signed.is_empty(), "{what}: nothing signed");
            assert_eq!(thread.node.soc_posts, 0, "{what}: no SOC upload");
            assert!(thread.calls.is_empty(), "{what}: no node call");
            assert_eq!(*thread.world.keeper.store(), store, "{what}");
            assert!(
                thread.history().as_array().unwrap().is_empty(),
                "{what}: no row"
            );
        }
    }
}

/// Codex's first interleaving: a write the rule covered when its owner was
/// known, whose rule is on for another owner by the time it would sign
/// (the user's later "Always allow" for a new feed under another identity,
/// say), signs nothing: refused before the signature, nothing uploaded. A
/// rule turned off meanwhile keeps the reference's order instead (the
/// signature, then the guard's refusal), as the vector
/// `write-feed-rule-off-before-write` pins.
#[test]
fn a_rule_rebound_mid_wait_refuses_before_the_signature() {
    let text = text_of("keys.json");
    let index = Index::new(&text).unwrap();
    let keys = keys(&index);
    let owner = blog_owner(&keys);
    for (method, rule, params) in signer_cases() {
        for (cover, signs) in [
            (RuleCover::Other(Some([0x99; 20])), false),
            (RuleCover::Other(None), false),
            (RuleCover::Off, true),
        ] {
            let what = format!("{method}, {cover:?} mid-wait");
            let (mut thread, store) = signer_thread(&keys, method, rule, &params);
            // The last wait before the signature: the live facts.
            let live = thread
                .run_until(|need| matches!(need, Need::Live))
                .unwrap_or_else(|| panic!("{what}: the live facts"));
            assert!(thread.vault.signed.is_empty(), "{what}");
            thread.world.cover = Some(cover);
            thread.answer(live);
            let outcome = thread.run();
            match cover {
                RuleCover::Other(expected) => {
                    assert_eq!(outcome, refused_for(rule, expected, owner), "{what}");
                }
                _ => assert_eq!(
                    outcome,
                    Outcome::Error(Failure::not_authorized("not_auto_approved")),
                    "{what}"
                ),
            }
            assert_eq!(thread.vault.signed.len(), usize::from(signs), "{what}");
            assert_eq!(thread.node.soc_posts, 0, "{what}: no SOC upload");
            assert_eq!(*thread.world.keeper.store(), store, "{what}");
        }
    }
}

/// Codex's second interleaving: a write the rule covered for the owner it
/// read, whose vault is replaced (another seed) while it waits: the vault
/// derives the key under the new seed and signs nothing for another owner
/// than the request's, and the write is refused with the rule's data;
/// nothing uploaded.
#[test]
fn a_vault_replaced_mid_wait_signs_nothing() {
    let text = text_of("keys.json");
    let index = Index::new(&text).unwrap();
    let keys = keys(&index);
    let owner = blog_owner(&keys);
    let other = [0x77; 20];
    for (method, rule, params) in signer_cases() {
        let what = method.to_owned();
        let (mut thread, store) = signer_thread(&keys, method, rule, &params);
        let live = thread
            .run_until(|need| matches!(need, Need::Live))
            .unwrap_or_else(|| panic!("{what}: the live facts"));
        thread.vault.replaced = Some(other);
        thread.answer(live);
        assert_eq!(
            thread.run(),
            refused_for(rule, Some(owner), other),
            "{what}"
        );
        assert!(thread.vault.signed.is_empty(), "{what}: nothing signed");
        assert_eq!(thread.node.soc_posts, 0, "{what}: no SOC upload");
        assert_eq!(*thread.world.keeper.store(), store, "{what}");
    }
}

/// Codex's second look at #753, its first finding: the rule as a request
/// finds it when it comes is a value, not a bit. Feed X was made under A;
/// the user's rule names B. An automatic update (or inline entry) of X, or
/// a raw SOC signed with A, is refused as soon as A's owner is known,
/// whatever the rule reads by then: turned off, or on for no signer, before
/// the readiness check answers or before the owner does, and even granted
/// for A meanwhile, the request came under the rule for B. Nothing signed,
/// nothing uploaded, no row.
#[test]
fn a_rule_changed_before_the_owner_is_known_keeps_the_owner_it_was_admitted_for() {
    let text = text_of("keys.json");
    let index = Index::new(&text).unwrap();
    let keys = keys(&index);
    let a = blog_owner(&keys);
    let b = [0x99; 20];
    for (method, rule, params) in signer_cases() {
        // A raw SOC has no readiness wait before its owner.
        let waits: &[bool] = match method {
            "swarm_writeSingleOwnerChunk" => &[true],
            _ => &[false, true],
        };
        for &at_owner in waits {
            for cover in [RuleCover::Off, RuleCover::Other(None), RuleCover::Covers] {
                let what = format!(
                    "{method}, {cover:?} before the {}",
                    if at_owner { "owner" } else { "readiness" }
                );
                let (mut thread, store) = signer_thread_admitted(
                    &keys,
                    method,
                    rule,
                    &params,
                    Some(AdmittedRule::Owner(b)),
                );
                let stop = if at_owner {
                    thread.run_until(|need| matches!(need, Need::Owner(_)))
                } else {
                    thread.run_until(|need| matches!(need, Need::Ready(_)))
                };
                let ask = stop.unwrap_or_else(|| panic!("{what}: the wait"));
                // The rule changes while the request waits: off, on for no
                // signer, or granted for A after all.
                thread.world.cover = Some(cover);
                thread.world.admitted = Some(match cover {
                    RuleCover::Off => AdmittedRule::Off,
                    RuleCover::Other(_) => AdmittedRule::Unbound,
                    RuleCover::Covers => AdmittedRule::Owner(a),
                });
                thread.answer(ask);
                assert_eq!(thread.run(), refused_for(rule, Some(b), a), "{what}");
                assert!(thread.vault.signed.is_empty(), "{what}: nothing signed");
                assert_eq!(thread.node.soc_posts, 0, "{what}: no SOC upload");
                assert!(thread.calls.is_empty(), "{what}: no node call");
                assert_eq!(*thread.world.keeper.store(), store, "{what}");
                assert!(
                    thread.history().as_array().unwrap().is_empty(),
                    "{what}: no row"
                );
            }
        }
    }
}

/// A request covered for its own owner as it came, whose rule is then on
/// for no signer while it waits for its owner, signs nothing. Its owner
/// matches the rule it came under, so it goes on; the live check just
/// before the signature refuses it. By then its row is in, and ends
/// `failed`; a feed write has asked for `/stamps`, the feed's head and its
/// chunk; a raw SOC has made no node call (its batch comes after the
/// signature). (Turned off instead, it keeps the reference's order, the
/// signature and then the guard's refusal: the compatible case
/// `a_rule_rebound_mid_wait_refuses_before_the_signature` pins.)
#[test]
fn a_covered_request_whose_rule_loses_its_owner_mid_wait_signs_nothing() {
    let text = text_of("keys.json");
    let index = Index::new(&text).unwrap();
    let keys = keys(&index);
    let a = blog_owner(&keys);
    for (method, rule, params) in signer_cases() {
        let what = method.to_owned();
        let (mut thread, store) =
            signer_thread_admitted(&keys, method, rule, &params, Some(AdmittedRule::Owner(a)));
        let ask = thread
            .run_until(|need| matches!(need, Need::Owner(_)))
            .unwrap_or_else(|| panic!("{what}: the owner"));
        thread.world.cover = Some(RuleCover::Other(None));
        thread.answer(ask);
        assert_eq!(thread.run(), refused_for(rule, None, a), "{what}");
        assert!(thread.vault.signed.is_empty(), "{what}: nothing signed");
        assert_eq!(thread.node.soc_posts, 0, "{what}: no SOC upload");
        assert_eq!(*thread.world.keeper.store(), store, "{what}");
        let want: &[Form] = match method {
            "swarm_writeSingleOwnerChunk" => &[],
            _ => &[Form::Stamps, Form::FeedHead, Form::Chunk],
        };
        let forms: Vec<Form> = thread.calls.iter().map(|c| c.call.form).collect();
        assert_eq!(forms, want, "{what}: the calls before the live check");
        failed_row(&thread, &what);
    }
}

/// A stale automatic request, its rule revoked (or left with no signer)
/// before it came: refused as soon as its key's owner is known, before any
/// row, any node call past the readiness check, any signature.
#[test]
fn a_stale_automatic_request_after_a_revoke_signs_nothing() {
    let text = text_of("keys.json");
    let index = Index::new(&text).unwrap();
    let keys = keys(&index);
    let a = blog_owner(&keys);
    for (method, rule, params) in signer_cases() {
        for admitted in [AdmittedRule::Off, AdmittedRule::Unbound] {
            let what = format!("{method}, {admitted:?}");
            let (mut thread, store) =
                signer_thread_admitted(&keys, method, rule, &params, Some(admitted));
            let want = match admitted {
                AdmittedRule::Unbound => refused_for(rule, None, a),
                _ => Outcome::Error(Failure::not_authorized("not_auto_approved")),
            };
            assert_eq!(thread.run(), want, "{what}");
            assert!(thread.vault.signed.is_empty(), "{what}: nothing signed");
            assert_eq!(thread.node.soc_posts, 0, "{what}: no SOC upload");
            assert!(thread.calls.is_empty(), "{what}: no node call");
            assert_eq!(*thread.world.keeper.store(), store, "{what}");
            assert!(
                thread.history().as_array().unwrap().is_empty(),
                "{what}: no row"
            );
        }
    }
}

/// Codex's raw SOC case: a raw SOC covered for A as it came; while it
/// waits for its live facts, the site makes another exclusive identity B
/// active and turns signing off. The re-check finds B, asks for B's owner
/// (the second lookup), and refuses it against the owner the request came
/// for: nothing signed, nothing uploaded, no node call. The refusal comes
/// after the row's insert (which precedes the live facts, as in the
/// reference), so the row is there and ends `failed`.
#[test]
fn a_raw_soc_switched_to_another_identity_mid_wait_signs_nothing() {
    let text = text_of("keys.json");
    let index = Index::new(&text).unwrap();
    let keys = keys(&index);
    let a = fc_evm::address_of(&keys.publishers[&0]);
    let b = fc_evm::address_of(&keys.publishers[&1]);
    let key = JsString::from("https://app.example");
    let site = {
        let text = r#"{"version":2,"nextPublisherKeyIndex":2,"origins":{"https://app.example":{"activeIdentityId":"app-scoped:0","identities":{"app-scoped:0":{"id":"app-scoped:0","mode":"app-scoped","publisherKeyIndex":0,"walletIndex":null,"label":"App-scoped identity 1","createdAt":1767225550123,"lastUsedAt":null},"app-scoped:1":{"id":"app-scoped:1","mode":"app-scoped","publisherKeyIndex":1,"walletIndex":null,"label":"App-scoped identity 2","createdAt":1767225550123,"lastUsedAt":null}},"feedGranted":true,"grantedAt":1767225550123,"feeds":{}}}}"#;
        (
            key.clone(),
            FeedStore::load(Some(text.as_bytes()), 0, |_| false).store,
        )
    };
    let (_, rule, params) = signer_cases().into_iter().nth(2).unwrap();
    let (mut thread, _) = signer_thread_in(
        &keys,
        "swarm_writeSingleOwnerChunk",
        rule,
        &params,
        Some(AdmittedRule::Owner(a)),
        site,
    );
    let live = thread
        .run_until(|need| matches!(need, Need::Live))
        .expect("the live facts");
    assert!(matches!(
        thread.change(FeedChange::ActivateIdentity {
            key: key.clone(),
            identity_id: JsValue::string("app-scoped:1"),
            source: Source::User,
        }),
        Ran::Applied(Ok(_))
    ));
    thread.world.cover = Some(RuleCover::Off);
    thread.answer(live);
    assert_eq!(thread.run(), refused_for(rule, Some(a), b), "B refused");
    assert!(thread.vault.signed.is_empty(), "nothing signed");
    assert_eq!(thread.node.soc_posts, 0, "no SOC upload");
    assert!(thread.calls.is_empty(), "no node call");
    failed_row(&thread, "B refused");
}

/// The thread's one history row, ended `failed` with the refusal's text.
fn failed_row(thread: &Thread<'_>, what: &str) {
    let rows = thread.history();
    let rows = rows.as_array().unwrap();
    assert_eq!(rows.len(), 1, "{what}: one row");
    assert_eq!(
        rows[0].get("status").and_then(JsValue::as_str),
        Some("failed"),
        "{what}"
    );
    assert_eq!(
        rows[0].get("errorMessage").and_then(JsValue::as_str),
        Some("The origin is not authorized for this operation"),
        "{what}"
    );
}

/// A new feed (`swarm_createFeed`) takes the same admission: its rule as
/// the request came, off, on for no signer, or on for another owner than
/// the active identity's, refuses it as soon as that owner is known,
/// whatever the rule reads by then; on for that owner, it is made.
/// Refused: no row, no node call, the store unchanged.
#[test]
fn a_new_feed_is_admitted_for_the_owner_its_rule_named() {
    let text = text_of("keys.json");
    let index = Index::new(&text).unwrap();
    let keys = keys(&index);
    let a = blog_owner(&keys);
    let b = [0x99; 20];
    for (admitted, want) in [
        (
            AdmittedRule::Off,
            Some(Outcome::Error(Failure::not_authorized("not_auto_approved"))),
        ),
        (AdmittedRule::Unbound, Some(refused_for("feeds", None, a))),
        (
            AdmittedRule::Owner(b),
            Some(refused_for("feeds", Some(b), a)),
        ),
        (AdmittedRule::Owner(a), None),
    ] {
        let what = format!("{admitted:?}");
        let (key, store) = feed_site();
        let mut world = site_world(&key, store.clone());
        world.rules.insert((key.clone(), "feeds".to_owned()));
        world.admitted = Some(admitted);
        let mut thread = Thread::new(world, &keys, WriteNode::new());
        thread.node.stamps = Some(STAMPS.to_owned());
        thread.start(&Call {
            method: Value::str("swarm_createFeed"),
            params: Value::object([("name", Value::str("news"))]),
            key,
            approval: Some(Approval::Auto),
            approved_owner: None,
        });
        // Granted for A after all while it waits: the rule it came under
        // decides.
        let ask = thread
            .run_until(|need| matches!(need, Need::Owner(_)))
            .unwrap_or_else(|| panic!("{what}: the owner"));
        thread.world.admitted = Some(AdmittedRule::Owner(a));
        thread.answer(ask);
        let outcome = thread.run();
        match want {
            Some(want) => {
                assert_eq!(outcome, want, "{what}");
                assert!(thread.calls.is_empty(), "{what}: no node call");
                assert!(
                    thread.history().as_array().unwrap().is_empty(),
                    "{what}: no row"
                );
                assert_eq!(*thread.world.keeper.store(), store, "{what}");
            }
            None => assert!(matches!(outcome, Outcome::Result(_)), "{what}: {outcome:?}"),
        }
        assert!(thread.vault.signed.is_empty(), "{what}: nothing signed");
    }
}

/// Design 0015, "The approved owner": a site whose `blog` feed was made
/// under `app-scoped:0`, connected, and a thread for a `method` the user
/// approved, for `approved` (the owner main's prompt showed), or with none
/// (an older main), over `site`'s feed store.
fn user_thread_in<'k>(
    keys: &'k Keys,
    method: &str,
    params: &Value,
    approved: Option<[u8; 20]>,
    site: (JsString, FeedStore),
) -> (Thread<'k>, FeedStore) {
    let (key, mut store) = site;
    let record = fc_json::parse(&format!(
        r#"{{"topic":"t","owner":"o","manifestReference":"{}","identityId":"app-scoped:0"}}"#,
        "cd".repeat(32)
    ))
    .unwrap();
    store
        .set_feed(&key, &JsString::from("blog"), &record, 1)
        .unwrap();
    let world = site_world(&key, store.clone());
    let mut thread = Thread::new(world, keys, WriteNode::new());
    thread.node.stamps = Some(STAMPS.to_owned());
    thread.start(&Call {
        method: Value::str(method),
        params: params.clone(),
        key,
        approval: Some(Approval::User),
        approved_owner: approved,
    });
    (thread, store)
}

/// The refusal of a write the user approved for `expected` that signs as
/// `actual`: 4100 `signer_changed`, naming both owners.
fn signer_changed_for(expected: [u8; 20], actual: [u8; 20]) -> Outcome {
    let text = |owner: [u8; 20]| Value::str(&format!("0x{}", hex(&owner)));
    Outcome::Error(Failure {
        data: Some(Value::object([
            ("reason", Value::str("signer_changed")),
            ("expected", text(expected)),
            ("actual", text(actual)),
        ])),
        ..Failure::not_authorized("signer_changed")
    })
}

/// The signed writes, and a new feed's create, each as the user approves
/// it.
fn user_cases() -> Vec<(&'static str, Value)> {
    let mut cases: Vec<(&'static str, Value)> = signer_cases()
        .into_iter()
        .map(|(method, _, params)| (method, params))
        .collect();
    cases.push((
        "swarm_createFeed",
        Value::object([("name", Value::str("news"))]),
    ));
    cases
}

/// Design 0015, "The approved owner" (Codex's review of the browser's
/// 0.49.0 pin, A1): a write the user approved for an owner goes on only for
/// it. For each signed write and a new feed's create:
/// - approved for the owner its key resolves to (`app-scoped:0`'s, the
///   feed's identity and the active one): it goes on, and the vault is
///   asked to sign only for that owner;
/// - approved for another: refused `signer_changed` as soon as the owner
///   is known, naming both, with nothing signed, no node call and no row;
/// - with no approved owner (an older main): as before.
#[test]
fn a_user_approved_write_goes_on_only_for_the_owner_it_was_approved_for() {
    let text = text_of("keys.json");
    let index = Index::new(&text).unwrap();
    let keys = keys(&index);
    let a = blog_owner(&keys);
    let b = [0x99; 20];
    for (method, params) in user_cases() {
        let signs = method != "swarm_createFeed";
        for approved in [Some(a), None] {
            let what = format!("{method}, approved for {approved:?}");
            let (mut thread, _) = user_thread_in(&keys, method, &params, approved, feed_site());
            let outcome = thread.run();
            assert!(matches!(outcome, Outcome::Result(_)), "{what}: {outcome:?}");
            if signs {
                assert_eq!(thread.vault.signed.len(), 1, "{what}: one signature");
                assert_eq!(thread.vault.signed[0].expect, Some(a), "{what}: for A");
            } else {
                let owner = thread
                    .world
                    .keeper
                    .store()
                    .feed(
                        &JsString::from("https://app.example"),
                        &JsString::from("news"),
                    )
                    .and_then(|feed| {
                        feed.get("owner")
                            .and_then(JsValue::as_str)
                            .map(str::to_owned)
                    })
                    .expect("the feed made");
                assert_eq!(owner, fc_evm::checksum_address(&a), "{what}");
            }
        }
        let what = format!("{method}, approved for another owner");
        let (mut thread, store) = user_thread_in(&keys, method, &params, Some(b), feed_site());
        assert_eq!(thread.run(), signer_changed_for(b, a), "{what}");
        assert!(thread.vault.signed.is_empty(), "{what}: nothing signed");
        assert_eq!(thread.node.soc_posts, 0, "{what}: no SOC upload");
        assert!(thread.calls.is_empty(), "{what}: no node call");
        assert!(
            thread.history().as_array().unwrap().is_empty(),
            "{what}: no row"
        );
        assert_eq!(*thread.world.keeper.store(), store, "{what}");
    }
}

/// Codex's A1: the user approves a raw SOC for A; while it waits for its
/// live facts, another window makes B active. The re-check finds B and
/// asks for B's owner (the second lookup). Approved for A, the replacement
/// is refused `signer_changed` (A expected, B actual), with nothing signed
/// or uploaded. With no approved owner (an older main), it signs as B, as
/// before.
#[test]
fn a_user_approved_raw_soc_switched_to_another_identity_mid_wait_signs_nothing() {
    let text = text_of("keys.json");
    let index = Index::new(&text).unwrap();
    let keys = keys(&index);
    let a = fc_evm::address_of(&keys.publishers[&0]);
    let b = fc_evm::address_of(&keys.publishers[&1]);
    let key = JsString::from("https://app.example");
    let (_, _, params) = signer_cases().into_iter().nth(2).unwrap();
    for approved in [Some(a), None] {
        let what = format!("approved for {approved:?}");
        let (mut thread, _) = user_thread_in(
            &keys,
            "swarm_writeSingleOwnerChunk",
            &params,
            approved,
            two_identities(&key),
        );
        let live = thread
            .run_until(|need| matches!(need, Need::Live))
            .expect("the live facts");
        assert!(matches!(
            thread.change(FeedChange::ActivateIdentity {
                key: key.clone(),
                identity_id: JsValue::string("app-scoped:1"),
                source: Source::User,
            }),
            Ran::Applied(Ok(_))
        ));
        thread.answer(live);
        let outcome = thread.run();
        if approved.is_some() {
            assert_eq!(outcome, signer_changed_for(a, b), "{what}");
            assert!(thread.vault.signed.is_empty(), "{what}: nothing signed");
            assert_eq!(thread.node.soc_posts, 0, "{what}: no SOC upload");
            assert!(thread.calls.is_empty(), "{what}: no node call");
            failed_row(&thread, &what);
        } else {
            assert!(matches!(outcome, Outcome::Result(_)), "{what}: {outcome:?}");
            assert_eq!(thread.vault.signed.len(), 1, "{what}");
            assert_eq!(
                thread.vault.signed[0].expect,
                Some(b),
                "{what}: signed as B"
            );
        }
    }
}

/// `key`'s feed store with two exclusive identities, `app-scoped:0`
/// active.
fn two_identities(key: &JsString) -> (JsString, FeedStore) {
    let text = r#"{"version":2,"nextPublisherKeyIndex":2,"origins":{"https://app.example":{"activeIdentityId":"app-scoped:0","identities":{"app-scoped:0":{"id":"app-scoped:0","mode":"app-scoped","publisherKeyIndex":0,"walletIndex":null,"label":"App-scoped identity 1","createdAt":1767225550123,"lastUsedAt":null},"app-scoped:1":{"id":"app-scoped:1","mode":"app-scoped","publisherKeyIndex":1,"walletIndex":null,"label":"App-scoped identity 2","createdAt":1767225550123,"lastUsedAt":null}},"feedGranted":true,"grantedAt":1767225550123,"feeds":{}}}}"#;
    (
        key.clone(),
        FeedStore::load(Some(text.as_bytes()), 0, |_| false).store,
    )
}

/// A write the user approved for A whose vault is replaced (another seed)
/// by its signature: the vault derives another owner and signs nothing, and
/// the write is refused `signer_changed`. With no approved owner, the old
/// answer: the signature's mismatch, nothing signed either.
#[test]
fn a_user_approved_write_whose_vault_is_replaced_mid_wait_signs_nothing() {
    let text = text_of("keys.json");
    let index = Index::new(&text).unwrap();
    let keys = keys(&index);
    let a = blog_owner(&keys);
    let other = [0x77; 20];
    for (method, _, params) in signer_cases() {
        for approved in [Some(a), None] {
            let what = format!("{method}, approved for {approved:?}");
            let (mut thread, store) = user_thread_in(&keys, method, &params, approved, feed_site());
            let live = thread
                .run_until(|need| matches!(need, Need::Live))
                .unwrap_or_else(|| panic!("{what}: the live facts"));
            thread.vault.replaced = Some(other);
            thread.answer(live);
            let outcome = thread.run();
            match approved {
                Some(_) => assert_eq!(outcome, signer_changed_for(a, other), "{what}"),
                None => assert!(
                    matches!(&outcome, Outcome::Error(f) if f.message.as_str().contains("does not match")),
                    "{what}: {outcome:?}"
                ),
            }
            assert!(thread.vault.signed.is_empty(), "{what}: nothing signed");
            assert_eq!(thread.node.soc_posts, 0, "{what}: no SOC upload");
            assert_eq!(*thread.world.keeper.store(), store, "{what}");
        }
    }
}

/// Codex's A2, one create's view: a create of `news` the user approved,
/// whose feed another create made (under another identity) while it
/// waited for the feed's topic. Once it holds the topic it looks for the
/// feed again, and answers that record, as a create that came after it
/// would: no row, no manifest, and the record left as the other create
/// made it, its owner the key its writes sign with.
#[test]
fn a_create_that_finds_its_feed_made_meanwhile_answers_that_record() {
    let text = text_of("keys.json");
    let index = Index::new(&text).unwrap();
    let keys = keys(&index);
    let a = fc_evm::address_of(&keys.publishers[&0]);
    let b = fc_evm::address_of(&keys.publishers[&1]);
    let key = JsString::from("https://app.example");
    let params = Value::object([("name", Value::str("news"))]);
    let (mut thread, _) = user_thread_in(
        &keys,
        "swarm_createFeed",
        &params,
        Some(a),
        two_identities(&key),
    );
    let lock = thread
        .run_until(|need| matches!(need, Need::Lock(_)))
        .expect("the topic");
    // The other create's record, under B.
    let other = fc_json::parse(&format!(
        r#"{{"topic":"{}","owner":"{}","manifestReference":"{}","identityId":"app-scoped:1"}}"#,
        hex(&fc_swarm::feed::topic("https://app.example/news")),
        fc_evm::checksum_address(&b),
        "ef".repeat(32)
    ))
    .unwrap();
    assert!(matches!(
        thread.change(FeedChange::SetFeed {
            key: key.clone(),
            name: JsString::from("news"),
            data: other,
        }),
        Ran::Applied(Ok(_))
    ));
    let made = thread.world.keeper.store().clone();
    thread.answer(lock);
    let outcome = thread.run();
    let Outcome::Result(result) = &outcome else {
        panic!("{outcome:?}");
    };
    let owner = fc_evm::checksum_address(&b);
    assert_eq!(
        result.get("owner").as_js_string().map(JsString::as_str),
        Some(owner.as_str())
    );
    assert!(thread.calls.is_empty(), "no manifest");
    assert!(thread.history().as_array().unwrap().is_empty(), "no row");
    assert_eq!(
        *thread.world.keeper.store(),
        made,
        "the other create's record"
    );
}

/// Codex's review of #756: a large entry the user approved for A (the
/// feed's identity's owner), whose seed changes after its bytes are
/// uploaded, before its signature. Its bytes are on the node, but the vault
/// derives another owner at the signature and signs nothing: refused
/// `signer_changed` (A expected, the new owner actual), no signature, no
/// SOC upload, and the row ends `failed`.
#[test]
fn a_large_entrys_seed_change_after_its_bytes_signs_nothing() {
    let text = text_of("keys.json");
    let index = Index::new(&text).unwrap();
    let keys = keys(&index);
    let a = blog_owner(&keys);
    let other = [0x77; 20];
    let data = content("seed/5000", 5000);
    let root = hex(&fc_swarm::chunker::root_of(&data).unwrap().address());
    let (key, mut store) = feed_site();
    let record = fc_json::parse(&format!(
        r#"{{"topic":"t","owner":"o","manifestReference":"{}","identityId":"app-scoped:0"}}"#,
        "cd".repeat(32)
    ))
    .unwrap();
    store
        .set_feed(&key, &JsString::from("blog"), &record, 1)
        .unwrap();
    let mut node = WriteNode::new();
    node.stamps = Some(STAMPS.to_owned());
    let mut reply = ReplySpec::ok(
        format!(r#"{{"reference":"{root}"}}"#).into_bytes(),
        "application/json; charset=utf-8",
    );
    reply.status = 201;
    reply.status_text = "Created".to_owned();
    node.rules.push(WriteRule {
        method: Some("POST".to_owned()),
        path: Some("/bytes".to_owned()),
        prefix: None,
        reply,
        world: None,
    });
    let mut thread = Thread::new(site_world(&key, store.clone()), &keys, node);
    thread.start(&Call {
        method: Value::str("swarm_writeFeedEntry"),
        params: Value::object([
            ("name", Value::str("blog")),
            (
                "data",
                Value::Bytes(fc_swarm_provider::value::Bytes {
                    len: data.len() as u64,
                    kind: fc_swarm_provider::value::BytesKind::Uint8Array,
                    source: fc_swarm_provider::value::Source::Inline(data.clone()),
                    data: true,
                }),
            ),
        ]),
        key,
        approval: Some(Approval::User),
        approved_owner: Some(a),
    });
    let uploaded = |thread: &Thread<'_>| thread.calls.iter().any(|c| c.call.form == Form::BytesUp);
    // The live facts before the signature, the bytes uploaded by then.
    loop {
        let live = thread
            .run_until(|need| matches!(need, Need::Live))
            .expect("the live facts");
        if uploaded(&thread) {
            thread.vault.replaced = Some(other);
            thread.answer(live);
            break;
        }
        thread.answer(live);
    }
    assert_eq!(thread.run(), signer_changed_for(a, other));
    assert!(uploaded(&thread), "the bytes uploaded");
    assert!(thread.vault.signed.is_empty(), "nothing signed");
    assert_eq!(thread.node.soc_posts, 0, "no SOC upload");
    assert_eq!(*thread.world.keeper.store(), store, "the store unchanged");
    failed_row(&thread, "replaced after the bytes");
}
