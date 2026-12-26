//! What the feed and SOC writes share (design 0015, "Feeds, SOCs and
//! SW-1"), in the reference's terms:
//!
//! - **the identity and its key** (swarm-provider-ipc.js's
//!   `getActiveOriginIdentity`, `getFeedIdentity`, `unavailableIdentityError`;
//!   swarm-signer.js's `resolveSwarmSigner`): the core picks the key from
//!   its own store, by the page's key, never main;
//! - **the vault's answers**: a key's owner, and a signature checked as
//!   `createSwarmSigner` checks it;
//! - **the effect's guard** (`meta.page.effect` and `whileGranted`): just
//!   before each upload, in the step that makes it and in the reference's
//!   order, the page's name still binding its key, for an automatic
//!   request Agent custody and the site's rule, the document still under
//!   the key (asked live: [`Live`], design 0015's D1), then the connection
//!   and the feed grant; and before each signature, the name and the
//!   document (design 0015, "Name checks": before each effect, a signature
//!   among them);
//! - **the batch** from one `/stamps` read (`selectBestBatch`, deviation
//!   `stamps-one-read`), and the node's replies to the uploads;
//! - **the history row** (`addEntry`, `updateEntry`) and the failures after
//!   it, each with the row's text and the page's error.

use fc_json::{JsString, JsValue};
use fc_swarm::PreparedChunk;

use crate::ReplyError;
use crate::chunks::hex;
use crate::errors::{self, ServiceError, Site, node_write_error};
use crate::js::{is_integer, strip_bom, to_lower};
use crate::json::{ReadError, Reader, Token};
use crate::machine::node::{Failed, JSON_REPLY_CAP, transport_text};
use crate::machine::{
    AdmittedRule, AfterInsert, Approval, AskId, Body, Closing, Cx, Event, Failure, Form, InFlight,
    Live, NodeCall, Outcome, RowEnd, RuleCover, SignKey, StoreWrite, World,
};
use crate::stamps::{BatchId, SelectOptions, read_stamps, select_best_batch};
use crate::stores::feeds::{
    APP_SCOPED, BEE_WALLET, ETHEREUM_WALLET, ETHEREUM_WALLET_UNAVAILABLE, identity_mode, site_key,
};
use crate::stores::manifests::Capability;
use crate::stores::{history, is_str, object, template, text};
use crate::value::Value;
use crate::zod::{Expected, Issue, Issues, Received, Segment};

/// A failure after the history row: the row's `errorMessage` and the
/// page's error.
#[derive(Debug, Clone, PartialEq)]
pub(crate) struct Fail {
    pub message: JsString,
    pub page: Failure,
    /// A refusal the handler answers inside its `try` (a guard's, a
    /// re-check's), rather than an error its `catch` maps: where the row's
    /// last update sits, which decides what follows if that write fails.
    pub refused: bool,
}

impl Fail {
    /// What a service threw, through `nodeWriteError`.
    pub fn thrown(err: &ServiceError) -> Fail {
        Fail {
            message: err.message.clone(),
            page: node_write_error(err).into(),
            refused: false,
        }
    }

    /// A plain `Error(message)` a service threw, through `nodeWriteError`.
    pub fn text(message: impl Into<JsString>) -> Fail {
        Fail::thrown(&ServiceError::plain(message.into()))
    }

    /// An answer the page gets as it is (a guard's refusal); the row takes
    /// its message.
    pub fn answer(page: Failure) -> Fail {
        Fail {
            message: page.message.clone(),
            page,
            refused: false,
        }
    }

    /// A refusal the handler answers as it is, inside its `try` (a guard's,
    /// a re-check's); the row takes its message.
    pub fn refused(page: Failure) -> Fail {
        Fail {
            refused: true,
            ..Fail::answer(page)
        }
    }

    /// A service's error with its own page answer (`index_already_exists`,
    /// the empty entry's `payload_too_large`), which the `catch` maps.
    pub fn mapped(message: impl Into<JsString>, page: Failure) -> Fail {
        Fail {
            message: message.into(),
            page,
            refused: false,
        }
    }

    /// A node call that failed before any reply: its class's text
    /// (deviation `transport-error-text`); main's pool full is `busy`; a
    /// reply past its cap `Swarm node reply too large` (`reply-bounds`).
    pub fn transport(failed: Failed) -> Fail {
        match failed {
            Failed::Busy => Fail::answer(Failure::busy()),
            Failed::TooLarge => Fail::answer(errors::reply_too_large().into()),
            class => Fail::text(transport_text(class)),
        }
    }

    /// A JSON reply that isn't read: not JSON (`reply-syntax`), past a cap,
    /// or nested too deep (`error`).
    pub fn reply(err: ReplyError) -> Fail {
        match err {
            ReplyError::Syntax(_) => Fail::answer(errors::reply_not_json().into()),
            ReplyError::TooLarge => Fail::transport(Failed::TooLarge),
            ReplyError::TooDeep => Fail::transport(Failed::Error),
        }
    }

    /// An answer of the wrong kind, which strict reading already refuses,
    /// or a call main's grammar refused: -32603 `Internal error`.
    pub fn internal() -> Fail {
        Fail::answer(Failure::internal_error())
    }
}

impl From<ReadError> for Fail {
    fn from(err: ReadError) -> Self {
        Fail::reply(err.into())
    }
}

// --- identities and keys ---------------------------------------------------

/// `unavailableIdentityError(identity)` (#89): a stored `ethereum-wallet`
/// identity's -32603, before node readiness.
pub(crate) fn unavailable(identity: Option<&JsValue>) -> Result<(), Failure> {
    if is_str(Some(&identity_mode(identity)), ETHEREUM_WALLET) {
        return Err(Failure::internal(ETHEREUM_WALLET_UNAVAILABLE));
    }
    Ok(())
}

/// `resolveSwarmSigner(identity)` up to its vault call: the identity's key
/// reference, or what it throws first.
pub(crate) fn signer_key(identity: Option<&JsValue>) -> Result<SignKey, Failure> {
    let mode = identity_mode(identity);
    if is_str(Some(&mode), BEE_WALLET) {
        return Ok(SignKey::BeeWallet);
    }
    if is_str(Some(&mode), APP_SCOPED) {
        // Either kind: at the counter's index, or the site's own (#1155).
        let Some(JsValue::Number(index)) = identity.and_then(|i| i.get("publisherKeyIndex")) else {
            return match identity.and_then(site_key) {
                Some(key) => Ok(SignKey::SitePublisher(key)),
                None => Err(Failure::internal(
                    "App-scoped identity is missing a publisher key index",
                )),
            };
        };
        // identity-manager.js's `getPublisherAddress`.
        if *index < 0.0 || !is_integer(*index) {
            return Err(Failure::internal(
                "Origin index must be a non-negative integer",
            ));
        }
        // The vault refuses an index past BIP-32's hardened range itself;
        // one past u32 reaches it as u32::MAX, refused the same way.
        #[expect(
            clippy::cast_possible_truncation,
            clippy::cast_sign_loss,
            reason = "a non-negative integer, saturated"
        )]
        let index = *index as u64;
        return Ok(SignKey::Publisher(u32::try_from(index).unwrap_or(u32::MAX)));
    }
    if is_str(Some(&mode), ETHEREUM_WALLET) {
        return Err(Failure::internal(ETHEREUM_WALLET_UNAVAILABLE));
    }
    let shown = template(&mode).unwrap_or_else(|thrown| thrown.message);
    Err(Failure::internal(format!("Unknown identity mode: {shown}")))
}

/// The vault's answer for `key`'s owner: the address, or the reference's
/// text for a locked vault (`VAULT_LOCKED_MESSAGE`, or
/// `getPublisherAddress`'s).
pub(crate) fn owner(key: SignKey, event: Event) -> Result<[u8; 20], Failure> {
    match event {
        Event::Owner(Ok(Some(owner))) => Ok(owner),
        Event::Owner(Ok(None)) => Err(Failure::internal(match key {
            SignKey::BeeWallet => "Vault is locked",
            SignKey::Publisher(_) | SignKey::SitePublisher(_) => {
                "Vault must be unlocked to derive publisher keys"
            }
        })),
        Event::Owner(Err(text)) => Err(Failure::internal(text)),
        _ => Err(Failure::internal_error()),
    }
}

/// The vault's signature of `prepared` for `owner`, checked as
/// `createSwarmSigner` checks it: the owner its own, a wire signature (`v`
/// 27 or 28) that recovers to it.
pub(crate) fn signature(
    event: Event,
    owner: &[u8; 20],
    prepared: &PreparedChunk,
) -> Result<[u8; 65], Fail> {
    match event {
        Event::Signed(Ok(signed)) => {
            let v = signed.signature[64];
            let recovered = fc_evm::recover_address(&prepared.digest(), &signed.signature).ok();
            if signed.owner != *owner || !(v == 27 || v == 28) || recovered != Some(*owner) {
                return Err(Fail::text(SIGNATURE_MISMATCH));
            }
            Ok(signed.signature)
        }
        Event::Signed(Err(text)) => Err(Fail::text(text)),
        Event::NotSigned { .. } => Err(Fail::text(SIGNATURE_MISMATCH)),
        _ => Err(Fail::internal()),
    }
}

// --- the effect's guard ----------------------------------------------------

/// `feedNotGranted()`.
pub(crate) fn feed_not_granted() -> Failure {
    Failure::not_authorized("feed_not_granted")
}

/// An owner as the rule refusal's data names it: `0x` and 40 lowercase hex
/// digits, as the grants hold it.
fn owner_text(owner: &[u8; 20]) -> Value {
    Value::str(&format!("0x{}", hex(owner)))
}

/// The refusal of a write that `capability`'s rule (the feed rule, the
/// signing rule) approved, and that signs as `actual` where the rule names
/// `expected`, or none (design 0015, "The rule's signer"): `not_auto_approved`,
/// its data naming the rule and both owners (addresses only), so main can
/// ask the user and retry the write as they approve it.
pub(crate) fn rule_refused(
    capability: Capability,
    expected: Option<&[u8; 20]>,
    actual: &[u8; 20],
) -> Failure {
    Failure {
        data: Some(Value::object([
            ("reason", Value::str("not_auto_approved")),
            ("rule", Value::str(capability.key())),
            ("expected", expected.map_or(Value::Null, owner_text)),
            ("actual", owner_text(actual)),
        ])),
        ..Failure::not_authorized("not_auto_approved")
    }
}

/// A write a rule approved refused where `capability`'s rule is on for
/// another owner than `owner`, the write's, or for none (design 0015, "The
/// rule's signer"). A rule that's off is left to the guard, in the
/// reference's order; one that covers `owner` goes on.
pub(crate) fn not_another_owner<W: World>(
    cx: &Cx<'_, W>,
    approval: Option<Approval>,
    capability: Capability,
    owner: &[u8; 20],
) -> Result<(), Failure> {
    if approval != Some(Approval::Auto) {
        return Ok(());
    }
    match cx.world.rule_cover(cx.origin, capability, owner) {
        RuleCover::Other(expected) => Err(rule_refused(capability, expected.as_ref(), owner)),
        RuleCover::Off | RuleCover::Covers => Ok(()),
    }
}

/// A write a rule approved, checked against the rule as the request found
/// it when it came (`admitted`), for `owner`, the owner of the key it
/// resolved (the first, and any that replaces it): it goes on only where
/// the rule was on for that very owner (design 0015, "The rule's signer").
/// Off then, it is refused plainly; on for no signer, or for another, with
/// the owners named ([`rule_refused`]). A request the user approved isn't
/// checked.
pub(crate) fn admitted_for(
    approval: Option<Approval>,
    capability: Capability,
    admitted: Option<AdmittedRule>,
    owner: &[u8; 20],
) -> Result<(), Failure> {
    if approval != Some(Approval::Auto) {
        return Ok(());
    }
    match admitted {
        Some(AdmittedRule::Owner(granted)) if granted == *owner => Ok(()),
        Some(AdmittedRule::Owner(granted)) => Err(rule_refused(capability, Some(&granted), owner)),
        Some(AdmittedRule::Unbound) => Err(rule_refused(capability, None, owner)),
        Some(AdmittedRule::Off) | None => Err(Failure::not_authorized("not_auto_approved")),
    }
}

/// The refusal of a write the user approved for `expected`, the owner
/// main's prompt showed, whose key's owner is `actual` (design 0015, "The
/// approved owner"): 4100 `signer_changed`, its data naming both owners
/// (addresses only), so main can show the owner the write signs as and
/// ask again.
pub(crate) fn signer_changed(expected: &[u8; 20], actual: &[u8; 20]) -> Failure {
    Failure {
        data: Some(Value::object([
            ("reason", Value::str("signer_changed")),
            ("expected", owner_text(expected)),
            ("actual", owner_text(actual)),
        ])),
        ..Failure::not_authorized("signer_changed")
    }
}

/// A write the user approved for `approved`, the owner main's prompt
/// showed, checked against `owner`, the owner of the key it resolved (the
/// first, and any that replaces it): it goes on only for that very owner
/// (design 0015, "The approved owner"). A request with no approved owner
/// (an older main), or one a rule approved, isn't checked here.
pub(crate) fn approved_for(
    approval: Option<Approval>,
    approved: Option<[u8; 20]>,
    owner: &[u8; 20],
) -> Result<(), Failure> {
    match (approval, approved) {
        (Some(Approval::User), Some(approved)) if approved != *owner => {
            Err(signer_changed(&approved, owner))
        }
        _ => Ok(()),
    }
}

/// The owner the vault may sign for: for a request a rule approved, the
/// owner the rule was on for as the request came, which [`admitted_for`]
/// held equal to the key's; for one the user approved for an owner, that
/// owner, which [`approved_for`] held equal to the key's; else the key's.
pub(crate) fn expected_owner(
    approval: Option<Approval>,
    admitted: Option<AdmittedRule>,
    approved: Option<[u8; 20]>,
    owner: &[u8; 20],
) -> [u8; 20] {
    match (approval, admitted, approved) {
        (Some(Approval::Auto), Some(AdmittedRule::Owner(granted)), _) => granted,
        (Some(Approval::User), _, Some(approved)) => approved,
        _ => *owner,
    }
}

/// The vault signed nothing for a request whose owner was `expected`: the
/// key it derived now has `actual` (a vault replaced since). For a request
/// a rule approved, the rule's refusal; for one the user approved for an
/// owner, `signer_changed`; for one with no approved owner, the
/// signature's mismatch, as before the vault checked it.
pub(crate) fn not_signed(
    approval: Option<Approval>,
    approved: Option<[u8; 20]>,
    capability: Capability,
    expected: &[u8; 20],
    actual: &[u8; 20],
) -> Fail {
    match (approval, approved) {
        (Some(Approval::Auto), _) => {
            Fail::refused(rule_refused(capability, Some(expected), actual))
        }
        (Some(Approval::User), Some(_)) => Fail::refused(signer_changed(expected, actual)),
        _ => Fail::text(SIGNATURE_MISMATCH),
    }
}

/// A signature the vault returned that isn't the owner's.
const SIGNATURE_MISMATCH: &str = "The identity core returned a chunk signature that does not match";

/// The effect's guard (page-swarm.js's `guardEffect`, then the provider's
/// `whileGranted` with the feed grant), in the step that makes the effect,
/// once the live facts asked after its last wait answer, in the
/// reference's order: the page's name still binds its key; for a request
/// the site's rule approved, the agent doesn't hold its tab and the rule
/// stands (`AGENT_CUSTODY`, `RULE_OFF`); the document is still under the
/// key; the site is still connected and still has its feed grant. A feed
/// write's or a raw SOC's rule stands only for the owner the write signs
/// as (`signer`, design 0015's "The rule's signer"): on for another, or
/// for none, it is refused with its data ([`rule_refused`]). One that signs
/// nothing (an existing feed's record, the signing identity's address)
/// reads the flag alone.
pub(crate) fn guard<W: World>(
    cx: &Cx<'_, W>,
    live: Live,
    approval: Option<Approval>,
    capability: Capability,
    signer: Option<&[u8; 20]>,
) -> Result<(), Failure> {
    if !live.name {
        return Err(super::no_address());
    }
    if approval == Some(Approval::Auto) {
        if live.agent {
            return Err(Failure::not_authorized("agent_custody"));
        }
        match signer {
            Some(owner) => match cx.world.rule_cover(cx.origin, capability, owner) {
                RuleCover::Covers => {}
                RuleCover::Off => return Err(Failure::not_authorized("not_auto_approved")),
                RuleCover::Other(expected) => {
                    return Err(rule_refused(capability, expected.as_ref(), owner));
                }
            },
            None if !cx.auto_approve(capability) => {
                return Err(Failure::not_authorized("not_auto_approved"));
            }
            None => {}
        }
    }
    if !live.live {
        return Err(super::no_address());
    }
    if !cx.connected() {
        return Err(Failure::not_connected());
    }
    if !cx.world.feeds().has_feed_grant(cx.origin) {
        return Err(feed_not_granted());
    }
    Ok(())
}

/// Before a signature, the name and the document again (design 0015, "Name
/// checks": 0012's `transport_key` before each effect, a signature among
/// them), from the live facts asked just before it. The reference signs
/// without them, and its guard refuses the upload after: the page reads
/// the same `NO_ADDRESS`, and nothing is signed for a page that moved.
pub(crate) fn still_here(live: Live) -> Result<(), Failure> {
    if !live.holds() {
        return Err(super::no_address());
    }
    Ok(())
}

// --- the batch -------------------------------------------------------------

/// `GET /stamps`, once (deviation `stamps-one-read`).
pub(crate) fn stamps_call() -> NodeCall {
    NodeCall::stamps()
}

/// `selectBestBatch(size)` over `/stamps`' answer: the batch, or what the
/// write throws (no batch with room is `noUsableBatchError`).
pub(crate) fn batch(event: Event, size: u64) -> Result<BatchId, Fail> {
    batch_with(event, size, SelectOptions::default())
}

/// [`batch`] with `selectBestBatch`'s options: messaging's
/// `selectMessageBatch` allows a full mutable batch.
pub(crate) fn batch_with(event: Event, size: u64, options: SelectOptions) -> Result<BatchId, Fail> {
    let reply = match event {
        Event::Reply(reply) => reply,
        Event::Failed(failed) => return Err(Fail::transport(failed)),
        _ => return Err(Fail::internal()),
    };
    if !reply.ok() {
        return Err(match reply.error(Site::BeeJs) {
            Ok(err) => Fail::thrown(&ServiceError::from(&err)),
            Err(failed) => Fail::transport(failed),
        });
    }
    let stamps = read_stamps(&reply.body).map_err(Fail::reply)?;
    let selection = select_best_batch(&stamps, size, options)
        .map_err(|err| Fail::thrown(&ServiceError::from(&err)))?;
    match selection.outcome {
        Ok(Some(batch)) => Ok(batch),
        Ok(None) => Err(Fail::thrown(&ServiceError::no_usable_batch())),
        Err(err) => Err(Fail::thrown(&ServiceError::from(&err))),
    }
}

// --- the uploads -----------------------------------------------------------

fn post(form: Form, path: String, headers: Vec<(&str, String)>, body: Option<Body>) -> NodeCall {
    NodeCall {
        form,
        path,
        query: Vec::new(),
        headers: headers
            .into_iter()
            .map(|(k, v)| (k.to_owned(), v))
            .collect(),
        body,
        max_bytes: JSON_REPLY_CAP,
        feed: None,
        tree: None,
    }
}

/// `POST /soc/<o>/<id>?sig=…` with `span ‖ payload` (chunk-service.js's
/// `uploadSingleOwnerChunk`); a raw SOC also pins and doesn't defer.
pub(crate) fn soc_up(
    owner: &[u8; 20],
    identifier: &[u8; 32],
    signature: &[u8; 65],
    batch: &BatchId,
    raw: bool,
    span: u64,
    payload: &[u8],
) -> NodeCall {
    let mut headers = vec![
        ("content-type", "application/octet-stream".to_owned()),
        ("swarm-postage-batch-id", batch.to_hex()),
    ];
    if raw {
        headers.push(("swarm-pin", "true".to_owned()));
        headers.push(("swarm-deferred-upload", "false".to_owned()));
    }
    let mut body = Vec::with_capacity(8 + payload.len());
    body.extend_from_slice(&span.to_le_bytes());
    body.extend_from_slice(payload);
    let mut call = post(
        Form::SocUp,
        format!("/soc/{}/{}", hex(owner), hex(identifier)),
        headers,
        Some(Body::Base64(body)),
    );
    call.query.push(("sig".to_owned(), hex(signature)));
    call
}

/// `POST /feeds/<o>/<t>` (bee-js's `createFeedManifest`).
pub(crate) fn feed_manifest(owner: &[u8; 20], topic: &[u8; 32], batch: &BatchId) -> NodeCall {
    post(
        Form::FeedManifest,
        format!("/feeds/{}/{}", hex(owner), hex(topic)),
        vec![("swarm-postage-batch-id", batch.to_hex())],
        None,
    )
}

/// `POST /bytes` (bee-js's `bytes.upload`), its body streamed.
pub(crate) fn bytes_up(batch: &BatchId, bytes: u64) -> NodeCall {
    post(
        Form::BytesUp,
        "/bytes".to_owned(),
        vec![
            ("content-type", "application/octet-stream".to_owned()),
            ("swarm-postage-batch-id", batch.to_hex()),
        ],
        Some(Body::Stream { bytes }),
    )
}

/// The reply to one of bee-js's uploads (`feed_manifest`, `bytes_up`):
/// `UploadResultBody.parse(response.data).reference`.
pub(crate) fn bee_upload(event: Event) -> Result<Vec<u8>, Fail> {
    bee_upload_tagged(event, false)
}

/// The reply to `bytes_up` (bee-js's `bytes.upload`): the reference as for
/// [`bee_upload`], then the `swarm-tag` header, when it has a value, read
/// by `makeTagUid` (`z.coerce.number().min(0)`), whose refusal fails the
/// write with zod's text, as in the reference. The core keeps no tag for a
/// feed entry.
pub(crate) fn bytes_uploaded(event: Event) -> Result<Vec<u8>, Fail> {
    bee_upload_tagged(event, true)
}

fn bee_upload_tagged(event: Event, tagged: bool) -> Result<Vec<u8>, Fail> {
    let reply = match event {
        Event::Reply(reply) => reply,
        Event::Failed(failed) => return Err(Fail::transport(failed)),
        _ => return Err(Fail::internal()),
    };
    if !reply.ok() {
        return Err(match reply.error(Site::BeeJs) {
            Ok(err) => Fail::thrown(&ServiceError::from(&err)),
            Err(failed) => Fail::transport(failed),
        });
    }
    let tag = reply.header("swarm-tag").map(|v| v.text());
    match bee_upload_read(&reply.body, tag.as_deref().filter(|_| tagged)) {
        Ok((reference, _)) => Ok(reference),
        Err(BeeRead::Reply(err)) => Err(Fail::reply(err)),
        Err(BeeRead::Thrown(message)) => Err(Fail::text(message)),
    }
}

/// Why bee-js refused an upload's success reply.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum BeeRead {
    /// Not JSON, past the reply's cap or nested past the bound.
    Reply(ReplyError),
    /// What bee-js threw: zod's message, or core-sdk's `Reference`'s.
    Thrown(String),
}

/// bee-js's reading of an upload's 2xx reply (`file.upload`,
/// `collection.upload`, `bytes.upload`, `createFeedManifest`): the text
/// (a byte-order mark dropped; an empty text is `null`) through
/// `UploadResultBody` (`{ reference: string }`, then core-sdk's
/// `Reference`: 32 or 64 bytes), then, when `swarm_tag` is given and has a
/// value, `makeTagUid` (`z.coerce.number().min(0)`): the reference's bytes
/// and the tag's number.
pub(crate) fn bee_upload_read(
    body: &[u8],
    swarm_tag: Option<&str>,
) -> Result<(Vec<u8>, Option<f64>), BeeRead> {
    let text = strip_bom(body);
    let read = if text.is_empty() {
        // `text ? JSON.parse(text) : null`.
        Ok(Err(Issue::new(Expected::Object, Received::Null, &[])))
    } else {
        upload_reference(text)
    };
    let reference = match read.map_err(|err| BeeRead::Reply(err.into()))? {
        Ok(reference) => {
            reference_bytes(&reference).map_err(|m| BeeRead::Thrown(m.as_str().to_owned()))?
        }
        Err(issue) => return Err(BeeRead::Thrown(zod_message(issue)?)),
    };
    // `response.headers['swarm-tag'] ? makeTagUid(…) : undefined`.
    let tag = match swarm_tag.filter(|t| !t.is_empty()) {
        None => None,
        Some(tag) => {
            let uid = crate::js::string_to_number(tag);
            if !uid.is_finite() {
                let issue = Issue::new(Expected::Number, Received::of_number(uid), &[]);
                return Err(BeeRead::Thrown(zod_message(issue)?));
            }
            if uid < 0.0 {
                return Err(BeeRead::Thrown(crate::zod::too_small_number(0.0)));
            }
            Some(uid)
        }
    };
    Ok((reference, tag))
}

/// One issue's `ZodError` message.
fn zod_message(issue: Issue) -> Result<String, BeeRead> {
    let mut issues = Issues::new();
    issues
        .push(issue, JSON_REPLY_CAP)
        .map_err(|_| BeeRead::Reply(ReplyError::TooLarge))?;
    Ok(issues.message())
}

/// zod's read of `{ reference: string }`: the last `reference`'s string, or
/// the issue it raises.
fn upload_reference(body: &[u8]) -> Result<Result<JsString, Issue>, ReadError> {
    let mut r = Reader::new(body);
    let first = r.token()?;
    if first != Token::Object {
        let received = received(&first);
        r.skip(first)?;
        r.finish()?;
        return Ok(Err(Issue::new(Expected::Object, received, &[])));
    }
    let mut reference: Result<JsString, Received> = Err(Received::Undefined);
    while let Some(key) = r.next_key()? {
        let token = r.token()?;
        if key.is("reference") {
            reference = match token {
                Token::String(raw) => Ok(raw.decode()),
                ref other => Err(received(other)),
            };
        }
        r.skip(token)?;
    }
    r.finish()?;
    Ok(reference
        .map_err(|received| Issue::new(Expected::String, received, &[Segment::Key("reference")])))
}

fn received(token: &Token<'_>) -> Received {
    match token {
        Token::Object => Received::Object,
        Token::Array => Received::Array,
        Token::String(_) => Received::String,
        Token::Number(n) => Received::of_number(*n),
        Token::Bool(_) => Received::Boolean,
        Token::Null => Received::Null,
    }
}

/// core-sdk's `new Reference(text)`: 32 or 64 bytes of hex, a `0x` taken
/// off, with `Bytes`' messages.
fn reference_bytes(text: &JsString) -> Result<Vec<u8>, JsString> {
    let invalid = || {
        crate::js::concat(&[
            &JsString::from("Bytes#constructor: invalid hex string: "),
            text,
        ])
    };
    if text.is_empty() {
        return Err(JsString::from(
            "Bytes#constructor: constructor parameter is falsy: ",
        ));
    }
    if !text.is_well_formed() {
        return Err(invalid());
    }
    let s = text.as_str();
    let digits = match s.get(..2) {
        Some("0x" | "0X") => &s[2..],
        _ => s,
    };
    if !digits.bytes().all(|b| b.is_ascii_hexdigit()) || !digits.len().is_multiple_of(2) {
        return Err(invalid());
    }
    let len = digits.len() / 2;
    if len != 32 && len != 64 {
        return Err(JsString::from(format!(
            "Bytes#checkByteLength: bytes length is {len} but expected 32 or 64"
        )));
    }
    let digit = |c: u8| {
        char::from(c)
            .to_digit(16)
            .and_then(|d| u8::try_from(d).ok())
    };
    digits
        .as_bytes()
        .chunks(2)
        .map(|pair| Some(digit(pair[0])? * 16 + digit(pair[1])?))
        .collect::<Option<Vec<u8>>>()
        .ok_or_else(invalid)
}

/// The SOC upload's answer (chunk-service.js's `uploadSingleOwnerChunk`):
/// an error status is `SOC upload failed (…)`; a success's JSON
/// (`response.json()`) must name the SOC's own address.
pub(crate) fn soc_uploaded(event: Event, expected: &[u8; 32]) -> Result<String, Fail> {
    let reply = match event {
        Event::Reply(reply) => reply,
        Event::Failed(failed) => return Err(Fail::transport(failed)),
        _ => return Err(Fail::internal()),
    };
    if !reply.ok() {
        return Err(match reply.error(Site::SocUpload) {
            Ok(err) => Fail::thrown(&ServiceError::from(&err)),
            Err(failed) => Fail::transport(failed),
        });
    }
    // `normalizeReference(body.reference)`.
    let reference = match soc_reference(strip_bom(&reply.body))? {
        Ok(text) => to_lower(&crate::machine::params::strip_0x(&text)),
        Err(thrown) => return Err(Fail::text(thrown)),
    };
    if reference.is_empty() {
        return Err(Fail::text("SOC upload response missing reference"));
    }
    let expected = hex(expected);
    if reference != expected.as_str() {
        return Err(Fail::text(crate::js::concat(&[
            &JsString::from("SOC upload returned unexpected reference: "),
            &reference,
        ])));
    }
    Ok(expected)
}

/// `String(body.reference || '')` over the reply's JSON, or what reading it
/// throws.
fn soc_reference(body: &[u8]) -> Result<Result<JsString, String>, ReadError> {
    let mut r = Reader::new(body);
    let first = r.token()?;
    match first {
        Token::Null => {
            r.finish()?;
            return Ok(Err(String::from(
                "Cannot read properties of null (reading 'reference')",
            )));
        }
        Token::Object => {}
        other => {
            r.skip(other)?;
            r.finish()?;
            return Ok(Ok(JsString::default()));
        }
    }
    let mut value: Result<JsString, String> = Ok(JsString::default());
    while let Some(key) = r.next_key()? {
        let start = r.position();
        let token = r.token()?;
        let is_reference = key.is("reference");
        if is_reference {
            value = Ok(match token {
                Token::String(raw) => raw.decode(),
                Token::Number(n) if n != 0.0 && !n.is_nan() => {
                    JsString::from(fc_json::number_to_string(n))
                }
                Token::Bool(true) => JsString::from("true"),
                Token::Number(_) | Token::Bool(false) | Token::Null => JsString::default(),
                Token::Object | Token::Array => JsString::default(),
            });
        }
        r.skip(token)?;
        if is_reference && matches!(token, Token::Object | Token::Array) {
            // An object or array is truthy: `String()` of it, joined as
            // JavaScript joins an array, which throws for an object with
            // its own `toString`.
            let slice = body.get(start..r.position()).unwrap_or(&[]);
            value = match fc_json::parse(&String::from_utf8_lossy(slice)) {
                Ok(parsed) => parsed
                    .js_string()
                    .map(JsString::from)
                    .map_err(|_| String::from("Cannot convert object to primitive value")),
                Err(_) => return Err(ReadError::Syntax(start)),
            };
        }
    }
    r.finish()?;
    Ok(value)
}

// --- the history row --------------------------------------------------------

/// A history row's fields, as the handler passes them to `addEntry` or
/// `updateEntry`.
pub(crate) fn row(fields: &[(&str, JsValue)]) -> JsValue {
    row_fields(fields)
}

fn row_fields(fields: &[(&str, JsValue)]) -> JsValue {
    let mut out = object();
    for (key, value) in fields {
        out.set(*key, value.clone());
    }
    out
}

/// A string field.
pub(crate) fn s(value: &str) -> JsValue {
    text(value)
}

/// `addEntry(entry)`: the insert, answered with its rowid; the bound
/// follows ([`inserted`]).
pub(crate) fn add_row<W: World>(cx: &mut Cx<'_, W>, entry: &JsValue) -> Result<AskId, Failure> {
    let statement =
        history::add_entry(entry, cx.world.now()).map_err(|t| Failure::internal(t.message))?;
    Ok(cx.write(StoreWrite::HistoryInsert(statement)))
}

/// `updateEntry(id, updates)`.
pub(crate) fn update_row<W: World>(
    cx: &mut Cx<'_, W>,
    id: i64,
    updates: &JsValue,
) -> Result<AskId, Failure> {
    #[expect(
        clippy::cast_precision_loss,
        reason = "better-sqlite3 answers lastInsertRowid as a JavaScript number"
    )]
    let id = JsValue::Number(id as f64);
    let statement = history::update_entry(&id, updates, cx.world.now())
        .map_err(|t| Failure::internal(t.message))?;
    Ok(cx.write(StoreWrite::History(vec![statement])))
}

/// The row a failure leaves: `{ status: 'failed', errorMessage }`.
pub(crate) fn failed_row(fail: &Fail) -> JsValue {
    row(&[
        ("status", s("failed")),
        ("errorMessage", JsValue::String(fail.message.clone())),
    ])
}

/// The rowid an insert answered, and the bound after it, which keeps the
/// new row (`history::trim(Some(rowid))`).
pub(crate) fn inserted<W: World>(
    cx: &mut Cx<'_, W>,
    event: Event,
) -> Result<(i64, AskId), Failure> {
    match event {
        Event::Inserted(Ok(id)) => {
            let trim = cx.write(StoreWrite::History(vec![history::trim(Some(id))]));
            Ok((id, trim))
        }
        Event::Inserted(Err(text)) => Err(Failure::internal(text)),
        _ => Err(Failure::internal_error()),
    }
}

/// What a write still writes when the request ends without its machine
/// (a cancel, the deadline, `busy`, a protocol error): its row `failed`,
/// with the request's end as its text, unless the row's last update is
/// already asked, which is then reported in flight, with the one retry
/// left unless it is the retry; an insert still in flight, once it
/// answers.
pub(crate) fn closing(
    row: Option<i64>,
    inserting: Option<AskId>,
    closed: bool,
    last: Option<&Ending>,
    outcome: &Outcome,
    now: u64,
) -> Option<Closing> {
    if let Some(ending) = last {
        return row.map(|row| {
            Closing::InFlight(InFlight {
                id: ending.id,
                row,
                now,
                retry: !matches!(ending.last, Last::Retry { .. }),
            })
        });
    }
    if closed {
        // The machine ended the row itself, and answered.
        return None;
    }
    let text = match outcome {
        Outcome::Result(_) | Outcome::Secrets(_) => return None,
        Outcome::Error(failure) => failure.message.clone(),
        Outcome::Cancelled => JsString::from("cancelled"),
        Outcome::Protocol(_) => Failure::internal_error().message,
    };
    match row {
        // The row ends `failed`, its write retried once if it fails
        // (`history-retry`).
        Some(row) => Some(Closing::Row(RowEnd { row, text, now })),
        // The insert is in flight: its row is trimmed around and ended once
        // it answers.
        None => inserting.map(|id| Closing::AfterInsert(AfterInsert { id, text, now })),
    }
}

/// A store write's answer.
pub(crate) fn written(event: Event) -> Result<(), JsString> {
    match event {
        Event::Written(result) => result,
        _ => Err(JsString::from("Internal error")),
    }
}

/// A write's last step once its history row exists: the row's update
/// (`updateEntry`: completed with the write's fields, or failed with the
/// failure's text), then the answer. Where that write fails, what follows
/// is the reference's for where the update sits in its handler, as part
/// 3b reads it: after an update inside the `try` (the completed one, a
/// refusal's), the `catch` ends the row failed with the write's message
/// and answers `nodeWriteError` of it; after the `catch`'s own update, the
/// provider's catch answers the write's message, and the core still ends
/// the row failed with it once.
#[derive(Debug, Clone, PartialEq)]
pub(crate) struct Ending {
    pub id: AskId,
    row: i64,
    outcome: Result<crate::value::Value, Failure>,
    last: Last,
}

/// Where the row's last update sits.
#[derive(Debug, Clone, PartialEq)]
enum Last {
    Try,
    Catch,
    /// The one retry after the last update failed with `first`.
    Retry {
        first: JsString,
        in_try: bool,
    },
}

/// What a row's update answer leads to.
pub(crate) enum Ended {
    Step(crate::machine::Step),
    /// The retry, asked.
    Again(Ending),
}

impl Ending {
    pub fn start<W: World>(
        cx: &mut Cx<'_, W>,
        row: i64,
        result: Result<(crate::value::Value, JsValue), Fail>,
    ) -> Result<Ending, Failure> {
        let (updates, outcome, last) = match result {
            Ok((value, updates)) => (updates, Ok(value), Last::Try),
            Err(fail) => {
                let last = if fail.refused { Last::Try } else { Last::Catch };
                (failed_row(&fail), Err(fail.page), last)
            }
        };
        Ok(Ending {
            id: update_row(cx, row, &updates)?,
            row,
            outcome,
            last,
        })
    }

    /// The row's update answered: the write's answer, the retry, or the
    /// answer after the retry.
    pub fn on<W: World>(self, cx: &mut Cx<'_, W>, event: Event) -> Ended {
        let text = match written(event) {
            Ok(()) => {
                return Ended::Step(match self.outcome {
                    Ok(value) => crate::machine::done(value),
                    Err(page) => crate::machine::fail(page),
                });
            }
            Err(text) => text,
        };
        let (first, in_try) = match self.last {
            Last::Retry { first, in_try } => {
                return Ended::Step(crate::machine::fail(Failure::internal(if in_try {
                    text
                } else {
                    first
                })));
            }
            Last::Try => (text, true),
            Last::Catch => (text, false),
        };
        let outcome = Err(if in_try {
            Fail::text(first.clone()).page
        } else {
            Failure::internal(first.clone())
        });
        let updates = row_fields(&[
            ("status", s("failed")),
            ("errorMessage", JsValue::String(first.clone())),
        ]);
        match update_row(cx, self.row, &updates) {
            Ok(id) => Ended::Again(Ending {
                id,
                row: self.row,
                outcome,
                last: Last::Retry { first, in_try },
            }),
            Err(failure) => Ended::Step(crate::machine::fail(failure)),
        }
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;

    #[test]
    fn references_read_as_core_sdk() {
        let r = |t: &str| reference_bytes(&JsString::from(t));
        assert_eq!(
            r("xyz").unwrap_err(),
            "Bytes#constructor: invalid hex string: xyz"
        );
        assert_eq!(
            r("abcd").unwrap_err(),
            "Bytes#checkByteLength: bytes length is 2 but expected 32 or 64"
        );
        assert_eq!(
            r("").unwrap_err(),
            "Bytes#constructor: constructor parameter is falsy: "
        );
        assert_eq!(r(&format!("0x{}", "AB".repeat(32))).unwrap(), [0xab; 32]);
        assert_eq!(r(&"ab".repeat(64)).unwrap().len(), 64);
    }

    #[test]
    fn upload_results_read_as_zod() {
        let read = |body: &str| upload_reference(body.as_bytes()).unwrap();
        assert_eq!(read(r#"{"reference":"ab"}"#), Ok(JsString::from("ab")));
        let issue = read("{}").unwrap_err();
        assert_eq!(
            issue.message(),
            "Invalid input: expected string, received undefined"
        );
        let issue = read("[1]").unwrap_err();
        assert_eq!(
            issue.message(),
            "Invalid input: expected object, received array"
        );
        assert!(upload_reference(b"<html>").is_err());
    }

    #[test]
    fn soc_references_read_as_string_of_or_empty() {
        let read = |body: &str| soc_reference(body.as_bytes()).unwrap();
        assert_eq!(read(r#"{"reference":"AB"}"#), Ok(JsString::from("AB")));
        assert_eq!(read("{}"), Ok(JsString::default()));
        assert_eq!(read(r#"{"reference":0}"#), Ok(JsString::default()));
        assert_eq!(read(r#"{"reference":12}"#), Ok(JsString::from("12")));
        assert_eq!(
            read(r#"{"reference":["a",[1,null]]}"#),
            Ok(JsString::from("a,1,"))
        );
        assert_eq!(
            read(r#"{"reference":{}}"#),
            Ok(JsString::from("[object Object]"))
        );
        assert_eq!(read("\"x\""), Ok(JsString::default()));
        assert_eq!(
            read("null"),
            Err(String::from(
                "Cannot read properties of null (reading 'reference')"
            ))
        );
    }
}
