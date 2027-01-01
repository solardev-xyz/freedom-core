//! The storage extension's reads (freedom-browser main's #1416, with #1444's
//! stored bytes): swarm-provider-ipc.js's `handleGetStorageOwner` and
//! `handleGetStorageStatus` over storage-service.js's `getStorageOwner`
//! and `storageStatus` (design 0015's amendment "the storage extension's
//! reads").
//!
//! - **`getStorageOwner`:** the storage grant (`storage_not_granted`), then
//!   the vault's Bee wallet (the node wallet, `vault_locked` while it is
//!   locked), then Ant's `GET /addresses` read as main's `antRequest` reads
//!   it (`JSON.parse` of the text, its `ethereum`), which must be that same
//!   address as ethers' `getAddress` reads it. Main's `node-stopped`,
//!   `node-not-ready` and key-mismatch answers, with their texts. The
//!   address goes out only while the page's name still binds its key and
//!   the document is still under it (main's dispatcher, after the wait).
//! - **`getStorageStatus`:** the storage grant, then the owner and the
//!   node's batches at once in the reference, one after the other here: the
//!   vault, one `GET /stamps` (deviation `stamps-one-read`: the reference
//!   reads it twice, through bee-js and raw), and `GET /addresses` once the
//!   batches have been read, while the vault gave an address. Each batch
//!   the site added (`getStorageBatches`, oldest first, read as the answer
//!   is made) as the node reports it: main's batch model
//!   (stamp-service.js's `normalizeBatch` with #1257's sizes and #1416's
//!   and #1444's fields) and `storageStatus`. An owner that can't be read
//!   is `null`; batches that can't be read answer 4900 `node-stopped` with
//!   the error's text, as the handler's `catch` does.
//!
//! Neither reads the publish readiness or probes the node first, as main's
//! handlers don't; main's 5 s bound on each read is the request's deadline
//! here (deviation `storage-read-bounds`).
//!
//! **`signIn`** (`handleSignIn` over storage-service.js's `signIn`): the
//! storage grant; the params (only `nonce` and `expirationTime`; a nonce of
//! 8 or more alphanumerics; an expiry in main's RFC 3339 pattern that, unlike
//! main's, `Date.parse` reads (deviation `sign-in-expiry`), not past); the
//! page's origin, a web origin (`https`, or `http` on a loopback host); the
//! owner, as `getStorageOwner`; the message ([`crate::sign_in::build`],
//! `Issued At` now); the effect's guard (the name; for a sign-in the rule
//! answered, custody and the rule; the document's key; the storage grant
//! again); then the vault's signature ([`crate::machine::Need::SignIn`]),
//! which reads the message again and signs only for the page's own origin
//! and the Bee wallet's own address. `{ message, signature, address }` goes
//! out only while the name still binds the key.

use fc_json::JsString;

use super::{live_of, no_address};
use crate::ReplyError;
use crate::chunks::hex;
use crate::errors::{self, NODE_UNAVAILABLE, Site};
use crate::json::{Reader, Token};
use crate::machine::node::{Failed, transport_text};
use crate::machine::{
    Approval, AskId, Capability, Cx, Event, Failure, Live, NodeCall, Outcome, SignInAsk,
    SignInRefusal, SignKey, Step, World, done, fail,
};
use crate::sign_in::{self, WebOrigin};
use crate::stamps::{PostageBatch, RawBatchView, read_stamps};
use crate::stores::history::iso_string;
use crate::value::Value;

/// `MAX_STORAGE_BATCHES_PER_ORIGIN` (storage-service.js): the batches one
/// origin may add, which `getCapabilities` reports.
pub const MAX_STORAGE_BATCHES_PER_ORIGIN: u64 = 16;

/// Bytes per chunk: what a stamp covers (#1444's `CHUNK_BYTES`).
const CHUNK_BYTES: f64 = 4096.0;

/// `VAULT_LOCKED_MESSAGE` (wallet/vault-errors.js).
const VAULT_LOCKED_MESSAGE: &str = "Vault is locked";

/// storage-service.js's `NODE_KEY_MISMATCH_MESSAGE`.
pub const NODE_KEY_MISMATCH_MESSAGE: &str =
    "The node isn't using this identity's node key yet; set up the identity again, then retry";

/// A batch the site added (#1416's `getStorageBatches`): its record's key
/// and its relay (`entry?.relay || null`, any truthy value as the file
/// holds it). The World gives them oldest first.
#[derive(Debug, Clone, PartialEq)]
pub struct ClaimedBatch {
    pub batch_id: JsString,
    pub relay: Value,
}

/// `swarm_getStorageOwner`'s and `swarm_getStorageStatus`'s grant check:
/// `hasStorageGrant(origin)`, else `storageNotGranted()`.
fn granted<W: World>(cx: &Cx<'_, W>) -> Result<(), Outcome> {
    if cx.world.storage(cx.origin) {
        Ok(())
    } else {
        Err(Failure::not_authorized("storage_not_granted").into())
    }
}

/// `storageError` of a 4900 failure: `{ code, message, data: { reason } }`.
pub(crate) fn unavailable(reason: &str, message: impl Into<JsString>) -> Failure {
    Failure {
        code: NODE_UNAVAILABLE,
        message: message.into(),
        data: Some(Value::object([("reason", Value::str(reason))])),
    }
}

/// `getStorageOwner`'s `vault_locked`, through `storageError`: -32603 with
/// its reason.
pub(crate) fn vault_locked() -> Failure {
    Failure {
        code: errors::INTERNAL_ERROR,
        message: JsString::from(VAULT_LOCKED_MESSAGE),
        data: Some(Value::object([("reason", Value::str("vault_locked"))])),
    }
}

/// The vault's answer to the Bee wallet's owner: the address, `None` while
/// it is locked, or its failure's text (which main's `getBeeWalletAddress`
/// throws).
fn vault_owner(event: Event) -> Result<Result<Option<[u8; 20]>, JsString>, Failure> {
    match event {
        Event::Owner(owner) => Ok(owner),
        _ => Err(Failure::internal_error()),
    }
}

/// `getStorageOwner` past the vault: Ant's `GET /addresses` as main's
/// `antRequest` answers it, held against the vault's address `owner`.
/// `Ok` is the checksummed owner; `Err` the 4900 failure.
pub(crate) fn node_owner(
    owner: &[u8; 20],
    event: Event,
) -> Result<Result<String, Failure>, Failure> {
    let reply = match event {
        Event::Reply(reply) => reply,
        // `res.unreachable || res.notSent`: no answer from a node, or none
        // to ask.
        Event::Failed(Failed::Busy) => return Ok(Err(Failure::busy())),
        // An answer past the form's cap, which main would read whole
        // (deviation `reply-bounds`): not the node's key. A read given up
        // on: `timedOut`, which main doesn't count as unreachable.
        Event::Failed(Failed::TooLarge | Failed::Aborted) => {
            return Ok(Err(unavailable("node-not-ready", "The node is not ready")));
        }
        Event::Failed(_) => {
            return Ok(Err(unavailable("node-stopped", "The node is not running")));
        }
        _ => return Err(Failure::internal_error()),
    };
    let data = read_ant_json(&reply.body);
    if !reply.ok() {
        // `res.message || 'The node is not ready'`.
        let message = match data.message {
            Some(text) if !text.is_empty() => text,
            _ => JsString::from("The node is not ready"),
        };
        return Ok(Err(unavailable("node-not-ready", message)));
    }
    let wanted = format!("0x{}", hex(owner));
    let same = data
        .ethereum
        .filter(|text| text.is_well_formed())
        .and_then(|text| fc_wallet_state::normalize_address(text.as_str()))
        .is_some_and(|address| address == wanted);
    if !same {
        return Ok(Err(unavailable(
            "node-not-ready",
            NODE_KEY_MISMATCH_MESSAGE,
        )));
    }
    Ok(Ok(fc_evm::checksum_address(owner)))
}

/// What main's `antRequest` keeps of a JSON answer it reads (`data =
/// text ? JSON.parse(text) : null`): `data.message` where a string, the
/// chain bridge's capability redacted from it ([`ant_message`]), and
/// `data.ethereum` where a string. A text `JSON.parse` refuses, or nested
/// past the reader's bound (deviation `reply-bounds`), gives neither.
#[derive(Debug, Default)]
pub(crate) struct AntJson {
    pub(crate) message: Option<JsString>,
    ethereum: Option<JsString>,
}

pub(crate) fn read_ant_json(body: &[u8]) -> AntJson {
    let mut data = read_members(crate::js::strip_bom(body)).unwrap_or_default();
    data.message = data.message.map(|text| ant_message(&text));
    data
}

/// `CHAIN_BRIDGE_CAPABILITY`'s path, as the regex spells it.
const CHAIN_BRIDGE_PATH: &[u8] = b"/ant-chain/";

/// The capability's hex digits after the path.
const CHAIN_BRIDGE_HEX: usize = 64;

/// What each capability becomes.
const CHAIN_BRIDGE_REDACTED: &str = "/ant-chain/[redacted]";

/// The `message` of an Ant answer as main's `antRequest` hands it on (main's
/// #992, ant-storage-api.js's `redactChainBridgeCapability`): every
/// `/\/ant-chain\/[0-9a-f]{64}/gi` becomes `/ant-chain/[redacted]`. antd's
/// chain errors quote the RPC URL a request failed on ("error sending
/// request for url (…)"), and the URL Freedom gives antd is the chain
/// bridge's per-start capability, `/ant-chain/<64 hex>`. Without the `u`
/// flag, `i` folds ASCII letters only, so the match is all ASCII: the path in
/// either case and 64 hex digits in either case, each match taken from
/// where the last ended, as `replace` with `g` takes them. Every other unit,
/// a lone surrogate included, stays as it is.
pub(crate) fn ant_message(text: &JsString) -> JsString {
    let units: Vec<u16> = text.units().collect();
    let ascii = |at: usize| {
        units
            .get(at)
            .and_then(|&unit| u8::try_from(unit).ok())
            .filter(u8::is_ascii)
    };
    let capability = |at: usize| {
        CHAIN_BRIDGE_PATH
            .iter()
            .enumerate()
            .all(|(k, b)| ascii(at + k).is_some_and(|c| c.eq_ignore_ascii_case(b)))
            && (0..CHAIN_BRIDGE_HEX).all(|k| {
                ascii(at + CHAIN_BRIDGE_PATH.len() + k).is_some_and(|c| c.is_ascii_hexdigit())
            })
    };
    let mut out = Vec::with_capacity(units.len());
    let mut redacted = false;
    let mut at = 0;
    while let Some(&unit) = units.get(at) {
        if capability(at) {
            out.extend(CHAIN_BRIDGE_REDACTED.encode_utf16());
            at += CHAIN_BRIDGE_PATH.len() + CHAIN_BRIDGE_HEX;
            redacted = true;
        } else {
            out.push(unit);
            at += 1;
        }
    }
    if redacted {
        JsString::from_units(&out)
    } else {
        text.clone()
    }
}

fn read_members(text: &[u8]) -> Result<AntJson, ReplyError> {
    let mut out = AntJson::default();
    if text.is_empty() {
        return Ok(out);
    }
    let mut r = Reader::new(text);
    let root = r.token()?;
    if root != Token::Object {
        r.skip(root)?;
        r.finish()?;
        return Ok(out);
    }
    while let Some(key) = r.next_key()? {
        let slot = if key.is("message") {
            &mut out.message
        } else if key.is("ethereum") {
            &mut out.ethereum
        } else {
            r.skip_value()?;
            continue;
        };
        // A repeated key: the last value is the one `JSON.parse` keeps.
        let token = r.token()?;
        *slot = match token {
            Token::String(raw) => Some(raw.decode()),
            other => {
                r.skip(other)?;
                None
            }
        };
    }
    r.finish()?;
    Ok(out)
}

// --- getStorageOwner -----------------------------------------------------

enum OwnerStage {
    Vault(AskId),
    Addresses {
        id: AskId,
        owner: [u8; 20],
    },
    /// The live facts, before the address goes out.
    Live {
        id: AskId,
        owner: String,
    },
    Gone,
}

/// `handleGetStorageOwner`.
pub(crate) struct StorageOwner {
    stage: OwnerStage,
}

impl StorageOwner {
    pub(crate) fn start<W: World>(cx: &mut Cx<'_, W>) -> Result<Self, Outcome> {
        granted(cx)?;
        Ok(StorageOwner {
            stage: OwnerStage::Vault(cx.owner(SignKey::BeeWallet)),
        })
    }

    pub(crate) fn on<W: World>(&mut self, cx: &mut Cx<'_, W>, id: AskId, event: Event) -> Step {
        match std::mem::replace(&mut self.stage, OwnerStage::Gone) {
            OwnerStage::Vault(asked) if asked == id => match vault_owner(event) {
                Ok(Ok(Some(owner))) => {
                    self.stage = OwnerStage::Addresses {
                        id: cx.whole(NodeCall::addresses()),
                        owner,
                    };
                    Step::Wait
                }
                Ok(Ok(None)) => fail(vault_locked()),
                // `getBeeWalletAddress` threw: executeSwarmMethod's catch.
                Ok(Err(text)) => fail(Failure::internal(text)),
                Err(failure) => fail(failure),
            },
            OwnerStage::Addresses { id: asked, owner } if asked == id => {
                match node_owner(&owner, event) {
                    Ok(Ok(owner)) => {
                        self.stage = OwnerStage::Live {
                            id: cx.live(),
                            owner,
                        };
                        Step::Wait
                    }
                    Ok(Err(failure)) | Err(failure) => fail(failure),
                }
            }
            OwnerStage::Live { id: asked, owner } if asked == id => {
                // The node wallet's address goes out only while the name
                // still binds the key (page-swarm.js, after the wait).
                match live_of(&event) {
                    Some(live) if live.holds() => {}
                    Some(_) => return fail(no_address()),
                    None => return fail(Failure::internal_error()),
                }
                done(Value::object([
                    ("owner", Value::str(&owner)),
                    ("identityMode", Value::str("bee-wallet")),
                ]))
            }
            _ => fail(Failure::internal_error()),
        }
    }
}

// --- getStorageStatus ----------------------------------------------------

/// The owner as `storageStatusFor` reads it: `owner.ok ? owner.value.owner
/// : null`.
type Owner = Option<String>;

enum StatusStage {
    Vault(AskId),
    Stamps {
        id: AskId,
        vault: Option<[u8; 20]>,
    },
    Addresses {
        id: AskId,
        vault: [u8; 20],
        batches: Vec<NodeBatch>,
    },
    /// The live facts, before the answer goes out.
    Live {
        id: AskId,
        owner: Owner,
        batches: Vec<NodeBatch>,
    },
    Gone,
}

/// `handleGetStorageStatus`.
pub(crate) struct StorageStatus {
    stage: StatusStage,
}

impl StorageStatus {
    pub(crate) fn start<W: World>(cx: &mut Cx<'_, W>) -> Result<Self, Outcome> {
        granted(cx)?;
        Ok(StorageStatus {
            stage: StatusStage::Vault(cx.owner(SignKey::BeeWallet)),
        })
    }

    pub(crate) fn on<W: World>(&mut self, cx: &mut Cx<'_, W>, id: AskId, event: Event) -> Step {
        match std::mem::replace(&mut self.stage, StatusStage::Gone) {
            StatusStage::Vault(asked) if asked == id => {
                let vault = match vault_owner(event) {
                    Ok(Ok(vault)) => vault,
                    // `getBeeWalletAddress` threw, and `Promise.all` with
                    // it: the handler's catch.
                    Ok(Err(text)) => return fail(unavailable("node-stopped", text)),
                    Err(failure) => return fail(failure),
                };
                self.stage = StatusStage::Stamps {
                    id: cx.whole(NodeCall::stamps()),
                    vault,
                };
                Step::Wait
            }
            StatusStage::Stamps { id: asked, vault } if asked == id => {
                let batches = match node_batches(event, cx.world.now()) {
                    Ok(batches) => batches,
                    Err(failure) => return fail(failure),
                };
                self.stage = match vault {
                    Some(vault) => StatusStage::Addresses {
                        id: cx.whole(NodeCall::addresses()),
                        vault,
                        batches,
                    },
                    // `getStorageOwner`'s `vault_locked`: no owner, and no
                    // read of the node's.
                    None => StatusStage::Live {
                        id: cx.live(),
                        owner: None,
                        batches,
                    },
                };
                Step::Wait
            }
            StatusStage::Addresses {
                id: asked,
                vault,
                batches,
            } if asked == id => {
                let owner = match node_owner(&vault, event) {
                    Ok(Ok(owner)) => Some(owner),
                    Ok(Err(_)) => None,
                    Err(failure) => return fail(failure),
                };
                self.stage = StatusStage::Live {
                    id: cx.live(),
                    owner,
                    batches,
                };
                Step::Wait
            }
            StatusStage::Live {
                id: asked,
                owner,
                batches,
            } if asked == id => {
                match live_of(&event) {
                    Some(live) if live.holds() => {}
                    Some(_) => return fail(no_address()),
                    None => return fail(Failure::internal_error()),
                }
                // `getStorageBatches(origin)`, read as main reads it once
                // both reads have answered.
                let added = match cx.world.storage_batches(cx.origin) {
                    Ok(added) => added,
                    Err(thrown) => return fail(unavailable("node-stopped", thrown)),
                };
                done(Value::object([(
                    "batches",
                    Value::array(storage_status(&added, &batches, owner.as_deref())),
                )]))
            }
            _ => fail(Failure::internal_error()),
        }
    }
}

// --- signIn --------------------------------------------------------------

/// What `signIn` takes from the page's params and its origin.
struct SignInParams {
    origin: WebOrigin,
    nonce: String,
    /// The page's expiry, verbatim.
    expiry: Option<String>,
    /// That expiry's time as the core reads it, in milliseconds.
    expiry_ms: Option<f64>,
}

impl SignInParams {
    /// The message's parts (`buildSiweMessage`'s): the page's origin,
    /// signed in as `address` (EIP-55), its nonce, `Issued At` `now` in
    /// whole seconds, its expiry. Made once: the room the message needs and
    /// the message itself are both read from them ([`sign_in::len`],
    /// [`sign_in::build`]).
    fn parts(self, address: String, now: u64) -> sign_in::SignIn {
        sign_in::SignIn {
            origin: self.origin,
            address,
            nonce: self.nonce,
            issued_at: sign_in::issued_at(now),
            expiration_time: self.expiry,
        }
    }
}

/// `invalid(reason, message)`: -32602 with its reason.
fn invalid(reason: &str, message: &str) -> Failure {
    Failure::invalid_params(message, reason)
}

/// `signIn`'s checks of its params and the page's origin, after the storage
/// grant ([`sign_in_params`]): the params check (`swarm.describe`'s
/// `check: "params"`) gives the same refusal, on the clock as it reads it.
pub(crate) fn check_sign_in(params: &Value, origin: &JsString, now: u64) -> Result<(), Outcome> {
    sign_in_params(params, origin, now)
        .map(drop)
        .map_err(Outcome::from)
}

/// `swarm.describe` of a `swarm_signIn` (design 0015's amendment "A feed
/// write's publisher before its prompt"): the params check's refusal, on
/// the clock as the description reads it; else when a sign-in that passes
/// now stops passing. `{ expiry: null }` where the page gave no expiry,
/// else `{ expiry: { ms, refusal } }`: from `ms` on (milliseconds since the
/// epoch, the page's expiry as [`sign_in::expiry_ms`] reads it), the
/// request is refused with `refusal`, its own `{ code, message, data }`.
/// So main reads the moment again before each write while its prompt is
/// open, on its own clock, with no copy of the core's reading of the
/// expiry. Like the params check, it needs no storage grant, which main's
/// prompt gives.
pub(crate) fn describe_sign_in<W: World>(cx: &Cx<'_, W>, params: &Value) -> Result<Value, Outcome> {
    let params = sign_in_params(params, cx.origin, cx.world.now())?;
    let expiry = params.expiry_ms.map_or(Value::Null, |ms| {
        Value::object([("ms", Value::Number(ms)), ("refusal", expired().value())])
    });
    Ok(Value::object([("expiry", expiry)]))
}

/// A sign-in whose expiry has come.
fn expired() -> Failure {
    invalid("invalid_params", "expirationTime is in the past")
}

/// `signIn`'s checks before the owner, in its order: the params' keys,
/// the nonce, the expiry (main's pattern, then, unlike main, a time
/// `Date.parse` reads: deviation `sign-in-expiry`; then not past), and the
/// page's origin, a web origin.
fn sign_in_params(params: &Value, origin: &JsString, now: u64) -> Result<SignInParams, Failure> {
    for key in super::add_batch::own_keys(params) {
        if key != "nonce" && key != "expirationTime" {
            let message = crate::js::concat(&[
                &JsString::from("unknown parameter \""),
                &key,
                &JsString::from("\""),
            ]);
            return Err(Failure::invalid_params_with(
                message,
                "unsupported_option",
                vec![("option", Value::String(key))],
            ));
        }
    }
    let nonce = params
        .get("nonce")
        .as_js_string()
        .filter(|nonce| nonce.is_well_formed() && sign_in::nonce_ok(nonce.as_str()))
        .ok_or_else(|| {
            invalid(
                "invalid_params",
                "nonce must be at least 8 alphanumeric characters",
            )
        })?;
    let (expiry, expiry_ms) = match params.get("expirationTime") {
        Value::Undefined => (None, None),
        value => {
            let text = value
                .as_js_string()
                .filter(|text| text.is_well_formed())
                .map(|text| text.as_str().to_owned());
            let Some((text, ms)) = text.and_then(|t| sign_in::expiry_ms(&t).map(|ms| (t, ms)))
            else {
                return Err(invalid(
                    "invalid_params",
                    "expirationTime must be an RFC 3339 time",
                ));
            };
            #[expect(
                clippy::cast_precision_loss,
                reason = "the clock's milliseconds are within 2^53, as Date.now() is"
            )]
            if ms <= now as f64 {
                return Err(expired());
            }
            (Some(text), Some(ms))
        }
    };
    // `new URL(origin)`, then its protocol and host.
    let Some(web) = WebOrigin::of(origin.as_str()).filter(|_| origin.is_well_formed()) else {
        return Err(if url::Url::parse(origin.as_str()).is_ok() {
            invalid("unsupported_origin", "Only https pages can sign in")
        } else {
            invalid("unsupported_origin", "Only web pages can sign in")
        });
    };
    Ok(SignInParams {
        origin: web,
        nonce: nonce.as_str().to_owned(),
        expiry,
        expiry_ms,
    })
}

enum SignInStage {
    Vault(AskId, SignInParams),
    Addresses {
        id: AskId,
        owner: [u8; 20],
        params: SignInParams,
    },
    /// The room for the message ([`Cx::sign_in_room`]), reserved before
    /// it is built.
    Room {
        id: AskId,
        parts: sign_in::SignIn,
    },
    /// The live facts for the effect's guard, read once the room is
    /// granted, just before the signature.
    Guard {
        id: AskId,
        parts: sign_in::SignIn,
    },
    /// The vault's signature, the message moved into its ask.
    Sign {
        id: AskId,
        parts: sign_in::SignIn,
    },
    /// The live facts, before the answer goes out.
    Live {
        id: AskId,
        parts: sign_in::SignIn,
        signature: [u8; 65],
    },
    Gone,
}

/// `handleSignIn` (#1416's `swarm_signIn`): the ERC-4361 message for the
/// page's origin, which the identity core's vault signs with the Bee wallet
/// (design 0002's amendment "The Bee wallet's storage sign-in"), after
/// main's prompt or the site's storage rule.
pub(crate) struct StorageSignIn {
    approval: Approval,
    stage: SignInStage,
}

impl StorageSignIn {
    pub(crate) fn start<W: World>(
        cx: &mut Cx<'_, W>,
        params: &Value,
        approval: Option<Approval>,
    ) -> Result<Self, Outcome> {
        // Main sends a sign-in only after its prompt (`user`) or the site's
        // rule (`auto`): with neither it is main's malformed hand-off, which
        // the daemon's reader refuses first. Never read as either.
        let Some(approval) = approval else {
            return Err(Failure::internal_error().into());
        };
        granted(cx)?;
        let params = sign_in_params(params, cx.origin, cx.world.now())?;
        Ok(StorageSignIn {
            approval,
            stage: SignInStage::Vault(cx.owner(SignKey::BeeWallet), params),
        })
    }

    pub(crate) fn on<W: World>(&mut self, cx: &mut Cx<'_, W>, id: AskId, event: Event) -> Step {
        match std::mem::replace(&mut self.stage, SignInStage::Gone) {
            SignInStage::Vault(asked, params) if asked == id => match vault_owner(event) {
                Ok(Ok(Some(owner))) => {
                    self.stage = SignInStage::Addresses {
                        id: cx.whole(NodeCall::addresses()),
                        owner,
                        params,
                    };
                    Step::Wait
                }
                Ok(Ok(None)) => fail(vault_locked()),
                // `getBeeWalletAddress` threw: executeSwarmMethod's catch.
                Ok(Err(text)) => fail(Failure::internal(text)),
                Err(failure) => fail(failure),
            },
            SignInStage::Addresses {
                id: asked,
                owner,
                params,
            } if asked == id => {
                let address = match node_owner(&owner, event) {
                    Ok(Ok(address)) => address,
                    Ok(Err(failure)) | Err(failure) => return fail(failure),
                };
                // The parts once, then the room for the message they make,
                // before it is built.
                let parts = params.parts(address, cx.world.now());
                let room = SignInAsk::charge_for(sign_in::len(&parts));
                self.stage = SignInStage::Room {
                    id: cx.sign_in_room(room),
                    parts,
                };
                Step::Wait
            }
            SignInStage::Room { id: asked, parts } if asked == id => {
                if event != Event::Reserved {
                    return fail(Failure::internal_error());
                }
                // Custody read now, just before the effect: the room may
                // have waited.
                self.stage = SignInStage::Guard {
                    id: cx.live(),
                    parts,
                };
                Step::Wait
            }
            SignInStage::Guard { id: asked, parts } if asked == id => {
                let Some(live) = live_of(&event) else {
                    return fail(Failure::internal_error());
                };
                if let Err(failure) = sign_in_guard(cx, live, self.approval) {
                    return fail(failure);
                }
                // Built in the room just granted and moved into the
                // vault's ask: the machine keeps no copy.
                let ask = SignInAsk {
                    message: sign_in::build(&parts),
                    approval: self.approval,
                    agent: live.agent,
                };
                self.stage = SignInStage::Sign {
                    id: cx.sign_in(ask),
                    parts,
                };
                Step::Wait
            }
            SignInStage::Sign { id: asked, parts } if asked == id => {
                let signature = match event {
                    Event::SignedIn(Ok(signature)) => signature,
                    // main's epoch and keys check.
                    Event::SignedIn(Err(SignInRefusal::Locked)) => return fail(vault_locked()),
                    // main's address check: another identity since.
                    Event::SignedIn(Err(SignInRefusal::OtherKey)) => {
                        return fail(unavailable("node-not-ready", NODE_KEY_MISMATCH_MESSAGE));
                    }
                    Event::SignedIn(Err(SignInRefusal::Refused(text))) => {
                        return fail(Failure::internal(text));
                    }
                    _ => return fail(Failure::internal_error()),
                };
                self.stage = SignInStage::Live {
                    id: cx.live(),
                    parts,
                    signature,
                };
                Step::Wait
            }
            SignInStage::Live {
                id: asked,
                parts,
                signature,
            } if asked == id => {
                // The signature goes out only while the name still binds
                // the key (page-swarm.js, after the service's wait).
                match live_of(&event) {
                    Some(live) if live.holds() => {}
                    Some(_) => return fail(no_address()),
                    None => return fail(Failure::internal_error()),
                }
                // The message the vault signed, made again from its parts
                // for the answer.
                done(Value::object([
                    ("message", Value::str(&sign_in::build(&parts))),
                    ("signature", Value::str(&format!("0x{}", hex(&signature)))),
                    ("address", Value::str(&parts.address)),
                ]))
            }
            _ => fail(Failure::internal_error()),
        }
    }
}

/// The effect's guard (page-swarm.js's `guardEffect`), on the live facts
/// asked after the owner's wait: the name still binds the key; for a
/// sign-in the site's rule answered, the agent doesn't hold the tab and the
/// rule stands; the document is still under the key; and the storage grant
/// still held, read in the same step as the signature's ask.
fn sign_in_guard<W: World>(cx: &Cx<'_, W>, live: Live, approval: Approval) -> Result<(), Failure> {
    if !live.name {
        return Err(no_address());
    }
    if approval == Approval::Auto {
        if live.agent {
            return Err(Failure::not_authorized("agent_custody"));
        }
        if !cx.auto_approve(Capability::Storage) {
            return Err(Failure::not_authorized("not_auto_approved"));
        }
    }
    if !live.live {
        return Err(no_address());
    }
    if !cx.world.storage(cx.origin) {
        return Err(Failure::not_authorized("storage_not_granted"));
    }
    Ok(())
}

/// A batch as main's batch model (stamp-service.js's `normalizeBatch`)
/// gives what `storageStatus` reads of it.
#[derive(Debug, Clone, PartialEq)]
pub struct NodeBatch {
    /// `batchId`, as `storageStatus` keys it: bee-js's `toHex()`.
    pub key: String,
    /// `Number.isInteger(batch.depth) ? batch.depth : null`: always an
    /// integer here (deviation `batch-depth`).
    pub depth: f64,
    pub usable: bool,
    pub propagating: bool,
    pub expired: bool,
    pub size_bytes: f64,
    pub remaining_bytes: f64,
    /// `expiresApprox`.
    pub expires: Option<String>,
    pub relay: Option<JsString>,
    pub fullness: f64,
    pub stamped_chunks: Option<f64>,
}

/// The node's batches from its `/stamps` reply, or the error the handler's
/// `catch` answers: 4900 `node-stopped` with bee-js's text.
pub(crate) fn node_batches(event: Event, now: u64) -> Result<Vec<NodeBatch>, Failure> {
    let stopped = |message: &str| unavailable("node-stopped", message);
    let reply = match event {
        Event::Reply(reply) => reply,
        Event::Failed(Failed::Busy) => return Err(Failure::busy()),
        Event::Failed(Failed::TooLarge) => return Err(stopped(errors::REPLY_TOO_LARGE_MESSAGE)),
        Event::Failed(class) => return Err(stopped(transport_text(class))),
        _ => return Err(Failure::internal_error()),
    };
    if !reply.ok() {
        return Err(match reply.error(Site::BeeJs) {
            Ok(err) => unavailable("node-stopped", err.message),
            Err(class) => stopped(transport_text(class)),
        });
    }
    let stamps = read_stamps(&reply.body).map_err(|err| match err {
        ReplyError::Syntax(_) => stopped(errors::REPLY_SYNTAX_MESSAGE),
        ReplyError::TooLarge => stopped(errors::REPLY_TOO_LARGE_MESSAGE),
        ReplyError::TooDeep => stopped(transport_text(Failed::Error)),
    })?;
    let mapped = stamps
        .get_all()
        .map_err(|err| unavailable("node-stopped", err.message))?;
    // zod accepted the reply, so every element was a batch, in order: the
    // raw entry main's second read keys by the same ID is this one.
    Ok(stamps
        .batches()
        .zip(&mapped)
        .map(|(raw, batch)| normalize(batch, raw, now))
        .collect())
}

/// `normalizeBatch(batch, raw)` (with #1257's sizes, #1416's and #1444's
/// fields), as far as `storageStatus` reads it.
fn normalize(batch: &PostageBatch, raw: RawBatchView<'_>, now: u64) -> NodeBatch {
    let usage = batch.usage;
    let table = usable_bytes_for_depth(batch.depth);
    let size_bytes = table.unwrap_or(batch.size);
    let remaining_bytes = match table {
        Some(usable) => (usable * (1.0 - usage)).ceil(),
        None => batch.remaining_size,
    };
    let ttl = batch.duration;
    // `duration.toEndDate()`: now plus the whole seconds, as a Date; one
    // past what a Date holds throws, and the model keeps no expiry.
    #[expect(
        clippy::cast_precision_loss,
        reason = "the clock's milliseconds are within 2^53, as Date.now() is"
    )]
    let expires = (ttl > 0.0)
        .then(|| iso_string(now as f64 + ttl * 1000.0))
        .flatten();
    NodeBatch {
        key: batch.batch_id.to_hex(),
        depth: batch.depth,
        usable: batch.usable,
        propagating: !batch.usable && raw.is_propagating(),
        expired: is_expired(raw),
        size_bytes,
        remaining_bytes,
        expires,
        relay: raw.relay(),
        fullness: clamp_unit(usage),
        stamped_chunks: raw.stamped_chunks(),
    }
}

/// `isExpiredStamp(raw)`: not usable or propagating, and gone from the
/// chain (`exists === false`) or out of balance (`batchTTL <= 0`, a finite
/// number once zod accepted the batch).
fn is_expired(raw: RawBatchView<'_>) -> bool {
    if raw.is_usable() || raw.propagating() == Some(true) {
        return false;
    }
    if raw.exists() == Some(false) {
        return true;
    }
    raw.batch_ttl().is_some_and(|ttl| ttl <= 0.0)
}

/// `Math.min(1, Math.max(0, x))`: NaN stays NaN, and `-0` is `0`.
fn clamp_unit(x: f64) -> f64 {
    // `clamp` keeps NaN and `-0`; adding `+0` turns `-0` into `0`, as
    // `Math.max(0, -0)` does.
    x.clamp(0.0, 1.0) + 0.0
}

/// batch-sizes.js's `USABLE_BYTES_BY_DEPTH` (#1257): Swarm's effective
/// volume for unencrypted uploads, by depth.
const USABLE_BYTES_BY_DEPTH: [(u8, f64); 18] = [
    (17, 44_700.0),
    (18, 6_660_000.0),
    (19, 112_060_000.0),
    (20, 687_620_000.0),
    (21, 2_600_000_000.0),
    (22, 7_730_000_000.0),
    (23, 19_940_000_000.0),
    (24, 47_060_000_000.0),
    (25, 105_510_000_000.0),
    (26, 227_980_000_000.0),
    (27, 476_680_000_000.0),
    (28, 993_650_000_000.0),
    (29, 2_040_000_000_000.0),
    (30, 4_170_000_000_000.0),
    (31, 8_450_000_000_000.0),
    (32, 17_070_000_000_000.0),
    (33, 34_360_000_000_000.0),
    (34, 69_040_000_000_000.0),
];

/// `usableBytesForDepth(depth)`: the table's figure, or none outside it
/// (or for a depth that isn't an integer).
pub fn usable_bytes_for_depth(depth: f64) -> Option<f64> {
    USABLE_BYTES_BY_DEPTH
        .iter()
        .find(|(d, _)| f64::from(*d) == depth)
        .map(|(_, bytes)| *bytes)
}

/// #1444's `usedBytes(s)`: the stamped chunks × 4,096 where the node counts
/// them, else the fullest bucket's figure (`Math.max(0, size - remaining)`,
/// NaN kept).
fn used_bytes(s: &NodeBatch) -> f64 {
    if let Some(chunks) = s.stamped_chunks {
        return chunks * CHUNK_BYTES;
    }
    let left = s.size_bytes - s.remaining_bytes;
    if left.is_nan() {
        left
    } else if left <= 0.0 {
        0.0
    } else {
        left
    }
}

/// `storageStatus(added, stamps, owner)`: each batch the site added, as the
/// node reports it (its last entry for that ID), in the order given.
pub fn storage_status(
    added: &[ClaimedBatch],
    stamps: &[NodeBatch],
    owner: Option<&str>,
) -> Vec<Value> {
    added
        .iter()
        .map(|claimed| {
            // `new Map(stamps.map(...))`: the last entry for an ID wins.
            let s = stamps
                .iter()
                .rev()
                .find(|s| claimed.batch_id == s.key.as_str());
            let usable = s.is_some_and(|s| s.usable);
            let expired = !usable && s.is_some_and(|s| s.expired);
            let reason = match s {
                None => Value::str("not-on-node"),
                Some(_) if expired => Value::str("expired"),
                Some(s) if !usable && s.remaining_bytes == 0.0 => Value::str("full"),
                Some(s) if !usable && s.propagating => Value::str("propagating"),
                Some(_) if !usable => Value::str("not-usable"),
                Some(_) => Value::Null,
            };
            let relay = match s.and_then(|s| s.relay.clone()) {
                Some(relay) => Value::String(relay),
                // `s?.relay ?? relay ?? null`: the claim's own.
                None => claimed.relay.clone(),
            };
            Value::object([
                ("batchId", Value::String(claimed.batch_id.clone())),
                ("owner", owner.map_or(Value::Null, Value::str)),
                ("depth", s.map_or(Value::Null, |s| Value::Number(s.depth))),
                (
                    "capacityBytes",
                    Value::Number(s.map_or(0.0, |s| s.size_bytes)),
                ),
                ("usedBytes", Value::Number(s.map_or(0.0, used_bytes))),
                ("fullness", Value::Number(s.map_or(0.0, |s| s.fullness))),
                (
                    "expiresAt",
                    match s.and_then(|s| s.expires.as_deref()) {
                        Some(at) if !expired => Value::str(at),
                        _ => Value::Null,
                    },
                ),
                ("relay", relay),
                ("usable", Value::Bool(usable)),
                ("reason", reason),
            ])
        })
        .collect()
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::panic)]

    use super::*;

    #[test]
    fn the_table_is_batch_sizes_js() {
        assert_eq!(usable_bytes_for_depth(16.0), None);
        assert_eq!(usable_bytes_for_depth(17.0), Some(44_700.0));
        assert_eq!(usable_bytes_for_depth(20.0), Some(687_620_000.0));
        assert_eq!(usable_bytes_for_depth(34.0), Some(69_040_000_000_000.0));
        assert_eq!(usable_bytes_for_depth(35.0), None);
        assert_eq!(usable_bytes_for_depth(20.5), None);
    }

    #[test]
    fn fullness_is_clamped_as_math_min_max() {
        assert_eq!(clamp_unit(0.25), 0.25);
        assert_eq!(clamp_unit(2.0), 1.0);
        assert_eq!(clamp_unit(-1.0), 0.0);
        assert!(clamp_unit(-0.0).is_sign_positive());
        assert!(clamp_unit(f64::NAN).is_nan());
    }

    /// `antRequest`'s `data`: `JSON.parse` of the text, a repeated key's
    /// last value, a byte-order mark dropped; anything else is no data.
    #[test]
    fn ants_json_is_read_as_json_parse_reads_it() {
        let read = |text: &str| read_ant_json(text.as_bytes());
        let one = read(r#"{"ethereum":"0xab","message":"no"}"#);
        assert_eq!(one.ethereum, Some(JsString::from("0xab")));
        assert_eq!(one.message, Some(JsString::from("no")));
        assert_eq!(
            read(r#"{"ethereum":"a","ethereum":"b"}"#).ethereum,
            Some(JsString::from("b"))
        );
        assert_eq!(read(r#"{"ethereum":"a","ethereum":7}"#).ethereum, None);
        assert_eq!(
            read("\u{feff}{\"ethereum\":\"\\u0030x\"}").ethereum,
            Some(JsString::from("0x"))
        );
        for text in [
            "",
            "not json",
            r#"["0xab"]"#,
            r#"{"ethereum":"a"} x"#,
            r#""0xab""#,
        ] {
            let data = read(text);
            assert_eq!((data.ethereum, data.message), (None, None), "{text}");
        }
        let deep = format!("{}{}", "[".repeat(100), "]".repeat(100));
        assert_eq!(
            read(&format!(r#"{{"x":{deep},"ethereum":"a"}}"#)).ethereum,
            None
        );
    }

    /// Main's `redactChainBridgeCapability` (#992), as `antRequest` applies
    /// it to every Ant answer's `message`:
    /// `text.replace(/\/ant-chain\/[0-9a-f]{64}/gi, '/ant-chain/[redacted]')`.
    #[test]
    fn the_chain_bridges_capability_is_redacted_from_ants_messages() {
        let hex = "0123456789abcdef".repeat(4);
        let upper = hex.to_uppercase();
        let redact = |text: &str| ant_message(&JsString::from(text)).into_string();
        for (text, want) in [
            (
                format!(
                    "http: error sending request for url (http://127.0.0.1:43210/ant-chain/{hex})"
                ),
                "http: error sending request for url (http://127.0.0.1:43210/ant-chain/[redacted])"
                    .to_owned(),
            ),
            // `i`: the path and the digits in either case; `g`: every one.
            (
                format!("/ANT-Chain/{upper} and /ant-chain/{hex}"),
                "/ant-chain/[redacted] and /ant-chain/[redacted]".to_owned(),
            ),
            (
                format!("/ant-chain/{hex}/ant-chain/{hex}"),
                "/ant-chain/[redacted]/ant-chain/[redacted]".to_owned(),
            ),
            // Exactly 64 digits: a 65th stays, 63 aren't one.
            (
                format!("/ant-chain/{hex}f"),
                "/ant-chain/[redacted]f".to_owned(),
            ),
            (
                format!("/ant-chain/{}", &hex[1..]),
                format!("/ant-chain/{}", &hex[1..]),
            ),
            (
                format!("/ant-chain/{}g{}", &hex[..63], &hex[63..]),
                format!("/ant-chain/{}g{}", &hex[..63], &hex[63..]),
            ),
            // No other path, and no slash dropped.
            (format!("ant-chain/{hex}"), format!("ant-chain/{hex}")),
            (format!("/ant_chain/{hex}"), format!("/ant_chain/{hex}")),
            (
                format!("//ant-chain/{hex}"),
                "//ant-chain/[redacted]".to_owned(),
            ),
            // A letter that folds to an ASCII one only with `u` stays.
            (format!("/ant-chaın/{hex}"), format!("/ant-chaın/{hex}")),
            ("no".to_owned(), "no".to_owned()),
            (String::new(), String::new()),
        ] {
            assert_eq!(redact(&text), want, "{text}");
        }
        // A lone surrogate around it stays as it is.
        let mut units = vec![0xd800];
        units.extend(format!("/ant-chain/{hex}").encode_utf16());
        units.push(0xdc00);
        let redacted = ant_message(&JsString::from_units(&units));
        let mut want = vec![0xd800];
        want.extend("/ant-chain/[redacted]".encode_utf16());
        want.push(0xdc00);
        assert_eq!(redacted.units().collect::<Vec<_>>(), want);
        // And through the reader: the message only.
        let body = format!(r#"{{"message":"x /ant-chain/{hex}","ethereum":"/ant-chain/{hex}"}}"#);
        let data = read_ant_json(body.as_bytes());
        assert_eq!(
            data.message,
            Some(JsString::from("x /ant-chain/[redacted]"))
        );
        assert_eq!(
            data.ethereum,
            Some(JsString::from(format!("/ant-chain/{hex}")))
        );
    }
}
