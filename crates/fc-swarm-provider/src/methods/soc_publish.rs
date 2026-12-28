//! `publishSingleOwnerChunk` (swarm-provider-ipc.js's
//! `handlePublishSingleOwnerChunk`; chunk-service.js's
//! `publishSignedSingleOwnerChunk`; freedom-browser main's #1181): a Single
//! Owner Chunk the page signed with a key of its own, stamped by the node.
//! Nothing is signed: the vault is asked only whose key signs as the owner.
//!
//! **The order:** the params, the owner against Freedom's own keys (the
//! vault), the readiness check, the signature, the history row, the
//! batch, the guard and the upload.
//!
//! **The owner.** A page can ask an account for a `personal_sign` of 32
//! bytes, which is exactly a SOC's signature, so under an owner that is one
//! of Freedom's keys (the Bee wallet's, an account's: [`Ownership`]) a page
//! could write raw SOCs, another site's feed entries among them, as that
//! shared owner: refused 4100 `freedom_identity`. Where not every address
//! is known (the vault locked and one not stored), the check can't be made:
//! -32603 `vault_locked`.
//!
//! **The signature** must recover to the owner over the SOC's digest of
//! the identifier and the chunk's address, its recovery byte 27 or 28, its
//! `s` low (deviation `signed-soc-low-s`: the reference takes a high `s`,
//! which Ant refuses), or the page gets -32602 `invalid_signature`, before
//! a row or a batch. The bytes checked are the ones uploaded.
//!
//! The upload is the Publish group's (the site's publish rule, the
//! uploads' guard), and its history row is written as
//! `writeSingleOwnerChunk` writes its own.

use fc_json::JsValue;
use fc_swarm::verify::soc_address;

use super::live_of;
use super::permitted;
use super::soc_write::{chunk_payload, chunk_span};
use super::writes::{
    Ended, Ending, Fail, add_row, batch, closing, inserted, row, s, soc_up, soc_uploaded,
    stamps_call, written,
};
use crate::chunks::hex;
use crate::machine::params::{
    bytes32, empty_options, hex_string, is_hex, normalize_address, owner_bytes, require_params,
    strip_0x,
};
use crate::machine::{
    Approval, AskId, Closing, Cx, Event, Failure, Outcome, Ownership, ReadyCheck, Step, World, fail,
};
use crate::stamps::BatchId;
use crate::value::Value;

/// `handlePublishSingleOwnerChunk`.
pub(crate) struct SocPublish {
    approval: Option<Approval>,
    signed: Signed,
    /// The history row, once added.
    row: Option<i64>,
    /// The row's last update is asked.
    closed: bool,
    now: u64,
    stage: Stage,
}

enum Stage {
    Ownership(AskId),
    Ready(AskId),
    Insert(AskId),
    Trim(AskId),
    Stamps(AskId),
    /// The live facts for the upload's guard.
    Guard {
        id: AskId,
        batch: BatchId,
    },
    SocUp {
        id: AskId,
        batch: BatchId,
    },
    Ending(Ending),
    Gone,
}

fn invalid(message: &str, reason: &str) -> Failure {
    Failure::invalid_params(message, reason)
}

/// The owner is one of Freedom's own keys.
pub fn freedom_identity() -> Failure {
    Failure {
        data: Some(Value::object([("reason", Value::str("freedom_identity"))])),
        ..Failure::bare(
            crate::machine::page::UNAUTHORIZED,
            "The owner is one of Freedom's own identities; use swarm_writeSingleOwnerChunk or a feed method",
        )
    }
}

/// Not every address of Freedom's keys is known.
fn addresses_unknown() -> Failure {
    Failure {
        data: Some(Value::object([("reason", Value::str("vault_locked"))])),
        ..Failure::internal(
            "Vault is locked: an account address is not known while the vault is locked",
        )
    }
}

/// The page's signed SOC, as its params give it.
struct Signed {
    owner: [u8; 20],
    identifier: [u8; 32],
    signature: [u8; 65],
    payload: Vec<u8>,
    /// The chunk's span: the page's, or the payload's length for none or 0.
    span: u64,
}

/// `handlePublishSingleOwnerChunk`'s checks of its params alone, in its
/// order, before the owner is checked against Freedom's keys.
fn signed(params: &Value) -> Result<Signed, Outcome> {
    require_params(params)?;
    empty_options(params.get("options"))?;
    let owner = owner_bytes(&normalize_address(params.get("owner"))).ok_or_else(|| {
        invalid(
            "owner must be a valid 40-character hex address",
            "invalid_owner",
        )
    })?;
    let identifier = hex_string(
        params.get("identifier"),
        32,
        "invalid_identifier",
        "identifier",
    )?;
    let identifier = bytes32(&identifier.as_str().to_ascii_lowercase().into())
        .ok_or_else(Failure::internal_error)?;
    let signature = signature_of(params.get("signature")).ok_or_else(|| {
        invalid(
            "signature must be a 130-character hex string",
            "invalid_signature",
        )
    })?;
    let payload = chunk_payload(params.get("data"))?;
    let span = chunk_span(params.get("span"), &payload)?;
    Ok(Signed {
        owner,
        identifier,
        signature,
        payload,
        span,
    })
}

/// What the params check (`swarm.describe`'s `check: "params"`) gives for a
/// `publishSingleOwnerChunk`: its params' refusal, else the signature's,
/// which its request gives once the owner and the node's readiness have
/// passed ([`verify`]): neither reads the params.
pub(crate) fn check_params(params: &Value) -> Result<(), Outcome> {
    let signed = signed(params)?;
    verify(&signed).map_err(Outcome::from)
}

/// `publishSignedSingleOwnerChunk`'s check: the recovery byte, then the
/// signature over the SOC's digest recovering to the owner, as Ant reads a
/// SOC's signature (`fc_evm::recover_address`: a low `s`).
fn verify(signed: &Signed) -> Result<(), Failure> {
    if !matches!(signed.signature[64], 27 | 28) {
        return Err(invalid(
            "signature must end in a recovery byte of 27 or 28",
            "invalid_signature",
        ));
    }
    let prepared = fc_swarm::prepare_soc(&signed.identifier, Some(signed.span), &signed.payload)
        .map_err(|_| Failure::internal_error())?;
    match fc_evm::recover_address(&prepared.digest(), &signed.signature) {
        Ok(owner) if owner == signed.owner => Ok(()),
        _ => Err(invalid(
            "The signature does not recover to owner for this identifier and chunk",
            "invalid_signature",
        )),
    }
}

impl SocPublish {
    pub(crate) fn start<W: World>(
        cx: &mut Cx<'_, W>,
        params: &Value,
        approval: Option<Approval>,
    ) -> Result<Self, Outcome> {
        permitted(cx)?;
        let signed = signed(params)?;
        let owner = signed.owner;
        Ok(SocPublish {
            approval,
            signed,
            row: None,
            closed: false,
            now: cx.world.now(),
            stage: Stage::Ownership(cx.ownership(owner)),
        })
    }

    pub(crate) fn on<W: World>(&mut self, cx: &mut Cx<'_, W>, id: AskId, event: Event) -> Step {
        self.now = cx.world.now();
        match std::mem::replace(&mut self.stage, Stage::Gone) {
            Stage::Ownership(asked) if asked == id => match event {
                Event::Ownership(Ownership::Other) => {
                    self.stage = Stage::Ready(cx.ready(ReadyCheck::Publish));
                    Step::Wait
                }
                Event::Ownership(Ownership::Freedom) => fail(freedom_identity()),
                Event::Ownership(Ownership::Unknown) => fail(addresses_unknown()),
                Event::Ownership(Ownership::Unread) => fail(Failure::internal(
                    "Could not check the owner against Freedom identities",
                )),
                _ => fail(Failure::internal_error()),
            },
            Stage::Ready(asked) if asked == id => {
                if let Err(step) = super::chunk_reads::ready(event) {
                    return step;
                }
                if let Err(failure) = verify(&self.signed) {
                    return fail(failure);
                }
                #[expect(clippy::cast_precision_loss, reason = "at most 4,096 bytes")]
                let size = self.signed.payload.len() as f64;
                let entry = row(&[
                    ("type", s("soc")),
                    ("name", s("Signed SOC chunk")),
                    ("status", s("uploading")),
                    ("origin", JsValue::String(cx.origin.clone())),
                    ("bytesSize", JsValue::Number(size)),
                ]);
                match add_row(cx, &entry) {
                    Ok(id) => {
                        self.stage = Stage::Insert(id);
                        Step::Wait
                    }
                    Err(failure) => fail(failure),
                }
            }
            Stage::Insert(asked) if asked == id => match inserted(cx, event) {
                Ok((row, trim)) => {
                    self.row = Some(row);
                    self.stage = Stage::Trim(trim);
                    Step::Wait
                }
                Err(failure) => fail(failure),
            },
            Stage::Trim(asked) if asked == id => match written(event) {
                Ok(()) => {
                    self.stage = Stage::Stamps(cx.whole(stamps_call()));
                    Step::Wait
                }
                Err(text) => self.end(cx, Err(Fail::text(text))),
            },
            Stage::Stamps(asked) if asked == id => {
                let batch = match batch(event, 4096) {
                    Ok(batch) => batch,
                    Err(failure) => return self.end(cx, Err(failure)),
                };
                // After the batch's wait, the guard owns the upload.
                self.stage = Stage::Guard {
                    id: cx.live(),
                    batch,
                };
                Step::Wait
            }
            Stage::Guard { id: asked, batch } if asked == id => {
                let Some(live) = live_of(&event) else {
                    return self.end(cx, Err(Fail::internal()));
                };
                if let Err(refused) = super::publish::guard(cx, live, self.approval) {
                    return self.end(cx, Err(Fail::refused(refused)));
                }
                let call = soc_up(
                    &self.signed.owner,
                    &self.signed.identifier,
                    &self.signed.signature,
                    &batch,
                    true,
                    self.signed.span,
                    &self.signed.payload,
                );
                self.stage = Stage::SocUp {
                    id: cx.whole(call),
                    batch,
                };
                Step::Wait
            }
            Stage::SocUp { id: asked, batch } if asked == id => {
                match soc_uploaded(
                    event,
                    &soc_address(&self.signed.identifier, &self.signed.owner),
                ) {
                    Ok(reference) => {
                        let result = Value::object([
                            ("reference", Value::str(&reference)),
                            (
                                "owner",
                                Value::str(&fc_evm::checksum_address(&self.signed.owner)),
                            ),
                            ("identifier", Value::str(&hex(&self.signed.identifier))),
                        ]);
                        let updates = row(&[
                            ("status", s("completed")),
                            ("reference", s(&reference)),
                            ("batchIdUsed", s(&batch.to_hex())),
                        ]);
                        self.end(cx, Ok((result, updates)))
                    }
                    Err(failure) => self.end(cx, Err(failure)),
                }
            }
            Stage::Ending(ending) if ending.id == id => match ending.on(cx, event) {
                Ended::Again(again) => {
                    self.stage = Stage::Ending(again);
                    Step::Wait
                }
                Ended::Step(step) => step,
            },
            _ => self.end(cx, Err(Fail::internal())),
        }
    }

    /// What the request still writes when it ends without its machine.
    pub(crate) fn closing(&self, outcome: &Outcome) -> Option<Closing> {
        let (inserting, last) = match &self.stage {
            Stage::Insert(id) => (Some(*id), None),
            Stage::Ending(ending) => (None, Some(ending)),
            _ => (None, None),
        };
        closing(self.row, inserting, self.closed, last, outcome, self.now)
    }

    fn end<W: World>(
        &mut self,
        cx: &mut Cx<'_, W>,
        result: Result<(Value, JsValue), Fail>,
    ) -> Step {
        let Some(row) = self.row else {
            return fail(
                result
                    .err()
                    .map_or_else(Failure::internal_error, |f| f.page),
            );
        };
        self.closed = true;
        match Ending::start(cx, row, result) {
            Ok(ending) => {
                self.stage = Stage::Ending(ending);
                Step::Wait
            }
            Err(failure) => fail(failure),
        }
    }
}

/// `validateHexString(signature, 65, …, { allow0xPrefix: true })`: 130 hex
/// digits after an optional `0x`, as 65 bytes.
fn signature_of(value: &Value) -> Option<[u8; 65]> {
    let Value::String(text) = value else {
        return None;
    };
    let bare = strip_0x(text);
    if !is_hex(&bare, 130) {
        return None;
    }
    crate::chunks::unhex::<65>(bare.as_str())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_signature_may_carry_a_lowercase_0x() {
        let hex = "ab".repeat(65);
        assert!(signature_of(&Value::str(&hex)).is_some());
        assert!(signature_of(&Value::str(&format!("0x{hex}"))).is_some());
        assert!(signature_of(&Value::str(&format!("0X{hex}"))).is_none());
        assert!(signature_of(&Value::str(&hex[2..])).is_none());
        assert!(signature_of(&Value::Number(1.0)).is_none());
    }

    #[test]
    fn the_refusals_read_as_mains() {
        assert_eq!(freedom_identity().code, 4100);
        let unknown = addresses_unknown();
        assert_eq!(unknown.code, -32603);
        assert_eq!(
            unknown.data,
            Some(Value::object([("reason", Value::str("vault_locked"))]))
        );
    }
}
