//! `writeSingleOwnerChunk` (swarm-provider-ipc.js's
//! `handleWriteSingleOwnerChunk`; chunk-service.js's
//! `writeSingleOwnerChunk`), with SW-1 in the core (design 0015, "SW-1 in
//! the core").
//!
//! **Today's order:** the params, the feed grant, #89's refusal, SW-1, the
//! vault (the owner), the readiness check, the history row, then the
//! signature, the batch, the guard and the upload.
//!
//! **SW-1.** A raw SOC's identifier is the page's to choose, so it needs an
//! identity only this site uses: anything but an app-scoped identity with
//! a numeric publisher index that no other site's identity holds is shared
//! (`isIdentitySharedWithOtherOrigins`), and refused 4100
//! `shared_identity`.
//! - **The check** stays in today's place, with today's cases and errors.
//! - **The re-check:** the vault, the readiness check and the history row
//!   are waits, so in the step that hands the signature to the vault (the
//!   answer to the live facts asked just before it, design 0015's D1) the
//!   machine runs the feed-grant check, #89's and SW-1 again, then the
//!   name's and the document's. If one fails now, the request ends with
//!   its error and nothing is signed. If the site's active identity changed
//!   to another exclusive one meanwhile, the vault is asked for that key's
//!   owner, and the re-check runs again.
//! - **The hold:** the signature is asked with [`SignSoc::hold`] naming the
//!   site's key, so the swarm thread defers the listed store changes until
//!   the vault answers or the request ends ([`crate::machine::keeper`]).
//! - **The boundary is the signature:** one that comes after the request's
//!   cancel is dropped with the request, and nothing is uploaded. Once a
//!   signature exists, the upload goes on under today's guard.

use fc_json::JsValue;
use fc_swarm::PreparedChunk;
use fc_swarm::verify::soc_address;

use super::writes::{
    Ended, Ending, Fail, add_row, admitted_for, approved_for, batch, closing, expected_owner,
    feed_not_granted, guard, inserted, not_another_owner, not_signed, owner, row, s, signature,
    signer_key, soc_up, soc_uploaded, stamps_call, still_here, unavailable, written,
};
use super::{live_of, permitted};
use crate::chunks::hex;
use crate::machine::params::{bytes32, empty_options, hex_string, require_params};
use crate::machine::{
    AdmittedRule, Approval, AskId, Closing, Cx, Event, Failure, Live, Outcome, ReadyCheck, SignKey,
    SignSoc, SocKind, Step, World, fail,
};
use crate::methods::feed_write::{Data, data_of};
use crate::methods::limits::MAX_CHUNK_PAYLOAD_BYTES;
use crate::stamps::BatchId;
use crate::stores::manifests::Capability;
use crate::value::Value;

/// `MAX_U64`.
const MAX_U64: u128 = u64::MAX as u128;

/// SW-1's refusal.
pub fn shared_identity() -> Failure {
    Failure {
        data: Some(Value::object([("reason", Value::str("shared_identity"))])),
        ..Failure::bare(
            crate::machine::page::UNAUTHORIZED,
            "Single Owner Chunks need a publisher identity only this site uses; the active one is shared with other sites",
        )
    }
}

/// `handleWriteSingleOwnerChunk`.
pub(crate) struct SocWrite {
    approval: Option<Approval>,
    identifier: [u8; 32],
    payload: Vec<u8>,
    /// The span the vault signs: the page's, or the payload's length for
    /// none or 0, as the vault and bee-js read it.
    span: u64,
    key: SignKey,
    owner: [u8; 20],
    /// The site's signing rule as the request came (for one it approved):
    /// the owner of the key it signs with, the first and any that replaces
    /// it, must be the owner it was on for, and the vault signs only for
    /// that owner (design 0015, "The rule's signer").
    admitted: Option<AdmittedRule>,
    /// For a request the user approved, the owner main's prompt showed:
    /// the first key's owner and any replacement's must be it, and the
    /// vault signs only for it (design 0015, "The approved owner").
    approved: Option<[u8; 20]>,
    /// The history row, once added.
    row: Option<i64>,
    /// The row's last update is asked.
    closed: bool,
    now: u64,
    stage: Stage,
}

enum Stage {
    /// The vault: the key's owner; `recheck` once the row exists (the
    /// active identity changed before the signature).
    Owner {
        id: AskId,
        recheck: bool,
    },
    Ready(AskId),
    Insert(AskId),
    Trim(AskId),
    /// The live facts for the re-check before the signature.
    Recheck(AskId),
    Sign {
        id: AskId,
        prepared: PreparedChunk,
    },
    Stamps {
        id: AskId,
        signature: [u8; 65],
    },
    /// The live facts for the upload's guard.
    Guard {
        id: AskId,
        signature: [u8; 65],
        batch: BatchId,
    },
    SocUp {
        id: AskId,
        address: [u8; 32],
        batch: BatchId,
    },
    Ending(Ending),
    Gone,
}

fn invalid(message: &str, reason: &str) -> Outcome {
    Failure::invalid_params(message, reason).into()
}

/// `handleWriteSingleOwnerChunk`'s checks of its params alone, in its
/// order, before SW-1's identity: the identifier, the payload and its span.
/// The params check (`swarm.describe`'s `check: "params"`) gives the same
/// refusal.
pub(crate) fn check_params(params: &Value) -> Result<([u8; 32], Vec<u8>, u64), Outcome> {
    require_params(params)?;
    empty_options(params.get("options"))?;
    let identifier = hex_string(
        params.get("identifier"),
        32,
        "invalid_identifier",
        "identifier",
    )?;
    let identifier = bytes32(&identifier.as_str().to_ascii_lowercase().into())
        .ok_or_else(Failure::internal_error)?;
    let payload = chunk_payload(params.get("data"))?;
    let span = chunk_span(params.get("span"), &payload)?;
    Ok((identifier, payload, span))
}

impl SocWrite {
    pub(crate) fn start<W: World>(
        cx: &mut Cx<'_, W>,
        params: &Value,
        approval: Option<Approval>,
        approved: Option<[u8; 20]>,
    ) -> Result<Self, Outcome> {
        permitted(cx)?;
        let (identifier, payload, span) = check_params(params)?;
        let key = check(cx)?;
        // The rule as the request comes, for the key SW-1 found.
        let admitted = (approval == Some(Approval::Auto))
            .then(|| cx.world.admitted_rule(cx.origin, Capability::Signing, key));
        Ok(SocWrite {
            approval,
            identifier,
            payload,
            span,
            key,
            owner: [0; 20],
            admitted,
            approved,
            row: None,
            closed: false,
            now: cx.world.now(),
            stage: Stage::Owner {
                id: cx.owner(key),
                recheck: false,
            },
        })
    }

    pub(crate) fn on<W: World>(&mut self, cx: &mut Cx<'_, W>, id: AskId, event: Event) -> Step {
        self.now = cx.world.now();
        match std::mem::replace(&mut self.stage, Stage::Gone) {
            Stage::Owner { id: asked, recheck } if asked == id => {
                self.owner = match owner(self.key, event) {
                    Ok(owner) => owner,
                    Err(failure) if recheck => return self.end(cx, Err(Fail::answer(failure))),
                    Err(failure) => return fail(failure),
                };
                // Only for the owner the signing rule was on for as the
                // request came, or the user approved: the first key's, and
                // one that replaced it (another exclusive identity made
                // active meanwhile) alike.
                if let Err(refused) = admitted_for(
                    self.approval,
                    Capability::Signing,
                    self.admitted,
                    &self.owner,
                )
                .and_then(|()| approved_for(self.approval, self.approved, &self.owner))
                {
                    return match recheck {
                        true => self.end(cx, Err(Fail::refused(refused))),
                        false => fail(refused),
                    };
                }
                if recheck {
                    return self.recheck(cx);
                }
                self.stage = Stage::Ready(cx.ready(ReadyCheck::Publish));
                Step::Wait
            }
            Stage::Ready(asked) if asked == id => {
                if let Err(step) = super::chunk_reads::ready(event) {
                    return step;
                }
                #[expect(clippy::cast_precision_loss, reason = "at most 4,096 bytes")]
                let size = self.payload.len() as f64;
                let entry = row(&[
                    ("type", s("soc")),
                    ("name", s("SOC chunk")),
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
                Ok(()) => self.recheck(cx),
                Err(text) => self.end(cx, Err(Fail::text(text))),
            },
            Stage::Recheck(asked) if asked == id => match live_of(&event) {
                Some(live) => self.sign(cx, live),
                None => self.end(cx, Err(Fail::internal())),
            },
            Stage::Sign {
                id: asked,
                prepared: _,
            } if asked == id && matches!(event, Event::NotSigned { .. }) => {
                let Event::NotSigned { owner: actual } = event else {
                    return self.end(cx, Err(Fail::internal()));
                };
                let refused = not_signed(
                    self.approval,
                    self.approved,
                    Capability::Signing,
                    &self.owner,
                    &actual,
                );
                self.end(cx, Err(refused))
            }
            Stage::Sign {
                id: asked,
                prepared,
            } if asked == id => match signature(event, &self.owner, &prepared) {
                Ok(signature) => {
                    self.stage = Stage::Stamps {
                        id: cx.whole(stamps_call()),
                        signature,
                    };
                    Step::Wait
                }
                Err(failure) => self.end(cx, Err(failure)),
            },
            Stage::Stamps {
                id: asked,
                signature,
            } if asked == id => {
                let batch = match batch(event, 4096) {
                    Ok(batch) => batch,
                    Err(failure) => return self.end(cx, Err(failure)),
                };
                // After the batch's wait, the guard owns the upload.
                self.stage = Stage::Guard {
                    id: cx.live(),
                    signature,
                    batch,
                };
                Step::Wait
            }
            Stage::Guard {
                id: asked,
                signature,
                batch,
            } if asked == id => {
                let Some(live) = live_of(&event) else {
                    return self.end(cx, Err(Fail::internal()));
                };
                let signer = Some(&self.owner);
                if let Err(refused) = guard(cx, live, self.approval, Capability::Signing, signer) {
                    return self.end(cx, Err(Fail::refused(refused)));
                }
                let call = soc_up(
                    &self.owner,
                    &self.identifier,
                    &signature,
                    &batch,
                    true,
                    self.span,
                    &self.payload,
                );
                self.stage = Stage::SocUp {
                    id: cx.whole(call),
                    address: soc_address(&self.identifier, &self.owner),
                    batch,
                };
                Step::Wait
            }
            Stage::SocUp {
                id: asked,
                address,
                batch,
            } if asked == id => match soc_uploaded(event, &address) {
                Ok(reference) => {
                    let result = Value::object([
                        ("reference", Value::str(&reference)),
                        ("owner", Value::str(&fc_evm::checksum_address(&self.owner))),
                        ("identifier", Value::str(&hex(&self.identifier))),
                    ]);
                    let updates = row(&[
                        ("status", s("completed")),
                        ("reference", s(&reference)),
                        ("batchIdUsed", s(&batch.to_hex())),
                    ]);
                    self.end(cx, Ok((result, updates)))
                }
                Err(failure) => self.end(cx, Err(failure)),
            },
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

    /// Before the signature, the live facts.
    fn recheck<W: World>(&mut self, cx: &mut Cx<'_, W>) -> Step {
        self.stage = Stage::Recheck(cx.live());
        Step::Wait
    }

    /// The step that hands the signature to the vault, on the live facts
    /// just asked: SW-1 again, with the feed-grant check, then the name and
    /// the document, then the signature under the hold.
    fn sign<W: World>(&mut self, cx: &mut Cx<'_, W>, live: Live) -> Step {
        let key = match check(cx).and_then(|key| still_here(live).map(|()| key)) {
            Ok(key) => key,
            Err(failure) => return self.end(cx, Err(Fail::refused(failure))),
        };
        if key != self.key {
            // Another exclusive identity is active now: its owner first.
            self.key = key;
            self.stage = Stage::Owner {
                id: cx.owner(key),
                recheck: true,
            };
            return Step::Wait;
        }
        // Nothing signed for a key the site's signing rule wasn't turned on
        // for (design 0015, "The rule's signer"): on now for another owner,
        // or for none, it refuses the request before the signature, as at
        // the guard after it; turned off, the reference's order stands.
        // The vault signs only for the owner the request resolved.
        if let Err(refused) = not_another_owner(cx, self.approval, Capability::Signing, &self.owner)
        {
            return self.end(cx, Err(Fail::refused(refused)));
        }
        let prepared = match fc_swarm::prepare_soc(&self.identifier, Some(self.span), &self.payload)
        {
            Ok(prepared) => prepared,
            Err(_) => return self.end(cx, Err(Fail::internal())),
        };
        let id = cx.sign(SignSoc {
            key,
            identifier: self.identifier,
            span: self.span,
            payload: self.payload.clone(),
            hold: Some(cx.origin.clone()),
            kind: SocKind::Raw,
            expect: Some(expected_owner(
                self.approval,
                self.admitted,
                self.approved,
                &self.owner,
            )),
        });
        self.stage = Stage::Sign { id, prepared };
        Step::Wait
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

/// The feed grant, #89's refusal and SW-1, in today's order, over the store
/// as it stands: the active identity's key, or the first check's error.
fn check<W: World>(cx: &Cx<'_, W>) -> Result<SignKey, Failure> {
    let feeds = cx.world.feeds();
    if !feeds.has_feed_grant(cx.origin) {
        return Err(feed_not_granted());
    }
    let identity = feeds.active_origin_identity(cx.origin);
    unavailable(identity.as_ref())?;
    let shown = identity.clone().unwrap_or(JsValue::Null);
    if feeds.is_identity_shared_with_other_origins(cx.origin, &shown) {
        return Err(shared_identity());
    }
    signer_key(identity.as_ref())
}

/// `validateChunkPayload(data)`: a string's UTF-8 or the bytes, of 1 to
/// 4,096 bytes.
pub(crate) fn chunk_payload(raw: &Value) -> Result<Vec<u8>, Outcome> {
    let data = if raw.is_nullish() { None } else { data_of(raw) };
    let Some(data) = data else {
        return Err(invalid(
            "data must be a string, Uint8Array, or ArrayBuffer",
            "invalid_params",
        ));
    };
    let len = match &data {
        Data::Inline(bytes) => bytes.len() as u64,
        Data::Part { len, .. } => *len,
    };
    if len == 0 {
        return Err(invalid("data must not be empty", "invalid_params"));
    }
    if len > MAX_CHUNK_PAYLOAD_BYTES {
        return Err(Failure::invalid_params_with(
            format!("Payload exceeds maximum chunk size of {MAX_CHUNK_PAYLOAD_BYTES} bytes"),
            "payload_too_large",
            vec![
                ("limit", Value::int(MAX_CHUNK_PAYLOAD_BYTES)),
                ("actual", Value::int(len)),
            ],
        )
        .into());
    }
    let Data::Inline(payload) = data else {
        // A part is past 64 KiB, so refused above.
        return Err(Failure::internal_error().into());
    };
    Ok(payload)
}

/// `validateSpan(span)`, then the span bee-js gives the chunk: the page's,
/// or the payload's length for none or 0.
pub(crate) fn chunk_span(raw: &Value, payload: &[u8]) -> Result<u64, Outcome> {
    let span = validate_span(raw).ok_or_else(|| {
        invalid(
            "span must be a non-negative unsigned 64-bit integer",
            "invalid_span",
        )
    })?;
    Ok(match span {
        Some(span) if span != 0 => span,
        _ => payload.len() as u64,
    })
}

/// `validateSpan(span)`: `Some(None)` for none, `Some(Some(n))` for a span
/// within u64, `None` for one refused.
fn validate_span(span: &Value) -> Option<Option<u64>> {
    match span {
        Value::Undefined | Value::Null => Some(None),
        Value::Number(n) => {
            let safe = crate::js::is_integer(*n)
                && *n >= 0.0
                && *n <= crate::chunks::MAX_SAFE_INTEGER as f64;
            #[expect(
                clippy::cast_possible_truncation,
                clippy::cast_sign_loss,
                reason = "a safe non-negative integer"
            )]
            safe.then_some(Some(*n as u64))
        }
        Value::BigInt(text) => {
            if text.starts_with('-') {
                return None;
            }
            let n: u128 = text.parse().ok()?;
            (n <= MAX_U64).then(|| u64::try_from(n).ok())
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn spans_as_validate_span() {
        assert_eq!(validate_span(&Value::Undefined), Some(None));
        assert_eq!(validate_span(&Value::Number(-0.0)), Some(Some(0)));
        assert_eq!(validate_span(&Value::Number(1.5)), None);
        assert_eq!(validate_span(&Value::Number(-1.0)), None);
        assert_eq!(validate_span(&Value::Number(9_007_199_254_740_992.0)), None);
        assert_eq!(
            validate_span(&Value::BigInt("18446744073709551615".into())),
            Some(Some(u64::MAX))
        );
        assert_eq!(
            validate_span(&Value::BigInt("18446744073709551616".into())),
            None
        );
        assert_eq!(validate_span(&Value::BigInt("-1".into())), None);
        assert_eq!(validate_span(&Value::str("1")), None);
    }

    #[test]
    fn the_refusal_reads_as_today() {
        let failure = shared_identity();
        assert_eq!(failure.code, 4100);
        assert_eq!(
            failure.data,
            Some(Value::object([("reason", Value::str("shared_identity"))]))
        );
    }
}
