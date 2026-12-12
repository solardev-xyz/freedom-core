//! `readFeedEntry` (swarm-provider-ipc.js's `handleReadFeedEntry`;
//! feed-service.js's `readFeedPayload` with #1057's metered reads):
//! permission-free, by `topic` and `owner`, or by `name` with the site's
//! own topic and, without an `owner`, the owner its feed store records.
//!
//! **At an explicit index** (`readExactFeedEntry`): the update's SOC as one
//! `chunk` call (with `feed: { owner, index }`), its wire bytes charged as
//! soon as it is read; then the size in the span it wraps. An entry that
//! fits in the SOC is its payload held to that size. A larger one past the
//! site's `maxBytes` is `data_too_large`; otherwise the rest of its size is
//! reserved before `bytes` streams the chunk it wraps, held to exactly that
//! size.
//!
//! **The latest entry** is read the same way, at the index the node's
//! lookup names (`findLatestFeedIndex`; [`NextIndex::latest`]), so it is the
//! bytes the entry holds: a legacy (`timestamp ‖ reference`) entry is its
//! 40 bytes, never the content its reference points to
//! (freedom-browser#989). The lookup is `feed_head`, whose body nothing
//! reads. After its 404 or 500 the head probe reads the update chunks, each
//! charged as it is read, and finds the index, or an empty feed.

use fc_json::{JsString, number_to_string};
use fc_swarm::verify::feed_update_address;

use super::chunk_reads::{begin, ready};
use super::feed_index::{Head, Next, NextIndex, wrapping_index};
use crate::chunks::{
    MAX_SAFE_INTEGER, bytes_from_hex, data_size, safe_number, single_owner, span_value,
};
use crate::errors::{NodeError, Site};
use crate::js::concat;
use crate::machine::node::{ERROR_TEXT, Failed, transport_text};
use crate::machine::params::{feed_name, is_hex, require_params, strip_0x};
use crate::machine::{
    Abort, AskId, Cx, Event, Failure, NodeCall, Outcome, Reply, Step, World, done, fail,
};
use crate::value::{Value, encode_base64};

/// `handleReadFeedEntry`.
pub(crate) struct ReadFeed {
    /// `params.index` as the page gave it.
    index: Option<f64>,
    /// The owner as resolved (`owner.replace(/^0x/, '')`), read as an
    /// `EthAddress` once the node is reachable.
    owner: JsString,
    topic: [u8; 32],
    stage: Stage,
}

enum Stage {
    Ready(AskId),
    /// The latest entry's index.
    Lookup {
        id: AskId,
        next: NextIndex,
    },
    Soc {
        id: AskId,
        address: [u8; 32],
        at: Head,
    },
    Wrapped {
        id: AskId,
        at: Head,
        expected: u64,
        data: Vec<u8>,
    },
    Gone,
}

fn invalid(message: &str, reason: &str) -> Outcome {
    Failure::invalid_params(message, reason).into()
}

impl ReadFeed {
    pub(crate) fn start<W: World>(cx: &mut Cx<'_, W>, params: &Value) -> Result<Self, Outcome> {
        require_params(params)?;
        let (topic, name, owner, index) = (
            params.get("topic"),
            params.get("name"),
            params.get("owner"),
            params.get("index"),
        );
        let (has_topic, has_name) = (!topic.is_nullish(), !name.is_nullish());
        if has_topic && has_name {
            return Err(invalid(
                "Provide either topic or name, not both",
                "invalid_params",
            ));
        }
        if !has_topic && !has_name {
            return Err(invalid(
                "Either topic or name is required",
                "invalid_params",
            ));
        }
        let index = match index {
            Value::Undefined | Value::Null => None,
            Value::Number(n) if n.is_finite() && n.fract() == 0.0 && *n >= 0.0 => Some(*n),
            _ => {
                return Err(invalid(
                    "index must be a non-negative integer",
                    "invalid_params",
                ));
            }
        };
        let bad_owner = || {
            invalid(
                "owner must be a valid 40-character hex address",
                "invalid_owner",
            )
        };
        let (topic, owner) = if has_topic {
            let topic = match topic {
                Value::String(t) if is_hex(t, 64) => crate::chunks::unhex::<32>(t.as_str())
                    .ok_or_else(|| {
                        invalid("topic must be a 64-character hex string", "invalid_topic")
                    })?,
                _ => {
                    return Err(invalid(
                        "topic must be a 64-character hex string",
                        "invalid_topic",
                    ));
                }
            };
            let Value::String(owner) = owner else {
                return Err(invalid(
                    "owner is required when using topic",
                    "invalid_owner",
                ));
            };
            if owner.is_empty() {
                return Err(invalid(
                    "owner is required when using topic",
                    "invalid_owner",
                ));
            }
            let resolved = strip_0x(owner);
            if !is_hex(&resolved, 40) {
                return Err(bad_owner());
            }
            (topic, resolved)
        } else {
            let name = feed_name(name).map_err(|m| invalid(m, "invalid_feed_name"))?;
            // Topic.fromString(`${origin}/${name}`): its UTF-8, a lone
            // surrogate as U+FFFD.
            let topic = fc_swarm::feed::topic(&format!("{}/{}", cx.origin.as_str(), name.as_str()));
            let owner = if owner.truthy() {
                let resolved = match owner {
                    Value::String(s) => strip_0x(s),
                    _ => JsString::default(),
                };
                if !is_hex(&resolved, 40) {
                    return Err(bad_owner());
                }
                resolved
            } else {
                let feed = cx.world.feeds().feed(cx.origin, name);
                let stored = feed
                    .as_ref()
                    .and_then(|f| f.get("owner"))
                    .filter(|o| o.truthy());
                match stored {
                    None => {
                        let message = concat(&[
                            &JsString::from("Feed not found: "),
                            name,
                            &JsString::from(". Create it first or provide owner explicitly."),
                        ]);
                        return Err(Failure::invalid_params(message, "feed_not_found").into());
                    }
                    Some(fc_json::JsValue::String(s)) => strip_0x(s),
                    // `existingFeed.owner.replace(...)` of a value that
                    // isn't a string: a TypeError, executeSwarmMethod's
                    // -32603.
                    Some(_) => {
                        return Err(Failure::internal(
                            "existingFeed.owner.replace is not a function",
                        )
                        .into());
                    }
                }
            };
            (topic, owner)
        };
        let ready = begin(cx)?;
        Ok(ReadFeed {
            index,
            owner,
            topic,
            stage: Stage::Ready(ready),
        })
    }

    pub(crate) fn on<W: World>(&mut self, cx: &mut Cx<'_, W>, id: AskId, event: Event) -> Step {
        match std::mem::replace(&mut self.stage, Stage::Gone) {
            Stage::Ready(ready_id) if id == ready_id => {
                if let Err(step) = ready(event) {
                    return step;
                }
                // `new EthAddress(ownerAddress)`, before the read.
                let owner = match bytes_from_hex::<20>(self.owner.as_str()) {
                    Ok(owner) => owner,
                    Err(message) => return fail(Failure::internal(message)),
                };
                match self.index {
                    Some(index) => {
                        let index = wrapping_index(index);
                        let next = index.wrapping_add(1);
                        self.read(cx, owner, Head { index, next })
                    }
                    None => {
                        let (next, call) = NextIndex::latest(owner, self.topic);
                        self.stage = Stage::Lookup {
                            id: cx.whole(call),
                            next,
                        };
                        Step::Wait
                    }
                }
            }
            Stage::Lookup {
                id: lookup_id,
                next,
            } if id == lookup_id => self.lookup(cx, next, event),
            Stage::Soc {
                id: soc_id,
                address,
                at,
            } if id == soc_id => self.soc(cx, &address, at, event),
            Stage::Wrapped {
                id: wrapped_id,
                at,
                expected,
                mut data,
            } if id == wrapped_id => match event {
                Event::Head(_) => {
                    self.stage = Stage::Wrapped {
                        id: wrapped_id,
                        at,
                        expected,
                        data,
                    };
                    Step::Wait
                }
                Event::Data(bytes) => {
                    data.extend_from_slice(&bytes);
                    cx.credit(wrapped_id, bytes.len());
                    self.stage = Stage::Wrapped {
                        id: wrapped_id,
                        at,
                        expected,
                        data,
                    };
                    Step::Wait
                }
                Event::End => {
                    if data.len() as u64 != expected {
                        return fail(Failure::internal(format!(
                            "Node returned {} bytes for a {expected}-byte feed entry",
                            data.len()
                        )));
                    }
                    done(entry(&data, at))
                }
                Event::Abort(Abort::TooLarge) | Event::Failed(Failed::TooLarge) => {
                    fail(Failure::internal(format!(
                        "Node returned more than {expected} bytes for a {expected}-byte feed entry"
                    )))
                }
                Event::Abort(_) => fail(Failure::internal(ERROR_TEXT)),
                Event::Reply(reply) => fail(self.error_reply(&reply)),
                Event::Failed(failed) => fail(failed_read(failed)),
                _ => fail(Failure::internal_error()),
            },
            _ => fail(Failure::internal_error()),
        }
    }

    /// The latest entry's lookup (`findLatestFeedIndex`).
    fn lookup<W: World>(&mut self, cx: &mut Cx<'_, W>, mut next: NextIndex, event: Event) -> Step {
        let step = match event {
            Event::Reply(reply) => {
                // An update chunk the probe read came off the network:
                // charged before the probe goes on. The lookup isn't.
                if next.reads() > 0
                    && reply.ok()
                    && let Err(refused) = cx.consume(0, reply.body.len() as u64)
                {
                    return fail(refused);
                }
                next.reply(&reply)
            }
            Event::Failed(failed) => next.failed(failed),
            _ => return fail(Failure::internal_error()),
        };
        match step {
            Next::Call(call) => {
                self.stage = Stage::Lookup {
                    id: cx.whole(call),
                    next,
                };
                Step::Wait
            }
            Next::Head(Some(head)) => {
                let owner = *next.owner();
                self.read(cx, owner, head)
            }
            Next::Head(None) => fail(feed_empty()),
            Next::Error(message) => fail(Failure::internal(message)),
            Next::Node(err) => fail(self.node_error(err)),
            Next::Failed(failed) => fail(failed_whole(failed)),
            // A read's lookup never answers a write's index.
            Next::Index(_) => fail(Failure::internal_error()),
        }
    }

    /// The entry at its index (`readExactFeedEntry`): its SOC first.
    fn read<W: World>(&mut self, cx: &mut Cx<'_, W>, owner: [u8; 20], at: Head) -> Step {
        let address = feed_update_address(&owner, &self.topic, at.index);
        let call = NodeCall::chunk(&address).with_feed(owner, at.index);
        self.stage = Stage::Soc {
            id: cx.whole(call),
            address,
            at,
        };
        Step::Wait
    }

    /// The update's SOC.
    fn soc<W: World>(
        &mut self,
        cx: &mut Cx<'_, W>,
        address: &[u8; 32],
        at: Head,
        event: Event,
    ) -> Step {
        let reply = match event {
            Event::Reply(reply) => reply,
            Event::Failed(failed) => return fail(failed_whole(failed)),
            _ => return fail(Failure::internal_error()),
        };
        if !reply.ok() {
            return fail(self.error_reply(&reply));
        }
        let raw = reply.body.len() as u64;
        // The SOC came off the network: charged before any refusal.
        let charged = cx.consume(0, raw);
        let soc = match single_owner(address, &reply.body) {
            Ok(soc) => soc,
            Err(message) => return fail(Failure::internal(message)),
        };
        // makeContentAddressedChunk(soc.payload, soc.span).
        if soc.payload.is_empty() {
            return fail(Failure::internal("payload size 0 exceeds limits [1, 4096]"));
        }
        let size = data_size(&soc.span);
        if span_value(&soc.span) <= 4096 {
            if let Err(refused) = charged {
                return fail(refused);
            }
            // The entry is the payload held to its size.
            let expected = usize::try_from(size).unwrap_or(usize::MAX);
            if soc.payload.len() < expected {
                return fail(Failure::internal(format!(
                    "Node returned {} bytes for a {expected}-byte feed entry",
                    soc.payload.len()
                )));
            }
            return done(entry(&soc.payload[..expected], at));
        }
        let max = cx.max_bytes();
        if size > max {
            return fail(too_large(max, size));
        }
        if let Err(refused) = charged {
            return fail(refused);
        }
        if size > raw
            && let Err(refused) = cx.reserve(size - raw)
        {
            return fail(refused);
        }
        let Some(wrapped) = soc.wrapped_address() else {
            return fail(Failure::internal_error());
        };
        let n = usize::try_from(size).unwrap_or(usize::MAX);
        let id = cx.stream(NodeCall::bytes(&wrapped, None, n), size);
        self.stage = Stage::Wrapped {
            id,
            at,
            expected: size,
            data: Vec::with_capacity(n),
        };
        Step::Wait
    }

    /// A node's error answer to the entry's own read.
    fn error_reply(&self, reply: &Reply) -> Failure {
        match reply.error(Site::BeeJs) {
            Ok(err) => self.node_error(err),
            Err(failed) => failed_read(failed),
        }
    }

    /// `readFeedPayload`'s reading of a node's error: a 404 or a 500 is
    /// `entry_not_found` at an index and `feed_empty` for the latest entry;
    /// anything else -32603 with its text.
    fn node_error(&self, err: NodeError) -> Failure {
        if !err.is_not_found() {
            return Failure::internal(err.message);
        }
        match self.index {
            Some(index) => Failure::invalid_params(
                format!("Feed entry not found at index {}", number_to_string(index)),
                "entry_not_found",
            ),
            None => feed_empty(),
        }
    }
}

fn feed_empty() -> Failure {
    Failure::invalid_params("Feed is empty — no entries to read", "feed_empty")
}

/// The read's answer: `{ data, encoding, index, nextIndex }`, the indexes
/// as `Number`s, `nextIndex` null past `Number.MAX_SAFE_INTEGER`.
fn entry(payload: &[u8], at: Head) -> Value {
    let next = if at.next > MAX_SAFE_INTEGER {
        Value::Null
    } else {
        Value::int(at.next)
    };
    Value::object([
        ("data", Value::String(encode_base64(payload).into())),
        ("encoding", Value::str("base64")),
        ("index", Value::int(at.index)),
        ("nextIndex", next),
    ])
}

/// `entryTooLarge(limit, actual)` through `invalidParams`.
fn too_large(limit: u64, actual: u64) -> Failure {
    Failure::invalid_params_with(
        format!("Feed entry exceeds the maximum read size of {limit} bytes"),
        "data_too_large",
        vec![
            ("limit", Value::int(limit)),
            ("actual", safe_number(actual)),
        ],
    )
}

/// A feed read's call that failed before any reply: its class's text, as
/// `readFeedPayload` passes a network error through; main's pool full is
/// `busy`.
fn failed_read(failed: Failed) -> Failure {
    match failed {
        Failed::Busy => Failure::busy(),
        class => Failure::internal(transport_text(class)),
    }
}

/// A whole call's: as a stream's, but a reply past its cap (the lookup's,
/// or a chunk's past its 4,201 bytes, where the reference's own text names
/// the payload's length, which main didn't read) is `Swarm node reply too
/// large` (deviation `reply-bounds`).
fn failed_whole(failed: Failed) -> Failure {
    match failed {
        Failed::TooLarge => crate::errors::reply_too_large().into(),
        class => failed_read(class),
    }
}
