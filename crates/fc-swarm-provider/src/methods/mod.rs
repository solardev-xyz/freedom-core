//! The method machines, by group (design 0015, "The methods"): Access
//! (`requestAccess`, `getCapabilities`), the Reads (`readChunk`,
//! `readData`, `readSingleOwnerChunk`, `readFeedEntry`, `listFeeds`), the
//! feed index lookup the feed writes use, the Publish group
//! (`publishData`, `publishFiles`, `publishChunk`,
//! `publishSingleOwnerChunk`, `getUploadStatus`), the
//! feed and SOC writes (`createFeed`, `updateFeed`, `writeFeedEntry`,
//! `writeSingleOwnerChunk`, `getSigningIdentity`), the site's encryption
//! key (`getEncryptionKey`, `deriveSharedSecrets`) and Messaging
//! (`getMessagingIdentity`, `sendPss`, `sendGsoc`, `subscribe`), the
//! storage extension's reads (`getStorageOwner`, `getStorageStatus`); and main's
//! own node methods, the shell parents ([`crate::machine::shell`]):
//! `swarm.publish`, `swarm.feed`, `swarm.stamps` and `swarm.upload_status`.

use fc_json::JsString;

use crate::errors::{self, ChunkRead};
use crate::machine::node::{Failed, transport_text};
use crate::machine::{Cx, Event, Failure, Live, Outcome, World};
use crate::value::Value;

pub mod access;
pub mod add_batch;
mod body;
pub mod chunk_reads;
pub mod create_feed;
pub mod encryption;
pub mod feed_index;
pub mod feed_read;
pub mod feed_write;
pub mod messaging;
pub mod open_act;
pub mod publish;
pub mod read_data;
pub(crate) mod shell_feed;
pub mod shell_publish;
pub(crate) mod shell_stamps;
pub(crate) mod shell_status;
pub mod signing;
pub mod soc_publish;
pub mod soc_write;
pub mod storage;
pub mod upload_status;
pub(crate) mod writes;

/// The params check (`swarm.describe`'s `check: "params"`, design 0015's
/// amendment "A request's params before its prompt"): for each method main
/// asks the user about, the refusal its own request would give for its
/// params, as the params (and for `swarm_signIn` the page's origin and the
/// clock, `now` in milliseconds) decide it once every check of the state
/// before it has passed: the connection, the grants, the vault, the node.
/// Each comes from the very function its machine's start calls, so the two
/// can't differ. It reads no store, asks nothing and makes nothing. A
/// method that takes no params, and one main never asks about (the public
/// reads, `swarm_unsubscribe`), has nothing to check: `Ok`.
pub(crate) fn check(
    origin: &JsString,
    now: u64,
    method: &str,
    params: &Value,
) -> Result<(), Outcome> {
    match method {
        "swarm_publishData" | "swarm_publishFiles" | "swarm_publishChunk" => {
            publish::check_params(method, params)
        }
        "swarm_getUploadStatus" => upload_status::check_params(params).map(drop),
        "swarm_createFeed" => create_feed::check_params(params).map(drop),
        "swarm_updateFeed" => feed_write::update_params(params).map(drop),
        "swarm_writeFeedEntry" => feed_write::check_entry(params),
        "swarm_writeSingleOwnerChunk" => soc_write::check_params(params).map(drop),
        "swarm_publishSingleOwnerChunk" => soc_publish::check_params(params),
        "swarm_deriveSharedSecrets" => encryption::check_params(params),
        "swarm_sendPss" => messaging::pss_params(params).map(drop),
        "swarm_sendGsoc" => messaging::gsoc_params(params).map(drop),
        "swarm_subscribe" => messaging::check_subscribe(params),
        "swarm_openAct" => open_act::check_params(params),
        "swarm_addBatch" => add_batch::add_params(params)
            .map(drop)
            .map_err(Outcome::from),
        "swarm_signIn" => storage::check_sign_in(params, origin, now),
        _ => Ok(()),
    }
}

/// `getPermission(origin)`, which every method but Access and the Reads
/// needs first: `notConnected()`.
pub(crate) fn permitted<W: World>(cx: &Cx<'_, W>) -> Result<(), Outcome> {
    if cx.connected() {
        Ok(())
    } else {
        Err(Failure::not_connected().into())
    }
}

/// The live facts from their ask's answer ([`crate::machine::Need::Live`]);
/// no other answer reaches a machine waiting for them, since the framework
/// reads answers strictly.
pub(crate) fn live_of(event: &Event) -> Option<Live> {
    match event {
        Event::Live(live) => Some(*live),
        _ => None,
    }
}

/// page-swarm.js's `NO_ADDRESS`: the document no longer holds its key.
pub(crate) fn no_address() -> Failure {
    Failure {
        code: crate::machine::page::UNAUTHORIZED,
        message: JsString::from("This page has no address to connect from yet"),
        data: Some(Value::object([("reason", Value::str("no_address"))])),
    }
}

/// `LIMITS` (swarm-provider-ipc.js), as `getCapabilities` reports them.
pub mod limits {
    pub const MAX_DATA_BYTES: u64 = 10 * 1024 * 1024;
    pub const MAX_FILES_BYTES: u64 = 50 * 1024 * 1024;
    pub const MAX_FILE_COUNT: u64 = 100;
    pub const MAX_PATH_BYTES: u64 = 100;
    pub const MAX_CHUNK_PAYLOAD_BYTES: u64 = 4096;
    /// messaging-service.js's `MAX_MESSAGE_BYTES`.
    pub const MAX_MESSAGE_BYTES: u64 = 4000;
    /// messaging-service.js's `MAX_TARGET_DEPTH`.
    pub const MAX_TARGET_DEPTH: u64 = 3;
    pub const MAX_SUBSCRIPTIONS: u64 = 32;
    /// shared-secrets-request.js's `MAX_SHARED_SECRET_KEYS`.
    pub const MAX_SHARED_SECRET_KEYS: u64 = 256;
    /// storage-service.js's `MAX_STORAGE_BATCHES_PER_ORIGIN` (#1416).
    pub const MAX_STORAGE_BATCHES_PER_ORIGIN: u64 = super::storage::MAX_STORAGE_BATCHES_PER_ORIGIN;
}

impl From<Failure> for Outcome {
    fn from(failure: Failure) -> Self {
        Outcome::Error(failure)
    }
}

/// The page's error for a read's chunk download that failed before any
/// reply, through `mapChunkReadError`: a transport failure is -32603 with
/// its class's text; main's pool full is `busy`. A chunk reply past its
/// 4,201 bytes can't be the chunk asked for, so it reads as bytes that
/// don't validate, as the reference reads an oversized download
/// (`unmarshal*` refuses a payload past 4,096 bytes).
pub(crate) fn chunk_failed(failed: Failed, read: ChunkRead) -> Failure {
    match failed {
        Failed::Busy => Failure::busy(),
        Failed::TooLarge => mismatch(read),
        class => Failure::internal(transport_text(class)),
    }
}

/// `chunk_type_mismatch` through `mapChunkReadError`.
pub(crate) fn mismatch(read: ChunkRead) -> Failure {
    errors::map_chunk_read_error(&errors::chunk_type_mismatch(read)).into()
}

/// A node's error answer to a read's chunk download, through
/// `isChunkNotFoundError` and `mapChunkReadError`.
pub(crate) fn chunk_error(
    read: ChunkRead,
    reference: &str,
    reply: &crate::machine::Reply,
) -> Failure {
    match reply.error(errors::Site::BeeJs) {
        Ok(err) => {
            errors::map_chunk_read_error(&errors::chunk_read_error(read, reference, &err)).into()
        }
        Err(class) => chunk_failed(class, read),
    }
}
