//! The nodes that run in an app's own process, and the keys they start with
//! (design 0020).
//!
//! - **Both start with the app,** before anyone has opened the wallet. So
//!   the wallet's two node keys are kept where nobody is asked for them
//!   ([`crate::secrets::nodes`]), and handed over in Rust: no method answers
//!   one ([`AppNodes::start`]).
//! - **A job of the vault's that has the phrase in hand sees to them**
//!   ([`AppNodes::keep`]), after its own work. What fails there is logged,
//!   and the next one tries again.
//! - **`identity.json` in Ant's folder** is the node's own identity, which
//!   nothing here touches, unless it is the one that an app before this core
//!   wrote from the phrase. That one goes ([`AppNodes::forget_file`]).

use std::path::PathBuf;
use std::sync::{Arc, Mutex, PoisonError};

use fc_keys::freedom::FreedomKeys;
use fc_store::fsx::{self, Done};
use serde::Deserialize;
use zeroize::Zeroizing;

use crate::secrets::nodes::{Key, Node};
use crate::secrets::{self, Secrets};
use crate::vault::OpError;

/// The identity Ant makes for itself, and an old app overwrote.
const IDENTITY_FILE: &str = "identity.json";
/// Three hex strings.
const MAX_IDENTITY_BYTES: u64 = 16 * 1024;
/// How often a start looks again where the vault changed while it did.
const LOOKS: usize = 5;

/// What a node starts with.
pub enum Start {
    Wallet(Key),
    Own,
    AfterUnlock,
}

/// Where an engine leaves its [`AppNodes`] for the app, from `core.hello` to
/// its end.
#[derive(Default)]
pub struct Slot(Mutex<State>);

#[derive(Default)]
enum State {
    #[default]
    Before,
    Running(Arc<AppNodes>),
    Ended,
}

/// Why there are none.
pub enum NoNodes {
    Before,
    Ended,
}

impl std::fmt::Debug for Slot {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Slot")
    }
}

impl Slot {
    pub fn get(&self) -> Result<Arc<AppNodes>, NoNodes> {
        match &*self.0.lock().unwrap_or_else(PoisonError::into_inner) {
            State::Before => Err(NoNodes::Before),
            State::Running(nodes) => Ok(Arc::clone(nodes)),
            State::Ended => Err(NoNodes::Ended),
        }
    }

    pub fn open(&self, nodes: Arc<AppNodes>) {
        self.set(State::Running(nodes));
    }

    pub fn end(&self) {
        self.set(State::Ended);
    }

    fn set(&self, state: State) {
        *self.0.lock().unwrap_or_else(PoisonError::into_inner) = state;
    }
}

pub struct AppNodes {
    /// The vault's directory.
    dir: PathBuf,
    /// Ant's.
    swarm: PathBuf,
    secrets: Arc<Secrets>,
}

impl AppNodes {
    pub fn new(dir: PathBuf, swarm: PathBuf, secrets: Arc<Secrets>) -> Arc<AppNodes> {
        Arc::new(AppNodes {
            dir,
            swarm,
            secrets,
        })
    }

    /// What `node` starts with now. No lock is taken ([`Secrets::node_key`]),
    /// so the vault is looked at again afterwards: a key is only ever that of
    /// the wallet that is there.
    pub fn start(&self, node: Node) -> Result<Start, OpError> {
        for _ in 0..LOOKS {
            let Some(vault) = crate::vault::vault_digest(&self.dir)? else {
                return Ok(Start::Own);
            };
            let key = self
                .secrets
                .node_key(node, &vault)
                .map_err(OpError::Secrets)?;
            if crate::vault::vault_digest(&self.dir)?.as_ref() == Some(&vault) {
                return Ok(key.map_or(Start::AfterUnlock, Start::Wallet));
            }
        }
        Err(OpError::Storage("changing"))
    }

    /// `nodes.identities`: what each node should be.
    pub fn identities(&self) -> Result<serde_json::Value, OpError> {
        let mut answer = serde_json::Map::new();
        for node in Node::ALL {
            let identity = match self.start(node)? {
                Start::Own => serde_json::json!({ "from": "own" }),
                Start::AfterUnlock => serde_json::json!({ "from": "after_unlock" }),
                Start::Wallet(key) => match node {
                    Node::Swarm => {
                        let address = fc_keys::address_of_secret(&key)
                            .map_err(|_| OpError::Secrets(secrets::Error::EntryRefused))?;
                        serde_json::json!({ "from": "wallet", "address": address.to_string() })
                    }
                    Node::Radicle => {
                        let did =
                            fc_keys::multiformats::did_key(&fc_keys::public_key_of_secret(&key));
                        serde_json::json!({ "from": "wallet", "did": did })
                    }
                },
            };
            answer.insert(node.name().to_owned(), identity);
        }
        Ok(serde_json::Value::Object(answer))
    }

    /// Sees to it that the wallet's node keys are kept for `vault`, which a
    /// job has open, and then takes the old app's file off.
    pub fn keep(&self, vault: &str, keys: &FreedomKeys) {
        let kept = [
            keys.bee_wallet.to_secret_bytes(),
            keys.radicle.to_secret_bytes(),
        ];
        if let Err(error) = self.secrets.keep_node_keys(vault, &kept) {
            crate::log::warn(
                "could not keep the nodes' keys; the next unlock tries again",
                serde_json::json!({ "error": format!("{error:?}") }),
            );
            return;
        }
        // It is the other place that has the key. So the entries are on the
        // disk first, whoever wrote them.
        let gone = fsx::sync_dir(&self.dir)
            .map_err(|e| OpError::Storage(secrets::io_kind(&e)))
            .and_then(|()| self.forget_file(Some(&keys.bee_wallet.address().to_string())));
        if gone.is_err() {
            crate::log::warn(
                "could not remove the old app's identity file; the next unlock tries again",
                serde_json::json!({}),
            );
        }
    }

    /// Removes `identity.json` if an app before this core wrote it for the
    /// wallet whose node has `address`, or for any where none is given.
    /// `Ok`: it is not there, or it is somebody else's.
    pub fn forget_file(&self, address: Option<&str>) -> Result<(), OpError> {
        let path = self.swarm.join(IDENTITY_FILE);
        let storage = |e: &std::io::Error| OpError::Storage(secrets::io_kind(e));
        let file = match fsx::open_regular(&path, false) {
            Ok(fsx::Regular::File(file)) => file,
            Ok(fsx::Regular::Missing) => return self.flush(),
            Ok(fsx::Regular::Other) => return Ok(()),
            Err(e) => return Err(storage(&e)),
        };
        let written = match fsx::read_secret_at_most(&file, MAX_IDENTITY_BYTES) {
            Ok(Some(bytes)) => written_for(&bytes),
            Ok(None) => None,
            Err(e) => return Err(storage(&e)),
        };
        if written.is_none() || address.is_some_and(|ours| written.as_deref() != Some(ours)) {
            return Ok(());
        }
        crate::testhooks::secrets_step("before-node-file");
        let removed = fsx::remove(&path, || true);
        crate::testhooks::secrets_step("after-node-file");
        match removed {
            Ok(Some(Done::Durable)) => Ok(()),
            Ok(_) => Err(OpError::Storage("not_durable")),
            Err(e) => Err(storage(&e)),
        }
    }

    /// A removal before, whose flush failed, is on the disk.
    fn flush(&self) -> Result<(), OpError> {
        match fsx::sync_dir(&self.swarm) {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => {
                Err(OpError::Storage(secrets::io_kind(&e)))
            }
            _ => Ok(()),
        }
    }
}

/// Ant's `identity.json`, as far as an old app wrote it.
#[derive(Deserialize)]
struct IdentityFile<'a> {
    signing_key: &'a str,
    overlay_nonce: &'a str,
    #[serde(borrow, default)]
    libp2p_keypair: Option<&'a str>,
}

/// The address of the key in an `identity.json`, if it has the form an old
/// app gave it, always from a phrase: a nonce of zeros, and no key for the
/// network. For an identity of its own Ant writes a random nonce and that
/// key.
fn written_for(bytes: &[u8]) -> Option<String> {
    let file: IdentityFile<'_> = serde_json::from_slice(bytes).ok()?;
    let zeros = file.overlay_nonce.len() == 64 && file.overlay_nonce.bytes().all(|b| b == b'0');
    if !zeros || file.libp2p_keypair.is_some() {
        return None;
    }
    let key = secret_of(file.signing_key)?;
    let address = fc_keys::address_of_secret(&key).ok()?;
    Some(address.to_string())
}

fn secret_of(hex: &str) -> Option<Zeroizing<[u8; 32]>> {
    let digit = |c: u8| {
        char::from(c)
            .to_digit(16)
            .and_then(|d| u8::try_from(d).ok())
    };
    let mut key = Zeroizing::new([0; 32]);
    let (pairs, rest) = hex.as_bytes().as_chunks::<2>();
    if pairs.len() != key.len() || !rest.is_empty() {
        return None;
    }
    for (byte, [high, low]) in key.iter_mut().zip(pairs) {
        *byte = digit(*high)? << 4 | digit(*low)?;
    }
    Some(key)
}
