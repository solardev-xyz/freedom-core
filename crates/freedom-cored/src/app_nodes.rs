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
//!   wrote from the phrase. That one goes with the first job that has the
//!   phrase ([`AppNodes::keep`]), or once its vault has
//!   ([`AppNodes::leaves`], [`AppNodes::settle`]).

use std::path::PathBuf;
use std::sync::{Arc, Mutex, PoisonError};

use fc_keys::freedom::FreedomKeys;
use fc_store::fsx::{self, Done};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::secrets::nodes::{Key, Node};
use crate::secrets::{self, Secrets};
use crate::vault::OpError;

/// The identity Ant makes for itself, and an old app overwrote.
const IDENTITY_FILE: &str = "identity.json";
/// Three hex strings.
const MAX_IDENTITY_BYTES: u64 = 16 * 1024;
/// In the vault's directory while a deletion isn't over: whose
/// `identity.json` goes with which vault.
const LEAVING_FILE: &str = "leaving-node.json";
/// A digest and an address.
const MAX_LEAVING_BYTES: u64 = 1024;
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
                // Ant's own is the deleted wallet's until that is taken off.
                return match node {
                    Node::Swarm if self.leaving()?.is_some() => Err(OpError::Storage("leaving")),
                    _ => Ok(Start::Own),
                };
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
            .map_err(|e| storage(&e))
            .and_then(|()| match address(&keys.bee_wallet.address().to_string()) {
                Some(ours) => self.forget_file(&ours),
                None => Err(OpError::Internal),
            });
        if gone.is_err() {
            crate::log::warn(
                "could not remove the old app's identity file; the next unlock tries again",
                serde_json::json!({}),
            );
        }
    }

    /// The address of the node of the vault with digest `vault`, by the key
    /// kept for it. `None`: there is none, or nothing opens it any more.
    pub fn address_kept(&self, vault: &str) -> Result<Option<Address>, OpError> {
        let key = self
            .secrets
            .node_key(Node::Swarm, vault)
            .map_err(OpError::Secrets)?;
        Ok(key.and_then(|key| address_of(&key)))
    }

    /// Whose the `identity.json` is that an app before this core wrote, if
    /// there is one.
    pub fn old_identity(&self) -> Result<Option<Address>, OpError> {
        let file = match fsx::open_regular(&self.swarm.join(IDENTITY_FILE), false) {
            Ok(fsx::Regular::File(file)) => file,
            Ok(fsx::Regular::Missing | fsx::Regular::Other) => return Ok(None),
            Err(e) => return Err(storage(&e)),
        };
        match fsx::read_secret_at_most(&file, MAX_IDENTITY_BYTES) {
            Ok(Some(bytes)) => Ok(written_for(&bytes)),
            Ok(None) => Ok(None),
            Err(e) => Err(storage(&e)),
        }
    }

    /// Removes that file if it is the one of the node with address `ours`.
    /// `Ok`: it is gone to stay, or somebody else's.
    fn forget_file(&self, ours: &Address) -> Result<(), OpError> {
        match self.old_identity()? {
            None => return self.flush(),
            Some(there) if there != *ours => return Ok(()),
            Some(_) => {}
        }
        crate::testhooks::secrets_step("before-node-file");
        let removed = fsx::remove(&self.swarm.join(IDENTITY_FILE), || true);
        crate::testhooks::secrets_step("after-node-file");
        match removed {
            Ok(Some(Done::Durable)) => Ok(()),
            Ok(_) => Err(OpError::Storage("not_durable")),
            Err(e) => Err(storage(&e)),
        }
    }

    /// Before the vault with digest `vault` is deleted, whose node has the
    /// address `ours`: notes that the old app's file for that node goes with
    /// it. Nothing is removed yet, so a deletion that fails has cost nothing.
    ///
    /// The one who deletes calls [`AppNodes::settle`] afterwards, and so does
    /// each start.
    pub fn leaves(&self, vault: &str, ours: &Address) -> Result<(), OpError> {
        self.settle()?;
        match self.old_identity()? {
            None => return self.flush(),
            Some(there) if there != *ours => return Ok(()),
            Some(_) => {}
        }
        let leaving = Leaving {
            vault: vault.to_owned(),
            address: fc_evm::checksum_address(ours),
        };
        let text = serde_json::to_vec(&leaving).map_err(|_| OpError::Internal)?;
        crate::testhooks::secrets_step("before-node-note");
        let written = fsx::replace(
            &self.dir.join(LEAVING_FILE),
            &text,
            |staged| match fsx::read_at_most(staged, MAX_LEAVING_BYTES) {
                Ok(Some(back)) if back == text => Ok(()),
                _ => Err("the staged note doesn't read back".into()),
            },
            || true,
            &crate::testhooks::GrantWrite("leaving_node"),
        );
        crate::testhooks::secrets_step("after-node-note");
        match written {
            Ok(Done::Durable) => Ok(()),
            Ok(Done::NotDurable) => Err(OpError::Storage("not_durable")),
            Err(fsx::WriteError::Io(e)) => Err(storage(&e)),
            Err(_) => Err(OpError::Storage("other")),
        }
    }

    /// Does what a deletion has noted, once its vault is gone, or drops the
    /// note where the vault is there after all.
    pub fn settle(&self) -> Result<(), OpError> {
        let Some((vault, ours)) = self.leaving()? else {
            return Ok(());
        };
        if crate::vault::vault_digest(&self.dir)? != Some(vault) {
            self.forget_file(&ours)?;
        }
        // One that comes back after a power cut is settled again.
        fsx::remove(&self.dir.join(LEAVING_FILE), || true)
            .map(|_| ())
            .map_err(|e| storage(&e))
    }

    /// [`AppNodes::settle`] where nobody waits for it: what fails is logged.
    pub fn try_settle(&self) -> bool {
        let settled = self.settle();
        if settled.is_err() {
            crate::log::warn(
                "could not remove the identity file of a deleted wallet's node; the next start tries again",
                serde_json::json!({}),
            );
        }
        settled.is_ok()
    }

    /// The note: a vault's digest and its node's address.
    fn leaving(&self) -> Result<Option<(String, Address)>, OpError> {
        let read = match fsx::open_regular(&self.dir.join(LEAVING_FILE), false) {
            Ok(fsx::Regular::Missing) => return Ok(None),
            Ok(fsx::Regular::File(file)) => fsx::read_at_most(&file, MAX_LEAVING_BYTES),
            Ok(fsx::Regular::Other) => Ok(None),
            Err(e) => Err(e),
        };
        let note = read.map_err(|e| storage(&e))?.and_then(|bytes| {
            let leaving: Leaving = serde_json::from_slice(&bytes).ok()?;
            Some((leaving.vault, address(&leaving.address)?))
        });
        if note.is_none() {
            // It is written whole, so something else has been at it.
            crate::log::error(
                "the note of a deletion doesn't read, and is left as it is",
                serde_json::json!({}),
            );
        }
        Ok(note)
    }

    /// A removal before, whose flush failed, is on the disk.
    fn flush(&self) -> Result<(), OpError> {
        match fsx::sync_dir(&self.swarm) {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(storage(&e)),
            _ => Ok(()),
        }
    }
}

/// The address of a Swarm node.
pub type Address = [u8; 20];

/// `text` as an address, if it is one.
pub fn address(text: &str) -> Option<Address> {
    fc_evm::parse_address(text).ok()
}

fn address_of(key: &[u8; 32]) -> Option<Address> {
    address(&fc_keys::address_of_secret(key).ok()?.to_string())
}

fn storage(error: &std::io::Error) -> OpError {
    OpError::Storage(secrets::io_kind(error))
}

/// `leaving-node.json`.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Leaving {
    vault: String,
    address: String,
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
fn written_for(bytes: &[u8]) -> Option<Address> {
    let file: IdentityFile<'_> = serde_json::from_slice(bytes).ok()?;
    let zeros = file.overlay_nonce.len() == 64 && file.overlay_nonce.bytes().all(|b| b == b'0');
    if !zeros || file.libp2p_keypair.is_some() {
        return None;
    }
    address_of(&*secret_of(file.signing_key)?)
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
