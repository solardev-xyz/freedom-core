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
//! - **The Radicle key that such an app kept** (design 0021) is an identity
//!   others know. The node goes on with it, until the core keeps the same one
//!   for the wallet, or the user leaves it ([`AppNodes::use_wallet`]).

use std::path::PathBuf;
use std::sync::{Arc, Mutex, PoisonError};

use fc_keys::freedom::FreedomKeys;
use fc_keystore::{KeyStoreError, OldItem, Place};
use fc_store::fsx::{self, Done};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::old_app;
use crate::old_wallet::OldApp;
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
    /// Radicle's of the app before this core, and the wallet's, where the
    /// core keeps one, which is another.
    Old {
        key: Key,
        wallets: Option<Key>,
    },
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
    old_app: Arc<OldApp>,
}

impl AppNodes {
    pub fn new(
        dir: PathBuf,
        swarm: PathBuf,
        secrets: Arc<Secrets>,
        old_app: Arc<OldApp>,
    ) -> Arc<AppNodes> {
        Arc::new(AppNodes {
            dir,
            swarm,
            secrets,
            old_app,
        })
    }

    /// What `node` starts with now. No lock is taken ([`Secrets::node_key`]),
    /// so the vault is looked at again afterwards: a key is only ever that of
    /// the wallet that is there.
    pub fn start(&self, node: Node) -> Result<Start, OpError> {
        // Looked at last, for reading the wallet's may take its time, and it
        // goes before its vault does.
        let old = || match node {
            Node::Swarm => Ok(None),
            Node::Radicle => self.old_radicle(),
        };
        for _ in 0..LOOKS {
            let Some(vault) = crate::vault::vault_digest(&self.dir)? else {
                // Ant's own is the deleted wallet's until that is taken off.
                return match node {
                    Node::Swarm if self.leaving()?.is_some() => Err(OpError::Storage("leaving")),
                    _ => Ok(old()?.map_or(Start::Own, |key| Start::Old { key, wallets: None })),
                };
            };
            let key = self
                .secrets
                .node_key(node, &vault)
                .map_err(OpError::Secrets)?;
            let old = old()?;
            if crate::vault::vault_digest(&self.dir)?.as_ref() == Some(&vault) {
                return Ok(match (old, key) {
                    (Some(key), wallets) if wallets.as_ref() != Some(&key) => {
                        Start::Old { key, wallets }
                    }
                    (_, Some(key)) => Start::Wallet(key),
                    (_, None) => Start::AfterUnlock,
                });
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
                    Node::Radicle => serde_json::json!({ "from": "wallet", "did": did(&key) }),
                },
                Start::Old { key, wallets } => {
                    let mut identity = serde_json::json!({ "from": "old_app", "did": did(&key) });
                    if let Some(key) = wallets {
                        identity["wallet"] = did(&key).into();
                    }
                    identity
                }
            };
            answer.insert(node.name().to_owned(), identity);
        }
        Ok(serde_json::Value::Object(answer))
    }

    /// Sees to it that the wallet's node keys are kept for `vault`, which a
    /// job has open, and then takes the old app's file off.
    pub fn keep(&self, vault: &str, keys: &FreedomKeys) {
        let kept = node_keys(keys);
        if let Err(error) = self.secrets.keep_node_keys(vault, &kept) {
            crate::log::warn(
                "could not keep the nodes' keys; the next unlock tries again",
                serde_json::json!({ "error": format!("{error:?}") }),
            );
            return;
        }
        // They are the other places that have the keys. So the entries are on
        // the disk first, whoever wrote them.
        let [_, radicle] = &kept;
        let gone = fsx::sync_dir(&self.dir)
            .map_err(|e| storage(&e))
            .and_then(|()| {
                let file = match address(&keys.bee_wallet.address().to_string()) {
                    Some(ours) => self.forget_file(&ours),
                    None => Err(OpError::Internal),
                };
                let radicle = self.old_item().and_then(|old| {
                    let old = old.as_ref().map(|old| old.as_slice());
                    self.forget_radicle(old, radicle)
                });
                radicle.and(file)
            });
        if gone.is_err() {
            crate::log::warn(
                "could not remove the old app's keys of the nodes; the next unlock tries again",
                serde_json::json!({}),
            );
        }
    }

    /// The Radicle key the old app kept, unless the user has left it.
    fn old_radicle(&self) -> Result<Option<Key>, OpError> {
        // The old app, too, took another length for none.
        let Some(key) = self
            .old_item()?
            .and_then(|bytes| bytes.as_slice().try_into().ok())
            .map(Zeroizing::new)
        else {
            return Ok(None);
        };
        Ok((!old_app::radicle_left(&self.dir)?).then_some(key))
    }

    fn old_item(&self) -> Result<Option<Zeroizing<Vec<u8>>>, OpError> {
        match self.old_app.get(OldItem::RadicleKey, Place::Device) {
            Ok(bytes) => Ok(Some(bytes)),
            Err(KeyStoreError::NotFound) => Ok(None),
            Err(error) => Err(OpError::Secrets(secrets::Error::KeyStore(error))),
        }
    }

    /// Removes the item, which holds `old`, if it is `ours`, which the core
    /// keeps by now.
    fn forget_radicle(&self, old: Option<&[u8]>, ours: &Key) -> Result<(), OpError> {
        if old != Some(ours.as_slice()) {
            return Ok(());
        }
        self.old_app
            .remove(OldItem::RadicleKey, Place::Device)
            .map_err(|error| OpError::Secrets(secrets::Error::KeyStore(error)))
    }

    /// Before the vault with digest `vault` is deleted: takes the Radicle key
    /// off that the old app kept for it, or the node would go on as the
    /// deleted wallet's. The core keeps the same one first, so a deletion
    /// that fails has cost nothing. `keys`: the wallet's, where the job has
    /// them. Otherwise it goes by the one that is kept, and where none is, the
    /// item stays, for nothing says whose it is.
    pub fn leaves_radicle(&self, vault: &str, keys: Option<&FreedomKeys>) -> Result<(), OpError> {
        let Some(old) = self.old_item()? else {
            return Ok(());
        };
        if let Some(kept) = keys.map(node_keys) {
            let [_, ours] = &kept;
            if ours.as_slice() != old.as_slice() {
                return Ok(());
            }
            self.secrets
                .keep_node_keys(vault, &kept)
                .map_err(OpError::Secrets)?;
            fsx::sync_dir(&self.dir).map_err(|e| storage(&e))?;
            return self.forget_radicle(Some(&old), ours);
        }
        match self
            .secrets
            .node_key(Node::Radicle, vault)
            .map_err(OpError::Secrets)?
        {
            Some(ours) => self.forget_radicle(Some(&old), &ours),
            None => Ok(()),
        }
    }

    /// `nodes.use_wallet`: the user leaves the old app's Radicle identity for
    /// the wallet's. The item stays, for whoever wants it back.
    pub fn use_wallet(
        &self,
        may: impl FnOnce() -> Result<(), OpError>,
    ) -> Result<serde_json::Value, OpError> {
        if crate::vault::vault_digest(&self.dir)?.is_none() {
            return Err(OpError::NoVault);
        }
        if self.old_radicle()?.is_some() {
            may()?;
            old_app::leave_radicle(&self.dir)?;
        }
        self.identities()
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
    /// The one who deletes calls [`AppNodes::settle`] before, for a note that
    /// is still there would go into effect with this vault's end, and
    /// afterwards. So does each start, and whoever makes a wallet.
    pub fn leaves(&self, vault: &str, ours: &Address) -> Result<(), OpError> {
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
            let digit = |byte: u8| matches!(byte, b'0'..=b'9' | b'a'..=b'f');
            let is_digest = leaving.vault.len() == 64 && leaving.vault.bytes().all(digit);
            is_digest.then_some((leaving.vault, address(&leaving.address)?))
        });
        if note.is_none() {
            // It is written whole, so something else has been at it. Nothing
            // says whose the file is then, and it stays.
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

/// The keys of [`Node::ALL`].
fn node_keys(keys: &FreedomKeys) -> crate::secrets::nodes::Keys {
    [
        keys.bee_wallet.to_secret_bytes(),
        keys.radicle.to_secret_bytes(),
    ]
}

/// The identity of the Radicle node with secret seed `key`.
fn did(key: &Key) -> String {
    fc_keys::multiformats::did_key(&fc_keys::public_key_of_secret(key))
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
