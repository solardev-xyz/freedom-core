//! The keys of an app's nodes in the secrets file (design 0020, "What the
//! core keeps"): `node-key.swarm` and `node-key.radicle`, 32 bytes each,
//! under the profile's `Unattended` key and bound to the vault they follow
//! from, as its credential is. They go when it does.

use fc_keystore::{Binding, EntryName, KeyStoreError, Policy};
use zeroize::Zeroizing;

use super::{Error, FINGERPRINT, Gate, Secrets};

/// What the names begin with.
pub const PREFIX: &str = "node-key.";

/// A node that runs in the app's process.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Node {
    Swarm,
    Radicle,
}

impl Node {
    pub const ALL: [Node; 2] = [Node::Swarm, Node::Radicle];

    pub fn name(self) -> &'static str {
        match self {
            Node::Swarm => "swarm",
            Node::Radicle => "radicle",
        }
    }
}

/// A node's key: a secp256k1 key for Swarm, an Ed25519 secret seed for
/// Radicle.
pub type Key = Zeroizing<[u8; 32]>;

/// A key for each of [`Node::ALL`], in its order.
pub type Keys = [Key; 2];

fn name(node: Node) -> Result<EntryName, Error> {
    EntryName::new(&format!("{PREFIX}{}", node.name())).ok_or(Error::Internal)
}

pub(super) fn names() -> Result<[EntryName; 2], Error> {
    Ok([name(Node::Swarm)?, name(Node::Radicle)?])
}

impl Secrets {
    /// `node`'s key, as it is kept for the vault with digest `vault`. `None`:
    /// none is, or it can't be opened any more, and the next unlock sees to
    /// it.
    ///
    /// No lock is taken, for a job can hold each while the system asks the
    /// user for a face, and a node doesn't wait for that. The file is always
    /// one whole version, and this key asks for nobody. Whether `vault` is
    /// still there afterwards is the caller's to see.
    pub fn node_key(&self, node: Node, vault: &str) -> Result<Option<Key>, Error> {
        let name = name(node)?;
        let file = super::read(&self.path())?;
        let Some(binding) = file
            .binding(&name)
            .filter(|binding| binding.get(FINGERPRINT) == Some(vault))
        else {
            return Ok(None);
        };
        let Some(sealed) = file.key(Policy::Unattended) else {
            return Ok(None);
        };
        if let Some(gone) = self.gone_error() {
            return Err(gone);
        }
        let key = match self.store.open(&sealed, None) {
            Ok(key) => key,
            Err(KeyStoreError::NotFound | KeyStoreError::Invalidated) => return Ok(None),
            Err(error) => return Err(Error::KeyStore(error)),
        };
        Ok(file
            .open(&name, binding, &key)
            .ok()
            .and_then(|secret| secret.expose().try_into().ok())
            .map(Zeroizing::new))
    }

    /// Keeps `keys` for the vault with digest `vault`, which a job has open:
    /// both written, in one write, unless both are kept already. They have
    /// been read back once this is `Ok`. Whether they are on the disk to
    /// stay is the caller's to see to.
    pub fn keep_node_keys(&self, vault: &str, keys: &Keys) -> Result<(), Error> {
        let kept = || -> Result<bool, Error> {
            for (node, key) in Node::ALL.into_iter().zip(keys) {
                if self.node_key(node, vault)?.as_ref() != Some(key) {
                    return Ok(false);
                }
            }
            Ok(true)
        };
        if kept()? {
            return Ok(());
        }
        let binding = Binding::new([(FINGERPRINT, vault)]).ok_or(Error::Internal)?;
        let names = names()?;
        let ((), _) = self.change_entries(
            "node-keys",
            &Gate {
                abandoned: &|| false,
                claim: &|| true,
            },
            Some(PREFIX),
            |_| {
                let put = names.iter().zip(keys).map(|(name, key)| {
                    let secret = Zeroizing::new(key.to_vec());
                    (name.clone(), binding.clone(), secret)
                });
                let put = put.collect();
                Ok((
                    super::Change {
                        put,
                        remove: Vec::new(),
                    },
                    (),
                ))
            },
        )?;
        match kept()? {
            true => Ok(()),
            false => Err(Error::EntryRefused),
        }
    }
}
