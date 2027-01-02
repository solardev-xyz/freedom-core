//! Under the engine's identity gate. Only sealed bytes cross this boundary.
//! The grant is independent of an identity-only restore. Both roots rolled
//! back together, cloned profiles and a hostile local writer are out of scope.

use std::path::{Path, PathBuf};

use fc_evm::keccak256;
use fc_store::{
    Hooks, NoHooks,
    file::{Read, read_file},
    fsx::{self, Done},
};
use fc_vault::state::payments::MAX_ENVELOPE;
use fc_wallet_state::private_spends::Id;

use crate::gate::Held;

use super::{Error, Result};

const SLOT: [&str; 2] = ["private-test-v1.a", "private-test-v1.b"];
const SIZE: usize = 32 + 1 + 32;

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) struct Head {
    pub profile: Id,
    slot: u8,
    digest: Id,
}

impl Head {
    fn encode(&self) -> [u8; SIZE] {
        let mut bytes = [0; SIZE];
        bytes[..32].copy_from_slice(&self.profile);
        bytes[32] = self.slot;
        bytes[33..].copy_from_slice(&self.digest);
        bytes
    }

    fn decode(bytes: &[u8]) -> Result<Self> {
        let bytes: &[u8; SIZE] = bytes.try_into().map_err(|_| Error::Storage)?;
        if bytes[32] > 1 {
            return Err(Error::Storage);
        }
        Ok(Self {
            profile: bytes[..32].try_into().map_err(|_| Error::Storage)?,
            slot: bytes[32],
            digest: bytes[33..].try_into().map_err(|_| Error::Storage)?,
        })
    }
}

pub(super) struct Record {
    pub head: Head,
    pub sealed: Vec<u8>,
}

/// No worker can outlive the exclusive gate. The anchor name identifies the
/// gate, not a key. Bind the vault to a separate random enrollment instead.
pub(super) struct Store {
    gate: Held,
    head: PathBuf,
}

impl Store {
    pub fn at(gate: Held, root: &Path) -> Result<Self> {
        let root = root.canonicalize().map_err(|_| Error::Storage)?;
        if root.starts_with(&gate.identity_dir) {
            return Err(Error::Storage);
        }
        let name = gate
            .lock_path
            .file_stem()
            .and_then(|n| n.to_str())
            .ok_or(Error::Storage)?;
        let head = root.join(format!("private-test-v1-{name}.head"));
        Ok(Self { gate, head })
    }

    fn slot(&self, n: u8) -> PathBuf {
        self.gate.identity_dir.join(SLOT[usize::from(n)])
    }

    fn current(&self) -> Result<Option<Head>> {
        match read_file(&self.head, SIZE) {
            Read::Missing => Ok(None),
            Read::Bytes(bytes) => Head::decode(&bytes).map(Some),
            _ => Err(Error::Storage),
        }
    }

    /// Never pick the newest slot or fall back on damage. A visible head
    /// might follow a failed directory sync. Confirm durability on every open.
    pub fn read(&self) -> Result<Option<Record>> {
        let Some(head) = self.current()? else {
            for n in 0..=1 {
                if !matches!(read_file(&self.slot(n), 0), Read::Missing) {
                    return Err(Error::Storage);
                }
            }
            return Ok(None);
        };
        let slot = self.slot(head.slot);
        let Read::Bytes(sealed) = read_file(&slot, MAX_ENVELOPE) else {
            return Err(Error::Storage);
        };
        if keccak256(&sealed) != head.digest {
            return Err(Error::Storage);
        }
        for file in [&slot, &self.head] {
            fsx::sync_rename(file.parent().ok_or(Error::Storage)?, file)
                .map_err(|_| Error::Storage)?;
        }
        Ok(Some(Record { head, sealed }))
    }

    pub fn publish(self, candidate: Candidate, claim: impl FnOnce() -> bool) -> Result<Record> {
        self.publish_with(candidate, claim, &NoHooks, &NoHooks)
    }

    fn publish_with(
        self,
        candidate: Candidate,
        claim: impl FnOnce() -> bool,
        slot_hooks: &dyn Hooks,
        head_hooks: &dyn Hooks,
    ) -> Result<Record> {
        let Candidate {
            previous,
            profile,
            sealed,
        } = candidate;
        if self.read()?.as_ref().map(|r| r.head) != previous
            || previous.is_some_and(|h| h.profile != profile)
            || sealed.is_empty()
            || sealed.len() > MAX_ENVELOPE
        {
            return Err(Error::Storage);
        }
        let next = Head {
            profile,
            slot: previous.map_or(0, |h| 1 - h.slot),
            digest: keccak256(&sealed),
        };
        // Slot alone cannot authorize a dispatch. Interrupted initial enroll
        // can leave an orphan. Refuse even a new enrollment on such a root.
        write(&self.slot(next.slot), &sealed, || true, slot_hooks)?;
        write(
            &self.head,
            &next.encode(),
            || self.current().ok() == Some(previous) && claim(),
            head_hooks,
        )?;
        let durable = self.read()?.ok_or(Error::Storage)?;
        if durable.head != next || durable.sealed != sealed {
            return Err(Error::Storage);
        }
        Ok(durable)
    }
}

pub(super) struct Candidate {
    pub previous: Option<Head>,
    pub profile: Id,
    pub sealed: Vec<u8>,
}

fn write(path: &Path, bytes: &[u8], claim: impl FnOnce() -> bool, hooks: &dyn Hooks) -> Result<()> {
    let written = fsx::replace(
        path,
        bytes,
        |f| {
            if fsx::read_at_most(f, bytes.len() as u64)
                .ok()
                .flatten()
                .as_deref()
                == Some(bytes)
            {
                Ok(())
            } else {
                Err("private payment write failed".into())
            }
        },
        claim,
        hooks,
    );
    match written {
        Ok(Done::Durable) => Ok(()),
        Err(fsx::WriteError::Abandoned) => Err(Error::Abandoned),
        _ => Err(Error::Storage),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use fc_store::Step;
    use std::fs;

    struct Fail(Step);
    impl Hooks for Fail {
        fn fails(&self, step: Step) -> bool {
            step == self.0
        }
    }

    fn gate(dir: &Path) -> Held {
        crate::gate::acquire(&dir.join("identity"), &dir.join("locks"))
            .unwrap()
            .into()
    }

    fn next(previous: Option<Head>, byte: u8) -> Candidate {
        Candidate {
            previous,
            profile: [9; 32],
            sealed: vec![byte; 256],
        }
    }

    #[test]
    fn either_file_can_fail_at_each_step() {
        for at_head in [false, true] {
            for step in [Step::Write, Step::Fsync, Step::Rename, Step::Flush] {
                let root = tempfile::tempdir().unwrap();
                let store = || Store::at(gate(root.path()), root.path()).unwrap();
                let old = store().publish(next(None, 1), || true).unwrap();
                let failure = Fail(step);
                let (slot, head): (&dyn Hooks, &dyn Hooks) = if at_head {
                    (&NoHooks, &failure)
                } else {
                    (&failure, &NoHooks)
                };
                let result = store().publish_with(next(Some(old.head), 2), || true, slot, head);
                assert!(matches!(result, Err(Error::Storage)));
                let reopened = store().read().unwrap().unwrap();
                let committed = at_head && step == Step::Flush;
                assert_eq!(reopened.sealed, vec![if committed { 2 } else { 1 }; 256]);
                // A failed call hands off nothing, even when it took effect.
                assert!(store().publish(next(None, 3), || true).is_err());
            }
        }
    }

    #[test]
    fn never_guess_a_head_or_silently_replace_a_lost_profile() {
        let root = tempfile::tempdir().unwrap();
        let gate = gate(root.path());
        let store = || Store::at(gate.clone(), root.path()).unwrap();
        assert!(Store::at(gate.clone(), &gate.identity_dir).is_err());
        let first = store().publish(next(None, 1), || true).unwrap();
        let second = store().publish(next(Some(first.head), 2), || true).unwrap();
        assert!(store().publish(next(Some(first.head), 3), || true).is_err());
        let active = store().slot(second.head.slot);
        let head = store().head;
        let parked = root.path().join("parked");
        for file in [&active, &head] {
            fs::rename(file, &parked).unwrap();
            assert!(store().read().is_err());
            assert!(store().publish(next(None, 3), || true).is_err());
            fs::rename(&parked, file).unwrap();
        }
        let mut malformed = second.head.encode();
        malformed[32] = 2;
        fs::write(&head, malformed).unwrap();
        assert!(store().read().is_err());
        fs::write(&head, second.head.encode()).unwrap();
        fs::write(&active, first.sealed).unwrap();
        assert!(store().read().is_err());
    }

    #[test]
    fn a_denied_first_commit_cannot_be_mistaken_for_a_new_scope() {
        let root = tempfile::tempdir().unwrap();
        let store = || Store::at(gate(root.path()), root.path()).unwrap();
        assert!(matches!(
            store().publish(next(None, 1), || false),
            Err(Error::Abandoned)
        ));
        assert!(store().read().is_err());
        assert!(store().publish(next(None, 2), || true).is_err());
    }
}
