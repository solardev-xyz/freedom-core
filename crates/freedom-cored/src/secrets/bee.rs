//! Bee's keystore password in the secrets file (design 0013, 5.4c; PRF-7g).
//!
//! - **The entry** is `bee-keystore-password`, the password itself, under
//!   the profile's `Unattended` key, bound to `{ "keystore_sha256": <64
//!   hex> }`, the SHA-256 of `keys/swarm.key`'s bytes, or to
//!   [`NO_KEYSTORE`] for a node with no keystore yet ("Keystore-less
//!   starts").
//! - **Two names:** an identity write stages the next password as
//!   `bee-keystore-password.next`, bound to the keystore it is about to
//!   install, before the node journal commits ([`Secrets::bee_stage`]); one
//!   write after the commit leaves only `bee-keystore-password`
//!   ([`StagedBee::committed`]), and a failure before it takes `.next` off
//!   again ([`StagedBee::rolled_back`]). The entry for a keystore is
//!   whichever of the two names is bound to its digest.
//! - **Settling the names:** a crash leaves at most one name bound to a
//!   keystore that isn't on disk. The next Bee request that reads
//!   `swarm.key` keeps the name bound to it, as `bee-keystore-password`, and
//!   takes the other off, in one write; when neither is bound to it, nothing
//!   is removed. A Bee root that is missing removes nothing
//!   ([`Keystore::NoRoot`]), and one the core can't read never gets here.
//! - **Adoption** (PRF-7h): #946's password, checked against the keystore
//!   on disk by the caller, written as `bee-keystore-password` bound to it,
//!   with `.next` taken off in the same write ([`Secrets::bee_adopt`]).
//! - **Every call holds the Bee lock** (the caller's, `bee.rs`) and the
//!   file's lock for its read-change-write, as quick unlock's do.

use std::sync::MutexGuard;

use fc_keystore::{
    Binding, EntryName, ItemId, KeyStoreError, OpenError, Policy, Put, Refused, SecretsFile,
    WrapKey,
};
use zeroize::Zeroizing;

use super::{Error, Gate, Secrets, refused};
use crate::rng::OsRng;

/// The entry: Bee's keystore password.
pub const ENTRY: &str = "bee-keystore-password";
/// Where an identity write stages the next keystore's password.
pub const ENTRY_NEXT: &str = "bee-keystore-password.next";
/// The binding member that holds `swarm.key`'s SHA-256.
pub const DIGEST: &str = "keystore_sha256";
/// The binding value of an entry for a node with no keystore yet (design
/// 0013, "The entry"): fc-keystore's binding values are 1 to 128 printable
/// characters, so it is `none` (the design's first draft said `null`),
/// which no digest (64 hex digits) can equal.
pub const NO_KEYSTORE: &str = "none";

/// `keys/swarm.key` as the core reads it now.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Keystore {
    /// Its SHA-256, in lowercase hex.
    Digest(String),
    /// None, in a Bee root the core reads.
    Absent,
    /// The Bee root itself is missing: no keystore, and nothing is settled
    /// (0001: nothing destructive is inferred from a missing credential).
    NoRoot,
}

impl Keystore {
    /// The binding value its entry has.
    fn bound(&self) -> &str {
        match self {
            Keystore::Digest(digest) => digest,
            Keystore::Absent | Keystore::NoRoot => NO_KEYSTORE,
        }
    }

    /// Whether the names may be settled against it.
    fn settles(&self) -> bool {
        !matches!(self, Keystore::NoRoot)
    }
}

/// What [`Secrets::bee_password`] found.
pub enum Found {
    /// The password for the keystore as it is now: the entry's, or one
    /// minted for a node with no keystore.
    Password(Zeroizing<Vec<u8>>),
    /// The keystore has no entry (`not_found`): main adopts what it can,
    /// or asks for the re-injection.
    NotFound,
}

/// The two names: `bee-keystore-password`, then `.next`.
fn names() -> Result<[EntryName; 2], Error> {
    match (EntryName::new(ENTRY), EntryName::new(ENTRY_NEXT)) {
        (Some(main), Some(next)) => Ok([main, next]),
        _ => Err(Error::Internal),
    }
}

fn binding(value: &str) -> Result<Binding, Error> {
    Binding::new([(DIGEST, value)]).ok_or(Error::Internal)
}

/// The name bound to `value`: `bee-keystore-password` if it is, else
/// `.next` if it is.
fn bound_to(file: &SecretsFile, value: &str) -> Result<Option<EntryName>, Error> {
    Ok(names()?.into_iter().find(|name| {
        file.binding(name)
            .is_some_and(|binding| binding.get(DIGEST) == Some(value))
    }))
}

/// `file` with `bee-keystore-password` put to `secret` bound to `value`
/// under `key` (`Unattended`), replacing what the name held: one of the
/// name under another key leaves first, since `put` can't replace it.
fn put_main(
    file: &SecretsFile,
    key: &WrapKey,
    value: &str,
    secret: &[u8],
) -> Result<SecretsFile, Error> {
    let [main, _] = names()?;
    let mut out = file.clone();
    if out
        .entry_key(&main)
        .is_some_and(|policy| policy != Policy::Unattended)
    {
        out = out.remove(&main).map_err(refused)?;
    }
    out.put(
        Policy::Unattended,
        key,
        Put {
            name: main,
            binding: binding(value)?,
            secret,
        },
        &mut OsRng,
    )
    .map_err(refused)
}

/// The settled file, when `found` (bound to the keystore as it is now) has
/// a sibling to take off: `.next` folded into `bee-keystore-password`, or
/// a `.next` beside it removed. `None` when there is nothing to settle.
fn settled(
    file: &SecretsFile,
    found: &EntryName,
    key: &WrapKey,
    value: &str,
    secret: &[u8],
) -> Result<Option<SecretsFile>, Error> {
    let [main, next] = names()?;
    if *found == main {
        if file.entry_key(&next).is_none() {
            return Ok(None);
        }
        return file.remove(&next).map(Some).map_err(refused);
    }
    // Put first, then remove: a key with nothing under it would move into
    // `forget` in between.
    let out = put_main(file, key, value, secret)?;
    out.remove(&next).map(Some).map_err(refused)
}

/// The password a keystore-less start mints, as `nodes.rs` makes one: 32
/// random bytes, in lowercase hex.
fn minted() -> Result<Zeroizing<Vec<u8>>, Error> {
    use rand_core::TryRng as _;
    let mut raw = Zeroizing::new([0u8; 32]);
    OsRng
        .try_fill_bytes(raw.as_mut_slice())
        .map_err(|_| Error::Internal)?;
    let mut out = Zeroizing::new(Vec::with_capacity(64));
    for byte in raw.iter() {
        out.push(b"0123456789abcdef"[usize::from(byte >> 4)]);
        out.push(b"0123456789abcdef"[usize::from(byte & 0x0f)]);
    }
    Ok(out)
}

impl Secrets {
    /// `nodes.bee_handoff`'s read (design 0013, "At each Ant start" and
    /// "Keystore-less starts"), with the Bee lock held by the caller.
    ///
    /// - **The entry for `keystore`:** the name bound to it, opened under
    ///   its key. The names are settled in the same call, unless the Bee
    ///   root is missing; a failed settling write is logged, not answered.
    /// - **None, with a keystore:** [`Found::NotFound`], and nothing
    ///   changes.
    /// - **None, with no keystore:** a password is minted and kept as the
    ///   entry bound to [`NO_KEYSTORE`], under `bee-keystore-password` if
    ///   that name is free, else `.next` if it is; with both names taken
    ///   (by keystores not on disk) nothing is replaced, and the answer is
    ///   [`Found::NotFound`]. That makes the `Unattended` key if the profile
    ///   has none.
    pub fn bee_password(&self, keystore: &Keystore) -> Result<Found, Error> {
        self.bee_read(keystore, true)
    }

    /// `nodes.adopt_bee_password`'s first read (PRF-7h), with the Bee lock
    /// held by the caller: [`Secrets::bee_password`]'s, settling the names
    /// the same way, but with no keystore and no entry, [`Found::NotFound`]
    /// rather than a password minted.
    pub fn bee_entry(&self, keystore: &Keystore) -> Result<Found, Error> {
        self.bee_read(keystore, false)
    }

    /// The entry for `keystore`, settled; with none, minted for a node with
    /// no keystore when `mint`.
    fn bee_read(&self, keystore: &Keystore, mint: bool) -> Result<Found, Error> {
        let _held = self.lock()?;
        let file = self.load()?;
        let value = keystore.bound();
        let Some(name) = bound_to(&file, value)? else {
            if !mint || matches!(keystore, Keystore::Digest(_)) {
                return Ok(Found::NotFound);
            }
            return self.bee_mint(file);
        };
        let policy = file.entry_key(&name).ok_or(Error::Internal)?;
        let sealed = file.key(policy).ok_or(Error::Internal)?;
        let key = self.open_key(&sealed, None)?;
        let secret = file
            .open(&name, &binding(value)?, &key)
            .map_err(|error| match error {
                OpenError::Refused => Error::EntryRefused,
                OpenError::NoEntry | OpenError::OtherBinding => Error::Internal,
            })?;
        let password = Zeroizing::new(secret.expose().to_vec());
        drop(secret);
        if keystore.settles() && policy == Policy::Unattended {
            let written = settled(&file, &name, &key, value, &password).and_then(|next| {
                let Some(next) = next else {
                    return Ok(());
                };
                self.write(&next, "bee-settle", &|| true)?;
                if !next.forget_list().is_empty() {
                    self.poke();
                }
                Ok(())
            });
            if let Err(error) = written {
                crate::log::warn(
                    "could not settle Bee's two entries; the next Bee request does",
                    serde_json::json!({ "error": format!("{error:?}") }),
                );
            }
        }
        Ok(Found::Password(password))
    }

    /// A keystore-less start's password, minted into a free name.
    fn bee_mint(&self, file: SecretsFile) -> Result<Found, Error> {
        let [main, next] = names()?;
        let name = if file.entry_key(&main).is_none() {
            main
        } else if file.entry_key(&next).is_none() {
            next
        } else {
            return Ok(Found::NotFound);
        };
        let password = minted()?;
        self.put_unattended(
            file,
            (&name, &binding(NO_KEYSTORE)?, &password),
            (None, None),
            ["bee-mint-pending", "bee-mint"],
            &Gate {
                abandoned: &|| false,
                claim: &|| true,
            },
        )?;
        Ok(Found::Password(password))
    }

    /// `put` under the `Unattended` key, with the file's lock held: under
    /// the committed key (`opened`, or opened now) in one write named
    /// `steps[1]`; otherwise a new key, as every first secret (the
    /// `pending` write `steps[0]`, `create`, then the commit, which carries
    /// the put). Without a durable `pending` write there is no `create`
    /// ([`Secrets::write_pending`]). A definitive `unavailable` from that `create` drops its
    /// `pending` item and is remembered ([`Secrets::create_key`]). With
    /// `drop`, that entry leaves in the same write, after the put, so the
    /// key never stands empty in between. The result is the file as
    /// written, and the key the entry is under. Only the last write is
    /// claimed through `gate`.
    fn put_unattended(
        &self,
        base: SecretsFile,
        (name, binding, secret): (&EntryName, &Binding, &[u8]),
        (opened, drop): (Option<WrapKey>, Option<&EntryName>),
        steps: [&str; 2],
        gate: &Gate<'_>,
    ) -> Result<(SecretsFile, WrapKey), Error> {
        let policy = Policy::Unattended;
        // An entry of the name under the other key leaves first: `put`
        // can't replace it.
        let mut base = base;
        if base.entry_key(name).is_some_and(|key| key != policy) {
            base = base.remove(name).map_err(refused)?;
        }
        let put = || Put {
            name: name.clone(),
            binding: binding.clone(),
            secret,
        };
        let (next, key) = match (base.key(policy), opened) {
            (Some(_), Some(key)) => (base.put(policy, &key, put(), &mut OsRng), key),
            (Some(sealed), None) => {
                let key = self.open_key(&sealed, None)?;
                (base.put(policy, &key, put(), &mut OsRng), key)
            }
            (None, _) => {
                let caps = self.capabilities();
                if !caps.offers(policy) {
                    return Err(self
                        .gone_error()
                        .unwrap_or(Error::KeyStore(crate::keystore::unavailable("unsupported"))));
                }
                let backend = caps.backend.ok_or(Error::Internal)?;
                let item = ItemId::random(&mut OsRng).map_err(|_| Error::Internal)?;
                let pending = match base.begin_create(policy, backend, item) {
                    Ok(pending) => pending,
                    Err(Refused::ForgetBacklog) => self
                        .drain_held(base.clone())?
                        .begin_create(policy, backend, item)
                        .map_err(refused)?,
                    Err(other) => return Err(refused(other)),
                };
                if (gate.abandoned)() {
                    return Err(Error::Abandoned);
                }
                self.write_pending(&pending, steps[0])?;
                if !pending.forget_list().is_empty() {
                    self.poke();
                }
                let (key, sealed) = self.create_key(&pending, (policy, backend), item, steps[0])?;
                (
                    pending.commit(&sealed, &key, None, Some(put()), &mut OsRng),
                    key,
                )
            }
        };
        let mut next = next.map_err(refused)?;
        if let Some(drop) = drop
            && next.entry_key(drop).is_some()
        {
            next = next.remove(drop).map_err(refused)?;
        }
        if (gate.abandoned)() {
            return Err(Error::Abandoned);
        }
        self.write(&next, steps[1], gate.claim)?;
        if !next.forget_list().is_empty() {
            self.poke();
        }
        Ok((next, key))
    }

    /// An identity write's first half (design 0013, "The identity write",
    /// step 1), with the Bee lock held by the caller: `password` staged as
    /// `bee-keystore-password.next`, bound to `after` (the digest of the
    /// keystore about to be installed), before anything in the Bee root
    /// changes. `before` is `swarm.key` as it is now.
    ///
    /// - **Settled first, in the same write:** when `.next` holds the
    ///   current keystore's password (a crash after a commit, before its
    ///   fold), it is folded into `bee-keystore-password` before `.next` is
    ///   replaced, so the keystore on disk keeps its entry whatever this
    ///   write does next.
    /// - **Then the put,** under the committed `Unattended` key, or a new
    ///   key ([`Secrets::put_unattended`]: `bee-stage-pending`, then
    ///   `bee-stage`). None of these writes is the commit: the node
    ///   journal's is, so each is refused once the job is `abandoned`.
    ///
    /// The result holds the file's lock until [`StagedBee::committed`] or
    /// [`StagedBee::rolled_back`]. A file that doesn't read, a key-store
    /// refusal or a write that fails refuses the identity write before
    /// anything in the Bee root changes; the caller keeps the line in
    /// `config.yaml` for [`keeps_line`]'s errors.
    pub fn bee_stage<'a>(
        &'a self,
        before: &Keystore,
        after: &str,
        password: &[u8],
        abandoned: &dyn Fn() -> bool,
    ) -> Result<StagedBee<'a>, Error> {
        let [_, next] = names()?;
        let held = self.lock()?;
        let file = self.load()?;
        let current = before.bound();
        let mut base = file.clone();
        let mut opened = None;
        if before.settles()
            && bound_to(&file, current)?.as_ref() == Some(&next)
            && file.entry_key(&next) == Some(Policy::Unattended)
        {
            let sealed = file.key(Policy::Unattended).ok_or(Error::Internal)?;
            let key = self.open_key(&sealed, None)?;
            let secret = file
                .open(&next, &binding(current)?, &key)
                .map_err(|_| Error::EntryRefused)?;
            base = put_main(&base, &key, current, secret.expose())?;
            opened = Some(key);
        }
        let after_binding = binding(after)?;
        let not_abandoned = || !abandoned();
        let (written, key) = self.put_unattended(
            base,
            (&next, &after_binding, password),
            (opened, None),
            ["bee-stage-pending", "bee-stage"],
            &Gate {
                abandoned,
                claim: &not_abandoned,
            },
        )?;
        Ok(StagedBee {
            secrets: self,
            _held: held,
            file: written,
            next,
            binding: after_binding,
            key,
        })
    }

    /// `nodes.adopt_bee_password`'s write (design 0013, "#946's seal, read
    /// by the core", step 4; PRF-7h), with the Bee lock held by the caller
    /// and `password` checked against `keystore`: `bee-keystore-password`,
    /// bound to `keystore` (its digest, or [`NO_KEYSTORE`]), under the
    /// `Unattended` key (the committed one, opened, or a new one as for any
    /// first secret: `bee-adopt-pending`, then `bee-adopt`).
    ///
    /// - **Nothing else of Bee's stays:** no name was bound to the keystore
    ///   on disk (the caller's [`Secrets::bee_entry`] found none), so what
    ///   either name holds is for a keystore that isn't there; `.next`
    ///   leaves in the same write, after the put, as a re-injection replaces
    ///   both.
    /// - **The commit** is claimed through `gate`, whose claim checks that
    ///   `swarm.key` is still the file checked; refused, nothing is written
    ///   but a new key's `pending` item, which the next open settles.
    ///
    /// `Ok(false)`: a name is bound to `keystore` after all, and nothing is
    /// written.
    pub fn bee_adopt(
        &self,
        keystore: &Keystore,
        password: &[u8],
        gate: &Gate<'_>,
    ) -> Result<bool, Error> {
        let [main, next] = names()?;
        let _held = self.lock()?;
        let file = self.load()?;
        let value = keystore.bound();
        if bound_to(&file, value)?.is_some() {
            return Ok(false);
        }
        self.put_unattended(
            file,
            (&main, &binding(value)?, password),
            (None, Some(&next)),
            ["bee-adopt-pending", "bee-adopt"],
            gate,
        )?;
        Ok(true)
    }
}

/// Whether an error from [`Secrets::bee_stage`] keeps the password in
/// `config.yaml`, as before design 0013's 5.4c:
///
/// - **No key store answers** ("The identity write": none on this OS, a
///   definitive `unavailable` at run time, or `forget_backlog`).
/// - **The `Unattended` key is dead** (`not_found`, `invalidated`: a
///   profile copied to another computer, a reset keyring). 0013 says such a
///   profile re-injects once, but leaves open what the write does with the
///   dead key and the other secrets under it. Replacing the key would drop
///   every entry under it, RPC keys included; refusing would leave the
///   re-injection failing for good. This write takes neither: it leaves the
///   file as it is and keeps the line, the no-key-store branch's place.
///
/// Any other error (`timeout`, `cancelled`, `denied`, `backend`, the file's
/// own, an entry that doesn't open) refuses the write, nothing changed.
pub fn keeps_line(error: &Error) -> bool {
    match error {
        Error::ForgetBacklog => true,
        Error::KeyStore(KeyStoreError::NotFound | KeyStoreError::Invalidated) => true,
        Error::KeyStore(error) => crate::keystore::definitive(error).is_some(),
        _ => false,
    }
}

/// An identity write's staged entry ([`Secrets::bee_stage`]). It holds the
/// secrets file's lock, the file as written, and the key `.next` is under,
/// until the node journal's write ends.
pub struct StagedBee<'a> {
    secrets: &'a Secrets,
    _held: MutexGuard<'a, ()>,
    file: SecretsFile,
    next: EntryName,
    binding: Binding,
    key: WrapKey,
}

impl StagedBee<'_> {
    /// The node journal committed and installed the keystore (step 3): one
    /// write leaves only `bee-keystore-password`, bound to the new digest,
    /// the staged password sealed again under that name with the key this
    /// holds, so no key-store call follows the commit. A failure is logged,
    /// not answered: `.next` is the new keystore's entry until the next Bee
    /// request settles the names.
    pub fn committed(self, password: &[u8]) {
        let folded = (|| -> Result<SecretsFile, Error> {
            let after = self.binding.get(DIGEST).ok_or(Error::Internal)?;
            let out = put_main(&self.file, &self.key, after, password)?;
            if out.entry_key(&self.next).is_none() {
                return Ok(out);
            }
            out.remove(&self.next).map_err(refused)
        })();
        let written = folded.and_then(|out| {
            self.secrets.write(&out, "bee-fold", &|| true)?;
            if !out.forget_list().is_empty() {
                self.secrets.poke();
            }
            Ok(())
        });
        if let Err(error) = written {
            crate::log::warn(
                "could not fold Bee's staged entry; the next Bee request settles it",
                serde_json::json!({ "error": format!("{error:?}") }),
            );
        }
    }

    /// The node journal didn't commit (step 4): `.next` leaves again, its
    /// key into `forget` if nothing else is under it. A failure is logged:
    /// `.next` names a keystore that never landed, and the next Bee request
    /// removes it.
    pub fn rolled_back(self) {
        let written = (|| -> Result<(), Error> {
            if self.file.entry_key(&self.next).is_none() {
                return Ok(());
            }
            let out = self.file.remove(&self.next).map_err(refused)?;
            self.secrets.write(&out, "bee-rollback", &|| true)?;
            if !out.forget_list().is_empty() {
                self.secrets.poke();
            }
            Ok(())
        })();
        if let Err(error) = written {
            crate::log::warn(
                "could not take back Bee's staged entry; the next Bee request removes it",
                serde_json::json!({ "error": format!("{error:?}") }),
            );
        }
    }

    /// The node journal committed but didn't install (`pending_recovery`)
    /// or found its files gone (`corrupt`): both names stay, and the next
    /// Bee request, once recovery has run, keeps the one bound to the
    /// keystore on disk.
    pub fn left(self) {}
}
