//! D17's ledger of a site's Swarm permission state (design 0015): what the
//! event loop and the swarm thread need of each other's changes to keep the
//! reference's order, shared by both and read and set under the Swarm
//! store's lock (always taken first), so a change and what it records are
//! one step to the other thread.
//!
//! - **Every user change is numbered** ([`SiteLedger::note`]): the loop's
//!   connects and narrowings, and the swarm thread's feed-grant revokes.
//!   A manifest decision carries the number it was admitted at
//!   ([`SiteLedger::admit`]), and each projection it turns on is checked,
//!   under the same lock as the write that would make it, against the
//!   narrowings of that projection numbered after it
//!   ([`SiteLedger::admits`]): one that came later wins, as it would in
//!   the reference's order (the site's lock), and the decision's enable is
//!   left undone, whether the decision runs now or its journal is replayed
//!   later. A journal this process didn't save carries no number, and
//!   turns nothing on.
//! - **A site is unsettled** ([`SiteLedger::unsettled`]) while its manifest
//!   journal waits, or a change of its feed identity waits for SW-1's hold:
//!   it takes no change of a user's that widens, so nothing that widens
//!   comes between what waits and its end.
//!
//! - **The sites' signers** ([`SiteLedger::signer`]): the key each site's
//!   feed writes sign with under its active identity, as the swarm thread
//!   last published its feed store ([`SiteLedger::publish_signers`]),
//!   under the same lock before any answer of the thread's goes out. The
//!   loop binds a feed rule it turns on to it (design 0015, "The feed
//!   rule's signer").
//!
//! The narrowings are kept only while a decision admitted before them may
//! still run ([`SiteLedger::release`]), at most [`MAX_NARROWED_SITES`]
//! sites: past that, every site counts as narrowed at the latest of the
//! numbers it forgets and the one that overflowed, which turns off every
//! decision admitted before any of them (it fails closed), whatever order
//! the numbers came in (a change the swarm thread makes carries its
//! request's older number: Codex's tenth review of #704).

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::{Arc, Mutex, MutexGuard};

use fc_swarm_provider::machine::SignKey;
use fc_swarm_provider::stores::manifests::{Journal, Projection};

/// The most sites whose narrowings are kept at once.
pub const MAX_NARROWED_SITES: usize = 4096;

/// What a user's change of a site takes away ([`SiteLedger::note`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Narrowing {
    /// Everything: a disconnect (the connection, every rule and grant, and
    /// the feed grant, which the disconnect owes a revoke).
    All,
    /// Every rule and grant of the entry, the connection and the feed grant
    /// aside: a connect, which replaces the entry with one that turns none
    /// on.
    Entry,
    /// These projections: a rule turned off, a grant revoked (with its
    /// rule).
    Of(&'static [Projection]),
    /// Nothing a manifest manages (an ACT share).
    None,
}

/// Why a site takes no change that widens ([`SiteLedger::unsettled`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Unsettled {
    /// Its manifest journal waits to be replayed.
    Journal,
    /// A change of its feed identity waits for SW-1's hold.
    Waits,
}

/// Whether a decision's enable of a projection is made
/// ([`SiteLedger::admits`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Admit {
    /// Made.
    Yes,
    /// A user's narrowing of it whose detach follows came after the
    /// decision: left undone, as in the reference's order the narrowing
    /// comes last, and its detach lets the record go of it.
    Later,
    /// Left undone, and the record lets go of it now, so the manifest asks
    /// again: the decision's order isn't known (a journal this process
    /// didn't save), the site waits, or a narrowing with no detach to
    /// follow came after it (a page's connect, main's own write, the
    /// sites overflowing).
    Not,
}

/// The ledger, shared ([module docs](self)).
#[derive(Debug, Clone, Default)]
pub struct SiteLedger(Arc<Mutex<Ledger>>);

#[derive(Debug)]
struct Ledger {
    /// The last number given: a change's, or a request's as the loop
    /// accepted it. It starts at 1, so a debt read from disk (numbered 0)
    /// came before anything this process numbers.
    seq: u64,
    /// Per site, its narrowings' numbers, while a decision may need them.
    narrowed: HashMap<String, Narrowed>,
    /// Every site counts as narrowed at this number (the sites overflowed).
    floor: u64,
    /// The numbers of the decisions that may still run: the manifest ops
    /// running, and the waiting journal's, each counted.
    admitted: BTreeMap<u64, usize>,
    /// The waiting manifest journal.
    pending: Option<Pending>,
    /// The sites a change of whose feed identity waits for SW-1's hold.
    waits: BTreeSet<String>,
    /// Per site and projection, the number of the user's last widening of
    /// it (a rule turned on, a grant given, main's direct feed grant): a
    /// take-back, or a decision's removal, that came before it leaves it
    /// (Codex's eighth review of #704). At most [`MAX_NARROWED_SITES`]
    /// sites; past that the numbers are forgotten, and such a removal goes
    /// on (it fails closed).
    widened: HashMap<String, Vec<(Projection, u64)>>,
    /// The sites' signers as the swarm thread last published them; `None`
    /// while it doesn't write the feed store, or hasn't published yet.
    signers: Option<Signers>,
    /// The swarm thread writes the feed store (the hello moved it): until
    /// it publishes, no site's signer is known.
    signers_expected: bool,
}

/// The feed store's sites and their signers, as published
/// ([`SiteLedger::publish_signers`]).
#[derive(Debug)]
struct Signers {
    /// The keeper's store version they were read from.
    version: u64,
    /// The store is what its file holds: only then does a site missing
    /// from it have no signer.
    known: bool,
    /// Each site with an entry: the key its active identity signs with
    /// (`None`: none that can sign), and the key it signs with once a
    /// manifest has given it an identity.
    sites: HashMap<String, (Option<SignKey>, Option<SignKey>)>,
}

/// The key a site's feed writes sign with, as the loop reads it
/// ([`SiteLedger::signer`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SiteSigner {
    /// The swarm thread doesn't write the feed store (main does): the core
    /// can't tell.
    NotMoved,
    /// The feed store isn't known to be what its file holds (it couldn't
    /// be read): the core can't tell.
    Unknown,
    /// The site has no identity that can sign.
    None,
    /// The key its active identity signs with.
    Key(SignKey),
}

#[derive(Debug)]
struct Pending {
    site: String,
    /// The number its decision was admitted at; `None` when not known.
    decided: Option<u64>,
}

/// The last narrowings' numbers: one whose detach lets the record go of
/// what it took (a user's change the loop reports, a feed revoke through
/// `swarm.identities`), and one with none (a page's connect, main's own
/// write).
#[derive(Debug, Default, Clone, Copy)]
struct Seqs {
    detached: u64,
    bare: u64,
}

impl Seqs {
    fn set(&mut self, seq: u64, detaches: bool) {
        if detaches {
            self.detached = self.detached.max(seq);
        } else {
            self.bare = self.bare.max(seq);
        }
    }

    fn max(self, other: Seqs) -> Seqs {
        Seqs {
            detached: self.detached.max(other.detached),
            bare: self.bare.max(other.bare),
        }
    }
}

#[derive(Debug, Default)]
struct Narrowed {
    all: Seqs,
    entry: Seqs,
    projections: Vec<(Projection, Seqs)>,
}

impl Narrowed {
    /// The latest number of any of its narrowings.
    fn latest(&self) -> u64 {
        let seqs = self
            .projections
            .iter()
            .fold(self.all.max(self.entry), |seqs, (_, n)| seqs.max(*n));
        seqs.detached.max(seqs.bare)
    }

    /// The last narrowings that took `projection` away.
    fn of(&self, projection: Projection) -> Seqs {
        let entry = match projection {
            Projection::Connection | Projection::FeedGrant | Projection::Identity => {
                Seqs::default()
            }
            Projection::MessagingGrant | Projection::StorageGrant | Projection::AutoApprove(_) => {
                self.entry
            }
        };
        let own = self
            .projections
            .iter()
            .filter(|(p, _)| *p == projection)
            .fold(Seqs::default(), |seqs, (_, n)| seqs.max(*n));
        self.all.max(entry).max(own)
    }
}

impl SiteLedger {
    /// The last change's number: what a user's change carries to its
    /// detach (D17, [`super::LoopConnects`]).
    pub fn seq(&self) -> u64 {
        self.lock().seq
    }

    /// A user's change of site `key`, which takes `narrowing` away,
    /// numbered: its number. `detaches`: a detach of it lets the manifest
    /// record go of what it took. Under the Swarm store's lock, as the
    /// change stands.
    pub fn note(&self, key: &str, narrowing: Narrowing, detaches: bool) -> u64 {
        let mut ledger = self.lock();
        ledger.seq += 1;
        let seq = ledger.seq;
        ledger.record(key, narrowing, detaches, seq);
        seq
    }

    /// The user's widening of site `key`'s `projection` the loop made,
    /// numbered: its number. Under the Swarm store's lock, as it stands.
    pub fn widen(&self, key: &str, projection: Projection) -> u64 {
        let mut ledger = self.lock();
        ledger.seq += 1;
        let seq = ledger.seq;
        ledger.widened_at(key, projection, seq);
        seq
    }

    /// The user's widening the swarm thread made for a request the loop
    /// accepted at `at` (main's direct feed grant), numbered with it.
    pub fn widen_at(&self, key: &str, projection: Projection, at: u64) {
        self.lock().widened_at(key, projection, at);
    }

    /// Whether the user widened site `key`'s `projection` after `at`.
    pub fn widened_after(&self, key: &str, projection: Projection, at: u64) -> bool {
        self.lock().widened.get(key).is_some_and(|projections| {
            projections
                .iter()
                .any(|(p, seq)| *p == projection && *seq > at)
        })
    }

    /// A user's change the swarm thread made for a request the loop
    /// accepted at `at` (a feed revoke, a manifest disconnect): numbered
    /// with the request's own number, so a request the loop accepted after
    /// it, run after it in the same order, comes after it too (Codex's
    /// fifth review of #704). Under the Swarm store's lock, as it stands.
    pub fn note_at(&self, key: &str, narrowing: Narrowing, detaches: bool, at: u64) {
        self.lock().record(key, narrowing, detaches, at);
    }
}

impl Ledger {
    /// Site `key`'s widening of `projection` at `seq`.
    fn widened_at(&mut self, key: &str, projection: Projection, seq: u64) {
        if !self.widened.contains_key(key) && self.widened.len() >= MAX_NARROWED_SITES {
            self.widened.clear();
        }
        let projections = self.widened.entry(key.to_owned()).or_default();
        match projections.iter_mut().find(|(p, _)| *p == projection) {
            Some(slot) => slot.1 = slot.1.max(seq),
            None => projections.push((projection, seq)),
        }
    }

    /// Site `key`'s narrowing at `seq`, kept while a decision may need it.
    fn record(&mut self, key: &str, narrowing: Narrowing, detaches: bool, seq: u64) {
        let ledger = self;
        if narrowing == Narrowing::None || ledger.admitted.is_empty() {
            return;
        }
        if !ledger.narrowed.contains_key(key) && ledger.narrowed.len() >= MAX_NARROWED_SITES {
            // What it forgets stands as the floor: the latest of those
            // numbers, which may be past this one (an older request's).
            let forgotten = ledger
                .narrowed
                .drain()
                .map(|(_, n)| n.latest())
                .max()
                .unwrap_or(0);
            ledger.floor = ledger.floor.max(seq).max(forgotten);
            return;
        }
        let narrowed = ledger.narrowed.entry(key.to_owned()).or_default();
        match narrowing {
            Narrowing::All => narrowed.all.set(seq, detaches),
            Narrowing::Entry => narrowed.entry.set(seq, detaches),
            Narrowing::Of(projections) => {
                for projection in projections {
                    match narrowed
                        .projections
                        .iter_mut()
                        .find(|(p, _)| p == projection)
                    {
                        Some(slot) => slot.1.set(seq, detaches),
                        None => {
                            let mut seqs = Seqs::default();
                            seqs.set(seq, detaches);
                            narrowed.projections.push((*projection, seqs));
                        }
                    }
                }
            }
            Narrowing::None => {}
        }
    }
}

impl Default for Ledger {
    fn default() -> Self {
        Ledger {
            seq: 1,
            narrowed: HashMap::new(),
            floor: 0,
            admitted: BTreeMap::new(),
            pending: None,
            waits: BTreeSet::new(),
            widened: HashMap::new(),
            signers: None,
            signers_expected: false,
        }
    }
}

impl SiteLedger {
    /// A request the loop accepts (or a decision the thread starts):
    /// numbered now, after every number given before, and kept until
    /// [`SiteLedger::release`]. Each request has its own number, so two
    /// the loop accepted in turn are in that order whichever the thread
    /// runs first (Codex's fifth review of #704).
    pub fn admit(&self) -> u64 {
        let mut ledger = self.lock();
        ledger.seq += 1;
        let seq = ledger.seq;
        *ledger.admitted.entry(seq).or_default() += 1;
        seq
    }

    /// The decision admitted at `seq` has run.
    pub fn release(&self, seq: u64) {
        let mut ledger = self.lock();
        ledger.unadmit(seq);
    }

    /// Whether a decision admitted at `decided` (`None`: not known) turns
    /// `projection` on for site `key`. Under the Swarm store's lock, in the
    /// step that writes it.
    pub fn admits(&self, key: &str, projection: Projection, decided: Option<u64>) -> Admit {
        let ledger = self.lock();
        let Some(decided) = decided else {
            return Admit::Not;
        };
        if ledger.waits.contains(key) {
            return Admit::Not;
        }
        let narrowed = ledger
            .narrowed
            .get(key)
            .map_or(Seqs::default(), |n| n.of(projection));
        // One with no detach to follow (a connect, main's own write, the
        // sites overflowing) leaves the record nothing to let go by: it
        // lets go now, and asks again.
        if ledger.floor > decided || narrowed.bare > decided {
            return Admit::Not;
        }
        if narrowed.detached > decided {
            return Admit::Later;
        }
        Admit::Yes
    }

    /// Why site `key` takes no change that widens, if it doesn't. Under the
    /// Swarm store's lock.
    pub fn unsettled(&self, key: &str) -> Option<Unsettled> {
        let ledger = self.lock();
        if ledger.pending.as_ref().is_some_and(|p| p.site == key) {
            return Some(Unsettled::Journal);
        }
        ledger.waits.contains(key).then_some(Unsettled::Waits)
    }

    /// Whether a manifest journal waits.
    pub fn journal_waits(&self) -> bool {
        self.lock().pending.is_some()
    }

    /// The number the waiting journal of site `key` was decided at, if it
    /// is this process's and known.
    pub fn decided(&self, key: &str) -> Option<u64> {
        let ledger = self.lock();
        ledger
            .pending
            .as_ref()
            .filter(|p| p.site == key)
            .and_then(|p| p.decided)
    }

    /// The manifest store's journal: decided (by the decision admitted at
    /// `admitted`), read, gone or cut. Under the Swarm store's lock.
    pub fn journal(&self, journal: Journal<'_>, admitted: u64) {
        let mut ledger = self.lock();
        match journal {
            Journal::Decided(site) => {
                ledger.end_pending();
                *ledger.admitted.entry(admitted).or_default() += 1;
                ledger.pending = Some(Pending {
                    site: site.as_str().to_owned(),
                    decided: Some(admitted),
                });
            }
            Journal::Read(site) => {
                if ledger
                    .pending
                    .as_ref()
                    .is_some_and(|p| p.site == site.as_str())
                {
                    return;
                }
                ledger.end_pending();
                ledger.pending = Some(Pending {
                    site: site.as_str().to_owned(),
                    decided: None,
                });
            }
            Journal::None => ledger.end_pending(),
            Journal::Replay { .. } => {}
            Journal::Dropped(site) => crate::log::warn(
                "a waiting Swarm manifest journal's widening doesn't fit its store: its narrowings alone are made",
                serde_json::json!({ "site_bytes": site.as_str().len() }),
            ),
        }
    }

    /// The sites a change of whose feed identity waits for SW-1's hold, as
    /// the keeper holds them now. Under the Swarm store's lock.
    pub fn set_waits(&self, sites: impl IntoIterator<Item = String>) {
        self.lock().waits = sites.into_iter().collect();
    }

    /// The feed store's sites' signers, as the keeper holds them now
    /// (version `version`, `known` to be the file's): read again from the
    /// store only once either changed. Under the Swarm store's lock, before
    /// any answer of the swarm thread's goes out, so a loop that read an
    /// identity change's answer reads its signer too.
    pub fn publish_signers(
        &self,
        version: u64,
        known: bool,
        read: impl FnOnce() -> Vec<fc_swarm_provider::stores::feeds::SiteSigners>,
    ) {
        let mut ledger = self.lock();
        if ledger
            .signers
            .as_ref()
            .is_some_and(|signers| signers.version == version && signers.known == known)
        {
            return;
        }
        let sites = read()
            .into_iter()
            .map(|site| (site.key.as_str().to_owned(), (site.active, site.manifest)))
            .collect();
        ledger.signers = Some(Signers {
            version,
            known,
            sites,
        });
    }

    /// The swarm thread doesn't write the feed store: no signer is known.
    pub fn unpublish_signers(&self) {
        self.lock().signers = None;
    }

    /// The hello moved the feed store to the swarm thread: until it
    /// publishes the sites' signers, none is known ([`SiteSigner::Unknown`]).
    pub fn expect_signers(&self) {
        self.lock().signers_expected = true;
    }

    /// The key site `key`'s feed writes sign with, as last published
    /// ([`SiteSigner`]). Under the Swarm store's lock.
    pub fn signer(&self, key: &str) -> SiteSigner {
        let ledger = self.lock();
        let Some(signers) = &ledger.signers else {
            return match ledger.signers_expected {
                true => SiteSigner::Unknown,
                false => SiteSigner::NotMoved,
            };
        };
        if !signers.known {
            return SiteSigner::Unknown;
        }
        match signers.sites.get(key) {
            Some((Some(signer), _)) => SiteSigner::Key(*signer),
            Some((None, _)) | None => SiteSigner::None,
        }
    }

    /// The key site `key` signs with once a manifest's decision has given
    /// it an identity, as last published: its active one's, else its next
    /// own key (design 0015, "The feed rule's signer"). `None` where the
    /// core can't tell (the swarm thread doesn't write the feed store, or
    /// it isn't known to be the file's) or the site's identity can't sign.
    /// Under the Swarm store's lock.
    pub fn manifest_signer(&self, key: &str) -> Option<SignKey> {
        let ledger = self.lock();
        let signers = ledger.signers.as_ref().filter(|signers| signers.known)?;
        match signers.sites.get(key) {
            Some((_, manifest)) => *manifest,
            None => Some(fc_swarm_provider::stores::feeds::site_signer(key)),
        }
    }

    /// How many admissions are held.
    #[cfg(test)]
    pub fn admissions(&self) -> usize {
        self.lock().admitted.values().sum()
    }

    /// How many sites' narrowings are kept.
    #[cfg(test)]
    pub fn narrowed_sites(&self) -> usize {
        self.lock().narrowed.len()
    }

    /// A poisoned lock still holds a whole ledger: each change is made in
    /// one step under it.
    fn lock(&self) -> MutexGuard<'_, Ledger> {
        self.0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }
}

impl Ledger {
    /// The waiting journal gone: its decision no longer runs.
    fn end_pending(&mut self) {
        if let Some(decided) = self.pending.take().and_then(|p| p.decided) {
            self.unadmit(decided);
        }
    }

    /// One decision admitted at `seq` has run: the narrowings no decision
    /// that may still run came before go.
    fn unadmit(&mut self, seq: u64) {
        if let Some(count) = self.admitted.get_mut(&seq) {
            *count -= 1;
            if *count == 0 {
                self.admitted.remove(&seq);
            }
        }
        match self.admitted.keys().next().copied() {
            None => {
                self.narrowed.clear();
                self.floor = 0;
            }
            Some(oldest) => {
                let after = |seqs: &Seqs| seqs.detached > oldest || seqs.bare > oldest;
                self.narrowed.retain(|_, n| {
                    after(&n.all)
                        || after(&n.entry)
                        || n.projections.iter().any(|(_, seqs)| after(seqs))
                });
                if self.floor <= oldest {
                    self.floor = 0;
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use fc_swarm_provider::stores::manifests::Capability;

    const PUBLISH: Projection = Projection::AutoApprove(Capability::Publish);

    /// Design 0015, "The feed rule's signer": the sites' signers as the
    /// swarm thread published them. None is known before it does once the
    /// hello moved the feed store, nor while its store isn't known to be
    /// the file's; a site with no entry has no signer now, and its own
    /// first key for a manifest's identity; the store is read again only
    /// once its version or its knowledge changed.
    #[test]
    fn the_sites_signers_are_read_as_published() {
        use fc_swarm_provider::site_keys::SiteKey;
        use fc_swarm_provider::stores::feeds::SiteSigners;
        let ledger = SiteLedger::default();
        assert_eq!(ledger.signer("a"), SiteSigner::NotMoved);
        assert_eq!(ledger.manifest_signer("a"), None);
        ledger.expect_signers();
        assert_eq!(ledger.signer("a"), SiteSigner::Unknown);
        let sites = || {
            vec![
                SiteSigners {
                    key: fc_json::JsString::from("a"),
                    active: Some(SignKey::BeeWallet),
                    manifest: Some(SignKey::BeeWallet),
                },
                SiteSigners {
                    key: fc_json::JsString::from("b"),
                    active: None,
                    manifest: Some(SignKey::Publisher(3)),
                },
            ]
        };
        ledger.publish_signers(1, false, sites);
        assert_eq!(ledger.signer("a"), SiteSigner::Unknown, "not the file's");
        assert_eq!(ledger.manifest_signer("a"), None);
        ledger.publish_signers(1, true, sites);
        assert_eq!(ledger.signer("a"), SiteSigner::Key(SignKey::BeeWallet));
        assert_eq!(ledger.signer("b"), SiteSigner::None);
        assert_eq!(ledger.signer("c"), SiteSigner::None);
        assert_eq!(ledger.manifest_signer("b"), Some(SignKey::Publisher(3)));
        assert_eq!(
            ledger.manifest_signer("c"),
            Some(SignKey::SitePublisher(SiteKey::publisher("c", 0.0)))
        );
        // The same version: not read again.
        ledger.publish_signers(1, true, || panic!("read again"));
        ledger.publish_signers(2, true, Vec::new);
        assert_eq!(ledger.signer("a"), SiteSigner::None);
        ledger.unpublish_signers();
        assert_eq!(ledger.signer("a"), SiteSigner::Unknown, "expected still");
    }

    /// A narrowing that comes after a decision turns its enable of that
    /// projection off, and of no other; one before it doesn't. One whose
    /// detach follows leaves the record's letting go to it (`Later`); one
    /// with none, a page's connect, lets go now (`Not`). A decision not
    /// known turns nothing on; a site that waits turns nothing on.
    #[test]
    fn a_narrowing_after_a_decision_turns_its_enable_off() {
        let ledger = SiteLedger::default();
        ledger.note("a", Narrowing::Of(&[PUBLISH]), true);
        let decided = ledger.admit();
        assert_eq!(ledger.admits("a", PUBLISH, Some(decided)), Admit::Yes);
        ledger.note("a", Narrowing::Of(&[PUBLISH]), true);
        assert_eq!(ledger.admits("a", PUBLISH, Some(decided)), Admit::Later);
        assert_eq!(
            ledger.admits("a", Projection::MessagingGrant, Some(decided)),
            Admit::Yes
        );
        assert_eq!(ledger.admits("b", PUBLISH, Some(decided)), Admit::Yes);
        assert_eq!(ledger.admits("a", PUBLISH, None), Admit::Not);
        ledger.note("b", Narrowing::All, true);
        assert_eq!(
            ledger.admits("b", Projection::Connection, Some(decided)),
            Admit::Later
        );
        ledger.note("c", Narrowing::Entry, false);
        assert_eq!(ledger.admits("c", PUBLISH, Some(decided)), Admit::Not);
        assert_eq!(
            ledger.admits("c", Projection::Connection, Some(decided)),
            Admit::Yes
        );
        ledger.set_waits(["d".to_owned()]);
        assert_eq!(ledger.admits("d", PUBLISH, Some(decided)), Admit::Not);
        assert_eq!(ledger.unsettled("d"), Some(Unsettled::Waits));
    }

    /// The narrowings are kept only while a decision admitted before them
    /// may run (a running op, or the waiting journal), and none is kept
    /// while none may.
    #[test]
    fn narrowings_are_kept_only_while_a_decision_may_need_them() {
        let ledger = SiteLedger::default();
        ledger.note("a", Narrowing::All, true);
        assert_eq!(ledger.narrowed_sites(), 0, "no decision runs");
        let first = ledger.admit();
        ledger.note("a", Narrowing::All, true);
        let second = ledger.admit();
        ledger.note("b", Narrowing::All, true);
        assert_eq!(ledger.narrowed_sites(), 2);
        ledger.release(first);
        assert_eq!(ledger.narrowed_sites(), 1, "only b's came after the second");
        // The second's journal waits: its number stays admitted.
        let site = fc_json::JsString::from("x");
        ledger.journal(Journal::Decided(&site), second);
        ledger.release(second);
        assert_eq!(ledger.narrowed_sites(), 1);
        assert_eq!(ledger.decided("x"), Some(second));
        assert_eq!(ledger.unsettled("x"), Some(Unsettled::Journal));
        ledger.journal(Journal::None, 0);
        assert_eq!(ledger.narrowed_sites(), 0);
        assert_eq!(ledger.unsettled("x"), None);
    }

    /// Past [`MAX_NARROWED_SITES`] sites, every site counts as narrowed at
    /// the latest number it forgets: every decision admitted before it
    /// turns nothing on, and its record lets go (no detach will), and later
    /// ones do.
    #[test]
    fn too_many_narrowed_sites_turn_every_earlier_decision_off() {
        let ledger = SiteLedger::default();
        let decided = ledger.admit();
        for n in 0..MAX_NARROWED_SITES {
            ledger.note(&format!("s{n}"), Narrowing::Of(&[PUBLISH]), true);
        }
        assert_eq!(ledger.narrowed_sites(), MAX_NARROWED_SITES);
        ledger.note("one more", Narrowing::Of(&[PUBLISH]), true);
        assert_eq!(ledger.narrowed_sites(), 0);
        assert_eq!(
            ledger.admits("other", Projection::Connection, Some(decided)),
            Admit::Not
        );
        let later = ledger.admit();
        assert_eq!(
            ledger.admits("other", Projection::Connection, Some(later)),
            Admit::Yes
        );
    }

    /// Codex's tenth review of #704: the sites overflowing on a change the
    /// swarm thread makes at its request's older number, or on a loop
    /// change after it, forget a narrowing that came after a decision: the
    /// floor covers it either way, and the decision still turns nothing on
    /// (it was `Later`, never `Yes`).
    #[test]
    fn an_older_number_overflowing_the_sites_keeps_what_it_forgets() {
        for older_overflows in [true, false] {
            let ledger = SiteLedger::default();
            // A worker change the loop accepted first, then the decision.
            let older = ledger.admit();
            let decided = ledger.admit();
            ledger.note("a", Narrowing::Of(&[PUBLISH]), true);
            assert_eq!(ledger.admits("a", PUBLISH, Some(decided)), Admit::Later);
            if !older_overflows {
                ledger.note_at("worker", Narrowing::All, true, older);
            }
            let fill = MAX_NARROWED_SITES - ledger.narrowed_sites();
            for n in 0..fill {
                ledger.note(&format!("s{n}"), Narrowing::Of(&[PUBLISH]), true);
            }
            assert_eq!(ledger.narrowed_sites(), MAX_NARROWED_SITES);
            if older_overflows {
                ledger.note_at("worker", Narrowing::All, true, older);
            } else {
                ledger.note("one more", Narrowing::Of(&[PUBLISH]), true);
            }
            assert_eq!(ledger.narrowed_sites(), 0, "{older_overflows}");
            assert_ne!(
                ledger.admits("a", PUBLISH, Some(decided)),
                Admit::Yes,
                "the forgotten narrowing came after the decision ({older_overflows})"
            );
            assert_eq!(
                ledger.admits("other", Projection::Connection, Some(decided)),
                Admit::Not
            );
            let later = ledger.admit();
            assert_eq!(
                ledger.admits("a", PUBLISH, Some(later)),
                Admit::Yes,
                "{older_overflows}"
            );
        }
    }
}
