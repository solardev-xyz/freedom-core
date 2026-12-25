//! The restricted token's grants on Windows (design 0010, D4; its 2026-12-03
//! amendment, T6 and T10): the grant SID G, derived on every OS, and the
//! walk that gives G an entry on everything in a read-write grant, on
//! Windows. A restricted token opens only what both its own SIDs and its
//! restricting SIDs are granted, so a service relaunched under one reaches
//! its data directory only through an entry for a SID it restricts with: G.
//! The relaunch (`super::relaunch`, the plan's WSB-4) calls the walk in the
//! relaunched child, before it reverts to its restricted token.
//!
//! # G
//!
//! `S-1-9-1179796557-a-b-c-d` ([`GrantSid`]): the resource-manager authority
//! (9), whose SIDs no Windows setup grants; [`GRANT_PREFIX`], "FRDM" as a
//! big-endian `u32`; then a–d, the first 16 bytes of a SHA-256, read as four
//! little-endian `u32`s ([`GrantSid::derive`]). The hash is over three
//! fields, each its length in bytes as a little-endian `u64`, then its bytes,
//! so no two inputs share an encoding:
//!
//! 1. [`GRANT_DOMAIN`], `freedom-sandbox/1`, as UTF-8;
//! 2. the namespace, as UTF-8: the process's own gate namespace (a service's,
//!    such as `ipfs` or `radicle`, or the profile gate's for `freedom-cored
//!    serve`), so two processes that share a directory, as radicled and
//!    `serve` share the Radicle home, get two Gs;
//! 3. the grant path as main passes it, as its UTF-16 code units,
//!    little-endian: what Windows holds and main passes through
//!    `CreateProcessW`, unpaired surrogates included, and never normalized.
//!    UTF-16 rather than UTF-8 because a Windows path need not be valid
//!    Unicode, and rather than `OsStr`'s own bytes because their encoding is
//!    unspecified and may change between Rust releases, which would change
//!    every G and re-walk every grant ([`GrantSid::of_path`] encodes a
//!    [`Path`] this way).
//!
//! The 64-bit lengths can't overflow for any input. G is stable across
//! starts and releases, and differs when the namespace or the path does. A
//! moved grant (PRF-9) has another path, so another G, and is walked again.
//! G is no secret: it only names what a token restricted to it may open.
//! A process with no read-write grant gets a random G
//! ([`GrantSid::from_random`]), from 16 random bytes its caller draws.
//!
//! **One G or several for `serve`**, whose read-write grants are several: the
//! API takes a G per grant ([`Grant`]), so a caller passes one G for every
//! grant, or each its own. The recommendation is one G per grant, as T6
//! derives it from each grant's own path: a grant's entries then depend on
//! that grant alone, so a grant added, moved or removed walks only itself
//! (never the Radicle home's 100,000 entries because another grant moved),
//! and the entries a moved grant leaves behind (R4) name only its old path.
//! One G for the process's own objects is enough beside them: the token's
//! default DACL, its token object and its desktop need grant only one of its
//! restricting SIDs. WSB-4 or WSB-8 decides.
//!
//! # The walk (Windows)
//!
//! [`walk`] gives each read-write grant's directory, and everything in it,
//! one entry for that grant's G and the Low label (T10):
//!
//! - **The entry:** allow G [`GRANT_MASK`], `0x1301DF` (`FILE_GENERIC_READ |
//!   FILE_GENERIC_WRITE | DELETE | FILE_DELETE_CHILD`): no execute, no
//!   `WRITE_DAC`, no `WRITE_OWNER`. `FILE_WRITE_ATTRIBUTES` is in it, for
//!   libgit2's read-only objects (R9).
//! - **The label:** Low, no write up (`ML`, `NW`, `LW`): every chosen
//!   configuration runs at Low (T5).
//! - **Both marked inherited on every entry** (T10), in the form inheritance
//!   leaves them: on the grant's directory and each directory below it
//!   `(A;OICIID;0x1301df;;;G)` and `(ML;OICIID;NW;;;LW)`, on a file `ID`
//!   alone, without the inheritance flags a file can't use. A file or
//!   directory made later in a walked directory inherits them in the same
//!   form, which the walk then finds done (where the parent's DACL lacks the
//!   auto-inherited flag, `AI`, what it inherits isn't marked inherited, and
//!   counts as done too). The grant's directory's entry is marked inherited
//!   as well: a DACL written through `SetKernelObjectSecurity` with no entry
//!   so marked, and without `AI`, isn't kept as written, since Windows marks
//!   the entries that match the parent's inheritable ones inherited and
//!   moves them after the rest (seen on windows-latest). So a change Windows
//!   later propagates from above a grant drops G's entry from it, and the
//!   next walk, finding the grant's directory without it, puts it back.
//! - **Merged, nothing else changed:** G's entry is merged into each entry's
//!   DACL, read from it and written back with every entry it held, in their
//!   order, and its flags (`P`, `AI`), G's entry last, after any deny. The
//!   write asks for auto-inheritance (`AR`, `SE_DACL_AUTO_INHERIT_REQ`),
//!   with which Windows keeps `AI` as read; without it,
//!   `SetKernelObjectSecurity` drops `AI` (seen on windows-latest). A NULL
//!   DACL already grants G everything, and an entry merged into it would
//!   take that from everyone else, so it stays. The label is replaced by
//!   Low's; nothing else in the SACL is touched.
//! - **Set on each entry alone,** through its handle (`SetKernelObjectSecurity`,
//!   which propagates nothing): Windows' own propagation
//!   (`SetNamedSecurityInfoW`, `SetSecurityInfo`) wrote G's entry onto a
//!   junction in the grant and onto a file outside it hard-linked in (D6 in
//!   the amendment).
//! - **Handle-relative, following nothing:** each name is opened relative to
//!   its directory's handle (#963's `open_at`, listed with `visit_dir`), a
//!   reparse point opened as itself. A reparse point (a junction, a symlink,
//!   any other) is left as it is and never entered.
//! - **Held where it is:** every entry, the grant's directory included, is
//!   opened without sharing deletion, and with read access, without which
//!   Windows doesn't count an open's sharing (`fc_sys`'s `open_at_pinned`;
//!   seen on windows-latest), so while
//!   the walk holds it no other process can rename it out of the grant, move
//!   it, delete it or put another in its place: each of those needs
//!   `DELETE`, which no open may ask for meanwhile. A directory is held from
//!   before its listing until its own write, so every directory on the
//!   walk's path stays where it is while the walk relies on it, and a
//!   directory left pending (below) until pass 3 writes it, through that
//!   same handle, and a file with several names through each of the names
//!   it counts, until pass 2 writes it through the first, so none of those
//!   names moves meanwhile (one handle keeps only the name it was opened by
//!   in place, seen on windows-latest). The handles held at once are those
//!   of the names taken under the entries bound ([`MAX_ENTRIES`]: each
//!   directory on the path, pending, or holding a counted file, and each
//!   counted name), plus one per grant, plus the marked directories the
//!   verification keeps (an ancestor of work for pass 2 or 3, under the
//!   verification's own bound, whether its own check was counted or walked
//!   through on the way back to a turn's place): two bounds, not one. An
//!   open that meets a handle another process holds with `DELETE`, or
//!   without sharing reading, is refused, for the next walk.
//! - **A file with several names** is changed only when every name is inside
//!   the grants. As main's own walk counts them (0010, "The recommendation",
//!   step 2): its names are counted as the walk meets them, each directory's
//!   identity and the name in it once, across every grant of the walk, and
//!   compared with its link count once every grant has been walked. A file
//!   with fewer names counted than it has is left as it is. A new link isn't
//!   refused by sharing, so the count is read again before the write and
//!   after it: changed before, the file is refused; changed after, the
//!   descriptor read before the write is written back and the file refused,
//!   and the next walk counts its names again. What stays open is a link
//!   made after that second read, which is a link made after the walk: the
//!   design leaves that to the process that makes it, as main's walk does
//!   (0010, "The race model"), since a process that can link the file can
//!   read it.
//! - **Children before their directory, the grant's directory last** (T10's
//!   rule, kept at every level): a directory gets its entry only once
//!   everything below it has it, with nothing refused, no bound reached, and
//!   any file with several names decided; the grant's directory only once
//!   that holds below every grant of the walk. So a directory's entry means
//!   everything below it is done.
//! - **Pre-marked before it is listed:** a name made in a directory after
//!   the walk listed it but before its mark would inherit nothing for G. So
//!   before the walk lists a directory it pre-marks it: G's entry and the
//!   label, each inherit-only (`IO`) and marked inherited as T10's are,
//!   so whatever is made in it from then on inherits both in their final
//!   forms, while the directory itself stays unmarked until everything
//!   below it is done, and a walk cut off anywhere leaves it to the next. Just before its mark it is listed
//!   again, comparing names and file IDs with the first listing: a name
//!   moved in meanwhile keeps its own descriptor, and is taken as any
//!   other; the rest aren't opened. Its mark drops the pre-mark's entry.
//! - **A grant's directory marked by an earlier walk** has its tree
//!   verified at each walk, at every level: each name opened only to read
//!   its descriptor, each directory so found marked opened pinned, as pass
//!   1 opens one, and read in turn, held while anything below it is
//!   changed. One lacking G's entry or the label (moved in with a
//!   descriptor of its own, into the grant or a directory in it, during an
//!   earlier walk or since; or left by an earlier walk's gap), and every
//!   file with several names, are taken as any other, under the walk's
//!   bounds. The rest are read and not counted. A directory's entries prove
//!   what was done below it when it was marked, never that nothing was
//!   moved in since, nor, for one made under a pre-mark, which inherits
//!   them, anything at all: the verification is what reaches what such a
//!   directory holds. Its own bounds (the names it checks,
//!   [`WalkOptions::max_entries`], counted apart; ten times as many names
//!   listed; and half the time to the deadline, a second at most, which
//!   every start with a large grant pays) are shared among the marked
//!   grants, each a turn, at least one check and one name listed each, and
//!   end a turn, not the walk: a start checks at most the larger of
//!   [`WalkOptions::max_entries`] and the marked grants' number, and lists
//!   at most the larger of ten times as many and two per marked grant, and
//!   one more (a turn's place met on the last name its share lists is
//!   checked, and the next name seen). A
//!   turn starts where the grant's last one stopped
//!   ([`WalkOptions::cursor`]): the way back there (the names listed before
//!   that place in each directory on its path, and those directories,
//!   opened and their descriptors read again, as an object can change)
//!   costs no share of the checks or names listed anew, only time and the
//!   walk's ceiling of names listed; a turn that stopped before listing a
//!   directory whose own name it checked resumes inside it. So each name is
//!   checked within a bounded number of starts **where its turn can reach
//!   it**: a place behind more names than its turn's share of the ceiling
//!   (the first turn's is two names where the ceiling is two per marked
//!   grant), or more than the turn's time can list, isn't reached, the walk
//!   says so ([`Walked::unreached`]), and what lies past it isn't verified
//!   while that lasts; a start doesn't promise every grant a checked name.
//!   A healthy directory another program holds is left for a later start
//!   ([`Walked::held_skipped`]). A start whose verification left any of
//!   that, or a file with several names unconfirmed
//!   ([`Walked::linked_unconfirmed`]), is ready ([`Walked::ready`]: the
//!   restricted token serves it) but not finished ([`Walked::finished`]).
//! - **Resumable:** an entry that already has G's entry and the label is left
//!   as it is, and a directory that has them is skipped whole by pass 1, so
//!   a walk cut off (by main's hello deadline, say) keeps what it did, and
//!   the next walks only what is left (T14), its grant's directory marked
//!   once it is done, and verified from then on.
//! - **Bounded** as main's walk is (0010, "The recommendation"): at most
//!   [`MAX_ENTRIES`] names taken below the grants' directories together (a
//!   name a second listing reads again isn't taken again, nor one found
//!   done already, so a walk resuming a wide directory goes past what the
//!   last one did), at most
//!   [`MAX_LEVELS`] levels below each. Past either it stops, unfinished. A
//!   grant with more entries than that is finished by later walks, which
//!   skip what the earlier ones finished, **except** where the names a walk
//!   takes again at every start fill the bound before it changes anything:
//!   each name of a file with several names is counted and held at every
//!   start until pass 2 decides it, so enough of them before the bound
//!   stop each start at the same place. The walk reports a stop at the
//!   bound having changed nothing ([`Walked::no_change_at_bound`]): no
//!   evidence of progress, not proof that none is possible. The relaunch
//!   also gives it a deadline ([`WalkOptions::deadline`], T14), checked at
//!   every name read and at each linked file pass 2 takes, which stops it
//!   the same way. The deadline is cooperative: an OS call under way, a
//!   read back or a restore finishes late, and the grants' opens and the
//!   cursor's read and write aren't gated by it.
//! - **A volume without persistent ACLs** (FAT, exFAT) is left alone and
//!   counted ([`Walked::without_acls`]): a token protects nothing there, and
//!   the report says so under `files`' gap `acl_grants` (T11).
//!
//! It returns a [`Walked`] for the report, and changes nothing else. Each
//! write is read back, and counts only if it then has both. What it can't
//! cover: a file another process moves into a grant after the walk's last
//! look at its directory (a rename keeps the file's own DACL) has no entry
//! for G, and the relaunched service can't open it until a later walk's
//! verification reads it: a later start whose turn reaches it, which isn't
//! promised to be the next (a grant too large to verify in one, a place
//! its turn can't reach, [`Walked::unreached`]); so does a name whose
//! object changed between its listing and its open, which the second
//! listing may take for unchanged; and a file with several names made
//! during the walk after pass 2 is left to the process that made it, as the
//! race model leaves a link. A file with several names whose names a start
//! didn't all reach is skipped, and reported apart from one with a name
//! outside ([`Walked::linked_unconfirmed`]).

use std::fmt;
use std::path::Path;
use std::time::Instant;

use serde::Serialize;
use sha2::{Digest, Sha256};

#[cfg(windows)]
mod walk;

/// The alternate data stream, on the first grant's directory (the
/// relaunch's is the service's own data directory), where the walk keeps
/// the verification's place in each marked grant between starts
/// ([`WalkOptions::cursor`]): a stream, not a file, so the directory's
/// listing, which the service and its tests read as its store, holds
/// nothing more.
pub const WALK_CURSOR: &str = "freedom-acl-walk";

/// The path of [`WALK_CURSOR`] on the directory at `dir`, for a test or a
/// tool that reads it; the walk itself opens it through the directory's
/// handle.
pub fn walk_cursor(dir: &Path) -> std::path::PathBuf {
    let mut text = dir.as_os_str().to_owned();
    text.push(":");
    text.push(WALK_CURSOR);
    std::path::PathBuf::from(text)
}

/// G's first hash input, its domain: a new derivation would change it.
pub const GRANT_DOMAIN: &str = "freedom-sandbox/1";

/// G's authority: the resource-manager authority (S-1-9).
pub const GRANT_AUTHORITY: u8 = 9;

/// G's first sub-authority: "FRDM" as a big-endian `u32`, 1179796557.
pub const GRANT_PREFIX: u32 = u32::from_be_bytes(*b"FRDM");

/// G's string form up to its four derived sub-authorities.
const GRANT_STRING_PREFIX: &str = "S-1-9-1179796557-";

/// The entry G gets (T10): `FILE_GENERIC_READ | FILE_GENERIC_WRITE | DELETE |
/// FILE_DELETE_CHILD`, `0x1301DF`.
pub const GRANT_MASK: u32 =
    mask::FILE_GENERIC_READ | mask::FILE_GENERIC_WRITE | mask::DELETE | mask::FILE_DELETE_CHILD;

/// The access rights [`GRANT_MASK`] is made of, and those it leaves out
/// (winnt.h).
mod mask {
    pub const FILE_GENERIC_READ: u32 = 0x0012_0089;
    pub const FILE_GENERIC_WRITE: u32 = 0x0012_0116;
    pub const DELETE: u32 = 0x0001_0000;
    pub const FILE_DELETE_CHILD: u32 = 0x0000_0040;
    pub const FILE_EXECUTE: u32 = 0x0000_0020;
    pub const WRITE_DAC: u32 = 0x0004_0000;
    pub const WRITE_OWNER: u32 = 0x0008_0000;
}

const _: () = assert!(GRANT_MASK == 0x0013_01DF);
const _: () = assert!(GRANT_MASK & (mask::FILE_EXECUTE | mask::WRITE_DAC | mask::WRITE_OWNER) == 0);

/// The most names [`walk`] reads below the grants' directories together
/// (main's walk's bound, design 0010).
pub const MAX_ENTRIES: u64 = 100_000;

/// The most levels [`walk`] reads below each grant's directory: a name in it
/// is at level 1.
pub const MAX_LEVELS: usize = 32;

/// A grant's SID G (T6): `S-1-9-1179796557-a-b-c-d`, its four derived
/// sub-authorities a–d.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct GrantSid([u32; 4]);

impl GrantSid {
    /// G for the grant at `path`, its UTF-16 code units as main passes it,
    /// in the gate namespace `namespace` (the module's encoding).
    pub fn derive(namespace: &str, path: &[u16]) -> GrantSid {
        let digest = Sha256::digest(preimage(namespace, path));
        let word = |at: usize| {
            u32::from_le_bytes([digest[at], digest[at + 1], digest[at + 2], digest[at + 3]])
        };
        GrantSid([word(0), word(4), word(8), word(12)])
    }

    /// G for the grant at `path`, as Windows holds it ([`GrantSid::derive`]
    /// over its UTF-16 code units).
    #[cfg(windows)]
    pub fn of_path(namespace: &str, path: &Path) -> GrantSid {
        use std::os::windows::ffi::OsStrExt as _;
        let units: Vec<u16> = path.as_os_str().encode_wide().collect();
        GrantSid::derive(namespace, &units)
    }

    /// A random G, for a process with no read-write grant (T6): `bytes` are
    /// 16 random bytes the caller draws, read as four little-endian `u32`s.
    pub fn from_random(bytes: [u8; 16]) -> GrantSid {
        let word = |at: usize| {
            u32::from_le_bytes([bytes[at], bytes[at + 1], bytes[at + 2], bytes[at + 3]])
        };
        GrantSid([word(0), word(4), word(8), word(12)])
    }

    /// Its four derived sub-authorities, a–d: `fc_sys`'s `Sid::grant` takes
    /// them.
    pub fn sub_authorities(&self) -> [u32; 4] {
        self.0
    }

    /// The G whose string form is `text`, exactly as [`fmt::Display`] writes
    /// it: each sub-authority in decimal, with no sign and no leading zero.
    /// `None` for anything else.
    pub fn parse(text: &str) -> Option<GrantSid> {
        let mut fields = text.strip_prefix(GRANT_STRING_PREFIX)?.split('-');
        let mut parts = [0u32; 4];
        for part in &mut parts {
            *part = decimal(fields.next()?)?;
        }
        if fields.next().is_some() {
            return None;
        }
        Some(GrantSid(parts))
    }

    /// G as `fc_sys` holds a SID, for the token, the walk and the desktop.
    #[cfg(windows)]
    pub fn sid(&self) -> fc_sys::sandbox::sid::Sid {
        fc_sys::sandbox::sid::Sid::grant(self.0)
    }
}

/// `S-1-9-1179796557-a-b-c-d`, as Windows prints it.
impl fmt::Display for GrantSid {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let [a, b, c, d] = self.0;
        write!(f, "{GRANT_STRING_PREFIX}{a}-{b}-{c}-{d}")
    }
}

/// A `u32` in canonical decimal: digits only, no leading zero but `0`'s own.
fn decimal(text: &str) -> Option<u32> {
    let canonical = !text.is_empty()
        && text.bytes().all(|byte| byte.is_ascii_digit())
        && (text == "0" || !text.starts_with('0'));
    if canonical { text.parse().ok() } else { None }
}

/// What G's hash is over: each field its length in bytes as a little-endian
/// `u64`, then its bytes.
fn preimage(namespace: &str, path: &[u16]) -> Vec<u8> {
    let path: Vec<u8> = path.iter().flat_map(|unit| unit.to_le_bytes()).collect();
    let mut bytes = Vec::with_capacity(24 + GRANT_DOMAIN.len() + namespace.len() + path.len());
    for field in [GRANT_DOMAIN.as_bytes(), namespace.as_bytes(), &path] {
        // A usize is at most 64 bits on every target Rust supports.
        bytes.extend_from_slice(&(field.len() as u64).to_le_bytes());
        bytes.extend_from_slice(field);
    }
    bytes
}

/// One read-write grant for [`walk`]: its directory, as the walk opens it,
/// and the G its entries name.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Grant<'a> {
    pub path: &'a Path,
    pub sid: GrantSid,
}

/// What [`walk`] did, for the report (T11). Each entry it lists is counted
/// once, as changed, skipped or refused: each grant's directory, each name
/// below it, and a file with several names once per grant it is met in.
/// The names a marked grant's verification reads, and those a second
/// listing finds new, count only where they are changed or refused.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct Walked {
    /// Entries this walk wrote: each gained G's entry, the Low label, or
    /// both.
    pub changed: u64,
    /// Entries it left as they were: those that already had G's entry and
    /// the label, reparse points, files with a name outside the grants, and
    /// names gone meanwhile.
    pub skipped: u64,
    /// The reparse points among `skipped`.
    pub reparse_points: u64,
    /// The files with a name outside the grants among `skipped`, once per
    /// grant each was met in: every grant's tree was read whole this start,
    /// so each name not counted is outside them.
    pub linked_outside: u64,
    /// The files with several names among `skipped` whose names this start
    /// didn't all count while some grant's tree wasn't read whole (a
    /// verification turn stopped partway, a held directory left for later,
    /// a refusal): the rest may be inside the grants, unread, so they are
    /// skipped as outside links are, and counted apart from them, once per
    /// grant each was met in.
    #[serde(skip_serializing_if = "is_zero")]
    pub linked_unconfirmed: u64,
    /// Entries it couldn't open, read or write, and grants whose directory
    /// it couldn't use. The first one's why is [`Walked::refusal`].
    pub refused: u64,
    /// Grants left alone because their volume keeps no ACLs (FAT, exFAT).
    pub without_acls: u64,
    /// Marked grants whose verification couldn't reach where its last turn
    /// stopped within this start's bounds: what lies past that place isn't
    /// verified while that lasts (the cursor is kept).
    #[serde(skip_serializing_if = "is_zero")]
    pub unreached: u64,
    /// Marked grants whose verification turn stopped before its end this
    /// start (at its bounds, or before reading any name): the rest waits
    /// for a later start, from the place kept.
    #[serde(skip_serializing_if = "is_zero")]
    pub turns_left: u64,
    /// Healthy marked directories another program held, left unverified
    /// for a later start.
    #[serde(skip_serializing_if = "is_zero")]
    pub held_skipped: u64,
    /// The walk stopped at its entries bound having changed nothing. It
    /// shows no progress, not that none is possible: files with several
    /// names counted at every start can fill the bound before anything
    /// changes, and stop each start at the same place, while a turn's
    /// place may still move.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub no_change_at_bound: bool,
    /// Every grant's directory marked, or marked already, with nothing
    /// refused and no bound reached: the restricted token can serve this
    /// start ([`crate::confine::relaunch`] launches on it), whatever its
    /// verification left for later.
    pub ready: bool,
    /// [`Walked::ready`], and everything the start knew of verified: no
    /// verification turn left partway (`turns_left`), no place out of reach
    /// (`unreached`), no held directory left (`held_skipped`), no file with
    /// several names left unconfirmed (`linked_unconfirmed`: a name of it
    /// unread may be inside the grants).
    pub finished: bool,
    /// Why it stopped before the end, if it did.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub stopped: Option<Stop>,
    /// The first refusal: the step, and the error's Win32 code. Never a
    /// path.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub refusal: Option<String>,
}

fn is_zero(count: &u64) -> bool {
    *count == 0
}

/// Why [`walk`] stopped before the end.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Stop {
    /// More than [`WalkOptions::max_entries`] names.
    Entries,
    /// A name more than [`WalkOptions::max_levels`] levels down.
    Levels,
    /// [`WalkOptions::deadline`] came: the relaunch's time budget, so main's
    /// hello deadline holds (design 0010's 2026-12-03 amendment, T14).
    Budget,
    /// The test seam: [`WalkOptions::stop_after`] entries written.
    Seam,
}

/// The walk's bounds, and a test seam. The default: [`MAX_ENTRIES`],
/// [`MAX_LEVELS`], no deadline, no seam. The relaunch passes a deadline.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WalkOptions {
    pub max_entries: u64,
    pub max_levels: usize,
    /// Stop at this instant, before the next name read or entry written:
    /// the relaunched child's time budget (`relaunch::WALK_BUDGET` from its
    /// start). A walk stopped so is resumable as any other. `None`: no
    /// deadline.
    pub deadline: Option<Instant>,
    /// Stop once this many entries have been written, before the next
    /// write: a walk cut off halfway.
    #[doc(hidden)]
    pub stop_after: Option<u64>,
    /// The read back of the write made once this many entries have been
    /// written fails: the test seam for a write that doesn't read back.
    #[doc(hidden)]
    pub fail_readback: Option<u64>,
    /// Writing back what an entry held before a write that didn't read back
    /// fails too: the test seam for that refusal.
    #[doc(hidden)]
    pub fail_restore: bool,
    /// Whether the verification of the marked grants keeps, between
    /// starts, the place in each grant it got to ([`walk`]'s module docs),
    /// in the stream [`WALK_CURSOR`] on the first grant's directory, opened
    /// through the handle the walk accepted that directory by: read at the
    /// walk's start, bounded, written at its end only while a place is
    /// kept, removed once none is. Nothing is read or written where the
    /// first grant is refused. `false`: each walk verifies from the start.
    /// The relaunch keeps it: the first grant is the service's own data
    /// directory.
    pub cursor: bool,
    /// The cursor's write fails: the test seam for a stream left behind.
    #[doc(hidden)]
    pub fail_cursor_write: bool,
}

impl Default for WalkOptions {
    fn default() -> Self {
        WalkOptions {
            max_entries: MAX_ENTRIES,
            max_levels: MAX_LEVELS,
            deadline: None,
            stop_after: None,
            fail_readback: None,
            fail_restore: false,
            cursor: false,
            fail_cursor_write: false,
        }
    }
}

/// Gives each grant's directory, and everything in it, an entry for the
/// grant's G and the Low label (the module's rules), and says what it did.
#[cfg(windows)]
pub fn walk(grants: &[Grant<'_>]) -> Walked {
    walk_with(grants, &WalkOptions::default())
}

/// [`walk`], with other bounds, or stopped by the test seam.
#[cfg(windows)]
pub fn walk_with(grants: &[Grant<'_>], options: &WalkOptions) -> Walked {
    walk::walk(grants, options, &mut |_, _, _| {})
}

/// The points of a walk [`walk_with_hook`] calls its hook at: a test seam.
#[doc(hidden)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Hook {
    /// A directory's pre-mark is next.
    Premark,
    /// A directory is pre-marked, and its listing is next.
    Listing,
    /// Everything below a directory is done, and its second listing and
    /// then its own write are next.
    DirectoryWrite,
    /// A directory's second listing is done, and its own write is next.
    Mark,
    /// A pending directory's write is next (pass 3).
    PendingWrite,
    /// Pass 2 reaches a file with several names, held since pass 1.
    Linked,
    /// A file with several names: its write is next (pass 2), its link count
    /// read again.
    LinkedWrite,
    /// A marked grant's verification found a name lacking G's entry or the
    /// label (or a file with several names), and is about to take it as
    /// pass 1 takes it: its names, the name last.
    Repair,
}

/// The line the cursor stream ([`WALK_CURSOR`]) keeps for `grant`, its
/// verification's place the names `at`: a test seam, for a stream a test
/// writes.
#[doc(hidden)]
#[cfg(windows)]
pub fn cursor_line(grant: &Grant<'_>, at: &[&std::ffi::OsStr]) -> String {
    walk::cursor_line(grant, at)
}

/// [`walk_with`], calling `hook` at each [`Hook`] point with the grant's
/// index and the directory's names from the grant's directory: a test seam,
/// for what another process does meanwhile.
#[doc(hidden)]
#[cfg(windows)]
pub fn walk_with_hook(
    grants: &[Grant<'_>],
    options: &WalkOptions,
    hook: &mut dyn FnMut(Hook, usize, &[std::ffi::OsString]),
) -> Walked {
    walk::walk(grants, options, hook)
}

/// What one kind of entry gets (T10): G's entry and the Low label, each as an
/// SDDL entry.
#[cfg_attr(not(windows), allow(dead_code))]
#[derive(Debug, Clone, PartialEq, Eq)]
struct Form {
    ace: String,
    label: String,
    /// A directory's: the inherit-only entry its pre-mark adds while the
    /// walk lists it ([`Forms::premark`]), which writing the form drops.
    premark: Option<String>,
}

/// The [`Form`] for each kind of entry.
#[cfg_attr(not(windows), allow(dead_code))]
#[derive(Debug, Clone, PartialEq, Eq)]
struct Forms {
    /// The grant's directory, and each directory below it.
    directory: Form,
    /// A file below it.
    file: Form,
    /// A directory's pre-mark, written before the walk lists it: G's entry
    /// and the label, each inherit-only (`IO`), so everything made in it
    /// from then on inherits them in the forms above, while the directory
    /// itself isn't marked ([`premarking`]). Marked inherited (`ID`), as
    /// every entry the walk writes is: a DACL written with no entry so
    /// marked and without `AI` isn't kept as written, its entries that
    /// match the parent's inheritable ones marked inherited (seen on
    /// windows-latest, in the runner's temporary directory).
    premark: Form,
}

#[cfg_attr(not(windows), allow(dead_code))]
impl Forms {
    /// Each form for `g`, as this module spells it. The walk reads each back
    /// through Windows' own SDDL conversion before comparing.
    fn spelled(g: &GrantSid) -> Forms {
        let form = |flags: &str| Form {
            ace: format!("(A;{flags};{GRANT_MASK:#x};;;{g})"),
            label: format!("(ML;{flags};NW;;;LW)"),
            premark: None,
        };
        let premark = form("OICIIOID");
        Forms {
            directory: Form {
                premark: Some(premark.ace.clone()),
                ..form("OICIID")
            },
            file: form("ID"),
            premark,
        }
    }
}

/// SDDL that doesn't parse as Windows writes it, and why.
#[cfg_attr(not(windows), allow(dead_code))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Malformed(&'static str);

/// What an entry's DACL and label need ([`plan`]).
#[cfg_attr(not(windows), allow(dead_code))]
#[derive(Debug, Clone, PartialEq, Eq)]
enum Plan {
    /// G's entry and the label are there, in their form.
    Done,
    /// `sddl` holds what to write: the DACL with G's entry merged in, if it
    /// lacked it (`dacl`), and the label, if it isn't the one asked for
    /// (`label`).
    Write {
        sddl: String,
        dacl: bool,
        label: bool,
    },
}

/// What the entry whose DACL and label read back as `current` (SDDL, as
/// Windows writes them) needs for `form`: nothing, or the parts to write,
/// each merged as the module says.
#[cfg_attr(not(windows), allow(dead_code))]
fn plan(current: &str, form: &Form) -> Result<Plan, Malformed> {
    let parts = sddl_parts(current)?;
    let part = |letter: u8| {
        parts
            .iter()
            .find(|(found, _)| *found == letter)
            .map(|(_, body)| *body)
    };
    let dacl = part(b'D').ok_or(Malformed("no DACL"))?;
    let (dacl_flags, dacl_entries) = sddl_entries(dacl)?;
    // A NULL DACL grants everyone everything, G included.
    let null = dacl_flags.contains("NO_ACCESS_CONTROL");
    let ace = unmarked(&form.ace);
    // The pre-mark's entry goes as the form is written.
    let premark = form.premark.as_deref().map(unmarked);
    let held = |entry: &&str| premark.as_deref() == Some(unmarked(entry).as_str());
    let dacl_done = null
        || (dacl_entries.iter().any(|entry| unmarked(entry) == ace)
            && !dacl_entries.iter().any(held));
    let (label_flags, labels) = match part(b'S') {
        Some(body) => sddl_entries(body)?,
        None => ("", Vec::new()),
    };
    let label_done = matches!(labels.as_slice(), [only] if unmarked(only) == unmarked(&form.label));
    if dacl_done && label_done {
        return Ok(Plan::Done);
    }
    let mut sddl = String::with_capacity(current.len() + form.ace.len() + form.label.len() + 4);
    if !dacl_done {
        // `AR` keeps the auto-inherited flag as read; G's entry last, after
        // every entry the DACL holds.
        sddl.push_str("D:");
        if !dacl_flags.contains("AR") {
            sddl.push_str("AR");
        }
        sddl.push_str(dacl_flags);
        for entry in dacl_entries.iter().filter(|entry| !held(entry)) {
            sddl.push_str(entry);
        }
        if !dacl_entries.iter().any(|entry| unmarked(entry) == ace) {
            sddl.push_str(&form.ace);
        }
    }
    if !label_done {
        // A NULL SACL (`NO_ACCESS_CONTROL`) holds no label; the new one does.
        sddl.push_str("S:");
        sddl.push_str(&label_flags.replace("NO_ACCESS_CONTROL", ""));
        sddl.push_str(&form.label);
    }
    Ok(Plan::Write {
        sddl,
        dacl: !dacl_done,
        label: !label_done,
    })
}

/// What the directory whose DACL and label read back as `current` needs
/// for the pre-mark `premark` ([`Forms::premark`]): nothing where it has
/// both, or the parts to write, G's inherit-only entry merged last into the
/// DACL as [`plan`] merges, and the label replaced by the inherit-only one.
/// A NULL DACL stays, as [`plan`] leaves it.
#[cfg_attr(not(windows), allow(dead_code))]
fn premarking(current: &str, premark: &Form) -> Result<Plan, Malformed> {
    plan(current, premark)
}

/// What writing `before` back takes (an entry's DACL and label as Windows
/// writes them in SDDL, read before the walk's write): the descriptor's SDDL,
/// and whether it holds the DACL. The DACL goes back with `AR`, so its `AI`
/// is kept as it was; a NULL DACL, which no write sets and the walk never
/// changes, isn't written. The label goes back, or none (an empty SACL;
/// Windows reads that back as a NULL one, `S:NO_ACCESS_CONTROL`, which holds
/// no label either). Only each part's flags are read, never its entries: a
/// conditional entry's quoted text can spell any flag.
#[cfg_attr(not(windows), allow(dead_code))]
fn restoring(before: &str) -> Result<(String, bool), Malformed> {
    let parts = sddl_parts(before)?;
    let part = |letter: u8| {
        parts
            .iter()
            .find(|(found, _)| *found == letter)
            .map(|(_, body)| *body)
    };
    let (dacl_flags, dacl_entries) = sddl_entries(part(b'D').ok_or(Malformed("no DACL"))?)?;
    let (label_flags, labels) = match part(b'S') {
        Some(body) => sddl_entries(body)?,
        None => ("", Vec::new()),
    };
    let dacl = !dacl_flags.contains("NO_ACCESS_CONTROL");
    let mut sddl = String::with_capacity(before.len() + 4);
    if dacl {
        sddl.push_str("D:");
        if !dacl_flags.contains("AR") {
            sddl.push_str("AR");
        }
        sddl.push_str(dacl_flags);
        for entry in &dacl_entries {
            sddl.push_str(entry);
        }
    }
    sddl.push_str("S:");
    sddl.push_str(&label_flags.replace("NO_ACCESS_CONTROL", ""));
    for label in &labels {
        sddl.push_str(label);
    }
    Ok((sddl, dacl))
}

/// The parts of SDDL text (`O:`, `G:`, `D:`, `S:`): each part's letter and
/// its text after the colon, in order. A part starts at a colon outside
/// every entry's parentheses and quotes (a conditional entry's expression
/// holds both), after its letter.
#[cfg_attr(not(windows), allow(dead_code))]
fn sddl_parts(sddl: &str) -> Result<Vec<(u8, &str)>, Malformed> {
    let bytes = sddl.as_bytes();
    let mut depth = 0usize;
    let mut quoted = false;
    let mut starts: Vec<(u8, usize)> = Vec::new();
    for (at, &byte) in bytes.iter().enumerate() {
        if quoted {
            quoted = byte != b'"';
            continue;
        }
        match byte {
            b'"' => quoted = true,
            b'(' => depth += 1,
            b')' => {
                depth = depth
                    .checked_sub(1)
                    .ok_or(Malformed("a closing parenthesis without its opening one"))?;
            }
            b':' if depth == 0 => {
                let letter = at
                    .checked_sub(1)
                    .and_then(|before| bytes.get(before).map(|letter| (before, *letter)))
                    .filter(|(_, letter)| matches!(letter, b'O' | b'G' | b'D' | b'S'))
                    .ok_or(Malformed("a part without its letter"))?;
                starts.push((letter.1, letter.0));
            }
            _ => {}
        }
    }
    if depth != 0 || quoted {
        return Err(Malformed("an unclosed parenthesis or quote"));
    }
    if !sddl.is_empty() && starts.first().map(|(_, at)| *at) != Some(0) {
        return Err(Malformed("text before the first part"));
    }
    let mut parts = Vec::with_capacity(starts.len());
    for (index, (letter, at)) in starts.iter().enumerate() {
        let end = starts.get(index + 1).map_or(sddl.len(), |(_, next)| *next);
        let body = sddl
            .get(at + 2..end)
            .ok_or(Malformed("a part that ends before it starts"))?;
        parts.push((*letter, body));
    }
    Ok(parts)
}

/// A part's flags (`P`, `AI`, `NO_ACCESS_CONTROL`, ...) and its entries, each
/// with its parentheses, as written.
#[cfg_attr(not(windows), allow(dead_code))]
fn sddl_entries(body: &str) -> Result<(&str, Vec<&str>), Malformed> {
    let bytes = body.as_bytes();
    let first = body.find('(').unwrap_or(body.len());
    let flags = body.get(..first).ok_or(Malformed("a part's flags"))?;
    if flags.contains([')', '"']) {
        return Err(Malformed("a part's flags"));
    }
    let mut entries = Vec::new();
    let mut at = first;
    while at < bytes.len() {
        if bytes.get(at) != Some(&b'(') {
            return Err(Malformed("text between entries"));
        }
        let mut depth = 0usize;
        let mut quoted = false;
        let mut close = None;
        for (offset, &byte) in bytes.iter().enumerate().skip(at) {
            if quoted {
                quoted = byte != b'"';
                continue;
            }
            match byte {
                b'"' => quoted = true,
                b'(' => depth += 1,
                b')' => {
                    depth = depth.saturating_sub(1);
                    if depth == 0 {
                        close = Some(offset);
                        break;
                    }
                }
                _ => {}
            }
        }
        let close = close.ok_or(Malformed("an entry without its closing parenthesis"))?;
        entries.push(body.get(at..=close).ok_or(Malformed("an entry"))?);
        at = close + 1;
    }
    Ok((flags, entries))
}

/// An SDDL entry with `ID`, the inherited mark, taken out of its flags (its
/// second field, read two letters at a time). What a directory made in a
/// walked one inherits is marked only where its parent's DACL has the
/// auto-inherited flag (`AI`), which the walk's writes don't keep; marked
/// or not, it is the same entry for the walk.
#[cfg_attr(not(windows), allow(dead_code))]
fn unmarked(entry: &str) -> String {
    let Some(inner) = entry
        .strip_prefix('(')
        .and_then(|inner| inner.strip_suffix(')'))
    else {
        return entry.to_owned();
    };
    let mut fields = inner.splitn(3, ';');
    let (Some(kind), Some(flags), Some(rest)) = (fields.next(), fields.next(), fields.next())
    else {
        return entry.to_owned();
    };
    let flags: String = flags
        .as_bytes()
        .chunks(2)
        .filter(|pair| *pair != b"ID")
        .map(|pair| String::from_utf8_lossy(pair))
        .collect();
    format!("({kind};{flags};{rest})")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn units(text: &str) -> Vec<u16> {
        text.encode_utf16().collect()
    }

    const IPFS_DATA: &str = r"C:\Users\Alice\AppData\Roaming\Freedom\ipfs-data";

    /// G's encoding, pinned: these were computed apart from this code
    /// (Python's hashlib over the module's encoding), so a change to the
    /// encoding, which would re-walk every grant, fails here.
    #[test]
    fn g_is_the_module_s_encoding() {
        let g = GrantSid::derive("ipfs", &units(IPFS_DATA));
        assert_eq!(
            g.to_string(),
            "S-1-9-1179796557-2903053367-4207977533-1046765477-3085910593"
        );
        let mut expected = Vec::new();
        expected.extend(17u64.to_le_bytes());
        expected.extend(b"freedom-sandbox/1");
        expected.extend(4u64.to_le_bytes());
        expected.extend(b"ipfs");
        expected.extend((2 * IPFS_DATA.len() as u64).to_le_bytes());
        for unit in units(IPFS_DATA) {
            expected.extend(unit.to_le_bytes());
        }
        assert_eq!(preimage("ipfs", &units(IPFS_DATA)), expected);
        // A path that isn't ASCII is its UTF-16, and one that isn't valid
        // Unicode keeps its unpaired surrogate.
        assert_eq!(
            GrantSid::derive(
                "radicle",
                &units("C:\\Users\\Zo\u{eb}\\AppData\\Roaming\\Freedom\\radicle")
            )
            .to_string(),
            "S-1-9-1179796557-1087157178-1369862192-2670273274-4194613447"
        );
        let mut lone = units(r"C:\x");
        lone.push(0xD800);
        assert_eq!(
            GrantSid::derive("profile", &lone).to_string(),
            "S-1-9-1179796557-1644926473-2771534602-865496632-3069524776"
        );
        assert_eq!(
            GrantSid::derive("", &[]).to_string(),
            "S-1-9-1179796557-88514922-2915360120-1550772770-688215049"
        );
    }

    /// The same namespace and path give the same G, every time.
    #[test]
    fn g_is_stable_for_one_namespace_and_path() {
        let first = GrantSid::derive("ipfs", &units(IPFS_DATA));
        for _ in 0..3 {
            assert_eq!(GrantSid::derive("ipfs", &units(IPFS_DATA)), first);
        }
        assert_eq!(GRANT_PREFIX, 1_179_796_557);
        assert_eq!(
            GRANT_STRING_PREFIX,
            format!("S-1-{GRANT_AUTHORITY}-{GRANT_PREFIX}-")
        );
    }

    /// Another namespace, or another path (by a letter's case, a trailing
    /// separator, or another directory), gives another G.
    #[test]
    fn g_differs_when_the_namespace_or_the_path_differs() {
        let g = GrantSid::derive("ipfs", &units(IPFS_DATA));
        assert_ne!(GrantSid::derive("radicle", &units(IPFS_DATA)), g);
        assert_ne!(GrantSid::derive("profile", &units(IPFS_DATA)), g);
        assert_ne!(
            GrantSid::derive("ipfs", &units(&IPFS_DATA.to_lowercase())),
            g
        );
        assert_ne!(
            GrantSid::derive("ipfs", &units(&format!("{IPFS_DATA}\\"))),
            g
        );
        assert_ne!(
            GrantSid::derive(
                "ipfs",
                &units(r"C:\Users\Alice\AppData\Roaming\Freedom\radicle")
            ),
            g
        );
    }

    /// The length prefixes keep apart inputs that plain concatenation would
    /// join: here the namespace's last byte and the path's first unit.
    #[test]
    fn the_length_prefixes_separate_what_concatenation_joins() {
        let concatenated = |namespace: &str, path: &[u16]| {
            let mut bytes = GRANT_DOMAIN.as_bytes().to_vec();
            bytes.extend(namespace.as_bytes());
            bytes.extend(path.iter().flat_map(|unit| unit.to_le_bytes()));
            bytes
        };
        let (one, two) = (("ns", units(r"C:\a")), ("nsC\0", units(r":\a")));
        assert_eq!(concatenated(one.0, &one.1), concatenated(two.0, &two.1));
        assert_ne!(preimage(one.0, &one.1), preimage(two.0, &two.1));
        assert_ne!(
            GrantSid::derive(one.0, &one.1),
            GrantSid::derive(two.0, &two.1)
        );
        // And the domain's end from the namespace's start.
        let joined = |namespace: &str| {
            let mut bytes = b"freedom-sandbox/".to_vec();
            bytes.extend(namespace.as_bytes());
            bytes
        };
        assert_eq!(
            joined("1ipfs"),
            [GRANT_DOMAIN.as_bytes(), b"ipfs".as_slice()].concat()
        );
        assert_ne!(preimage("1ipfs", &[]), preimage("ipfs", &[]));
    }

    /// G's string form parses back to the same G, and nothing but that form
    /// parses.
    #[test]
    fn g_s_string_form_parses_back() {
        for g in [
            GrantSid::derive("ipfs", &units(IPFS_DATA)),
            GrantSid([0, 1, u32::MAX, 0x8000_0000]),
            GrantSid::from_random([0xA5; 16]),
        ] {
            let text = g.to_string();
            assert_eq!(GrantSid::parse(&text), Some(g), "{text}");
            assert_eq!(GrantSid::parse(&text).map(|g| g.to_string()), Some(text));
        }
        assert_eq!(
            GrantSid([0, 1, u32::MAX, 0x8000_0000]).to_string(),
            "S-1-9-1179796557-0-1-4294967295-2147483648"
        );
        for refused in [
            "",
            "S-1-9-1179796557-1-2-3",
            "S-1-9-1179796557-1-2-3-4-5",
            "S-1-9-1179796557-1-2-3-",
            "S-1-9-1179796557-01-2-3-4",
            "S-1-9-1179796557-+1-2-3-4",
            "S-1-9-1179796557--1-2-3-4",
            "S-1-9-1179796557-4294967296-2-3-4",
            "S-1-9-1179796557-0x1-2-3-4",
            "S-1-9-1179796558-1-2-3-4",
            "S-1-5-1179796557-1-2-3-4",
            "s-1-9-1179796557-1-2-3-4",
            " S-1-9-1179796557-1-2-3-4",
        ] {
            assert_eq!(GrantSid::parse(refused), None, "{refused:?}");
        }
    }

    /// The relaunch's cursor is a stream on the directory it names.
    #[test]
    fn the_walk_cursor_is_a_stream_on_its_directory() {
        assert_eq!(
            walk_cursor(Path::new("C:\\data\\colibri")),
            Path::new("C:\\data\\colibri:freedom-acl-walk")
        );
    }

    /// A random G reads its 16 bytes as four little-endian words.
    #[test]
    fn a_random_g_is_its_bytes() {
        let mut bytes = [0u8; 16];
        for (at, byte) in bytes.iter_mut().enumerate() {
            *byte = at as u8;
        }
        assert_eq!(
            GrantSid::from_random(bytes).sub_authorities(),
            [0x0302_0100, 0x0706_0504, 0x0B0A_0908, 0x0F0E_0D0C]
        );
        assert_ne!(GrantSid::from_random(bytes), GrantSid::from_random([0; 16]));
    }

    fn g() -> GrantSid {
        GrantSid([1, 2, 3, 4])
    }

    const G: &str = "S-1-9-1179796557-1-2-3-4";

    /// Each kind of entry's form: every one marked inherited, a file's
    /// without the inheritance flags.
    #[test]
    fn each_kind_of_entry_has_its_form() {
        let forms = Forms::spelled(&g());
        assert_eq!(forms.directory.ace, format!("(A;OICIID;0x1301df;;;{G})"));
        assert_eq!(forms.directory.label, "(ML;OICIID;NW;;;LW)");
        assert_eq!(forms.file.ace, format!("(A;ID;0x1301df;;;{G})"));
        assert_eq!(forms.file.label, "(ML;ID;NW;;;LW)");
    }

    fn write(sddl: String, dacl: bool, label: bool) -> Plan {
        Plan::Write { sddl, dacl, label }
    }

    /// `dacl` (SDDL) as the walk writes it: asking for auto-inheritance
    /// (`AR`), so Windows keeps `AI`.
    fn ar(dacl: &str) -> String {
        dacl.replacen("D:", "D:AR", 1)
    }

    /// A file's entry marked inherited goes last, and its label is added;
    /// every entry it had is kept, in order, with the DACL's flags.
    #[test]
    fn a_file_gains_the_entry_last_and_the_label() {
        let forms = Forms::spelled(&g());
        let current = "D:AI(D;;FW;;;BG)(A;;FA;;;S-1-5-21-1-2-3-1001)(A;ID;FA;;;SY)(A;ID;FA;;;BA)";
        assert_eq!(
            plan(current, &forms.file),
            Ok(write(
                format!("{}(A;ID;0x1301df;;;{G})S:(ML;ID;NW;;;LW)", ar(current)),
                true,
                true
            ))
        );
        // `AR` once, however the DACL read.
        assert_eq!(
            plan("D:ARAI(A;ID;FA;;;SY)", &forms.file),
            Ok(write(
                format!("D:ARAI(A;ID;FA;;;SY)(A;ID;0x1301df;;;{G})S:(ML;ID;NW;;;LW)"),
                true,
                true
            ))
        );
    }

    /// A directory's pre-mark: G's entry and the label, inherit-only,
    /// merged as the mark is; once there, nothing more. The mark written
    /// over it drops the pre-mark's entry and replaces its label, so a
    /// marked directory reads as if it had never had one.
    #[test]
    fn a_directory_s_premark_goes_with_its_mark() {
        let forms = Forms::spelled(&g());
        let io = format!("(A;OICIIOID;0x1301df;;;{G})");
        assert_eq!(forms.premark.ace, io);
        assert_eq!(forms.premark.label, "(ML;OICIIOID;NW;;;LW)");
        assert_eq!(forms.directory.premark.as_deref(), Some(io.as_str()));
        assert_eq!(forms.file.premark, None);
        let current = "D:AI(A;OICIID;FA;;;SY)(A;OICIID;FA;;;BA)";
        assert_eq!(
            premarking(current, &forms.premark),
            Ok(write(
                format!("{}{io}S:(ML;OICIIOID;NW;;;LW)", ar(current)),
                true,
                true
            ))
        );
        let premarked = format!("{current}{io}S:(ML;OICIIOID;NW;;;LW)");
        assert_eq!(premarking(&premarked, &forms.premark), Ok(Plan::Done));
        let mark = format!("(A;OICIID;0x1301df;;;{G})");
        assert_eq!(
            plan(&premarked, &forms.directory),
            Ok(write(
                format!("{}{mark}S:(ML;OICIID;NW;;;LW)", ar(current)),
                true,
                true
            ))
        );
        // The mark there, the pre-mark's entry still beside it: only the
        // DACL, without it.
        let both = format!("{current}{mark}{io}S:(ML;OICIID;NW;;;LW)");
        assert_eq!(
            plan(&both, &forms.directory),
            Ok(write(format!("{}{mark}", ar(current)), true, false))
        );
        let marked = format!("{current}{mark}S:(ML;OICIID;NW;;;LW)");
        assert_eq!(plan(&marked, &forms.directory), Ok(Plan::Done));
        // A file never carries one: an inherit-only entry on it is left.
        let file = format!("D:AI(A;ID;FA;;;SY){io}(A;ID;0x1301df;;;{G})S:(ML;ID;NW;;;LW)");
        assert_eq!(plan(&file, &forms.file), Ok(Plan::Done));
    }

    /// A directory's entry goes last too, after explicit and inherited
    /// entries alike, a deny among them, with the DACL's flags kept.
    #[test]
    fn a_directory_gains_the_entry_last() {
        let forms = Forms::spelled(&g());
        let ace = format!("(A;OICIID;0x1301df;;;{G})");
        for current in [
            "D:AI(A;OICIID;FA;;;SY)(A;OICIID;FA;;;BA)",
            "D:AI(D;OICI;FW;;;BG)(A;OICI;FA;;;SY)(A;OICIID;FA;;;BA)",
            "D:PAI(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)",
            "D:(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)",
        ] {
            assert_eq!(
                plan(current, &forms.directory),
                Ok(write(
                    format!("{}{ace}S:(ML;OICIID;NW;;;LW)", ar(current)),
                    true,
                    true
                )),
                "{current}"
            );
        }
    }

    /// With the entry and the label there, nothing; with one of them, only
    /// the other.
    #[test]
    fn what_is_there_is_left() {
        let forms = Forms::spelled(&g());
        let entry = format!("(A;ID;0x1301df;;;{G})");
        let done = format!("D:AI(A;ID;FA;;;SY){entry}S:(ML;ID;NW;;;LW)");
        assert_eq!(plan(&done, &forms.file), Ok(Plan::Done));
        // The label's flags in the SACL don't matter.
        let done = format!("D:AI(A;ID;FA;;;SY){entry}S:AI(ML;ID;NW;;;LW)");
        assert_eq!(plan(&done, &forms.file), Ok(Plan::Done));
        // The entry without the label: the label alone, its SACL's flags kept.
        assert_eq!(
            plan(&format!("D:AI(A;ID;FA;;;SY){entry}"), &forms.file),
            Ok(write("S:(ML;ID;NW;;;LW)".into(), false, true))
        );
        assert_eq!(
            plan(
                &format!("D:AI(A;ID;FA;;;SY){entry}S:AI(ML;ID;NW;;;ME)"),
                &forms.file
            ),
            Ok(write("S:AI(ML;ID;NW;;;LW)".into(), false, true))
        );
        // The label without the entry: the DACL alone.
        assert_eq!(
            plan("D:AI(A;ID;FA;;;SY)S:(ML;ID;NW;;;LW)", &forms.file),
            Ok(write(format!("D:ARAI(A;ID;FA;;;SY){entry}"), true, false))
        );
        // Another kind's form isn't this one's: a directory's entry on a
        // file, or an entry for another G, or with another mask.
        for other in [
            format!("(A;OICIID;0x1301df;;;{G})"),
            "(A;ID;0x1301df;;;S-1-9-1179796557-1-2-3-5)".to_owned(),
            format!("(A;ID;FA;;;{G})"),
            format!("(D;ID;0x1301df;;;{G})"),
        ] {
            let current = format!("D:AI{other}S:(ML;ID;NW;;;LW)");
            assert_eq!(
                plan(&current, &forms.file),
                Ok(write(format!("D:ARAI{other}{entry}"), true, false)),
                "{other}"
            );
        }
    }

    /// G's entry and the label count as there marked inherited or not, as a
    /// directory made later under a walked one, whose DACL lost `AI`, has
    /// them; another entry doesn't.
    #[test]
    fn the_entry_counts_marked_or_not() {
        let forms = Forms::spelled(&g());
        let unmarked_entry = format!("(A;OICI;0x1301df;;;{G})");
        let done = format!("D:(A;OICI;FA;;;SY){unmarked_entry}S:(ML;OICI;NW;;;LW)");
        assert_eq!(plan(&done, &forms.directory), Ok(Plan::Done));
        let file_done = format!("D:(A;;FA;;;SY)(A;;0x1301df;;;{G})S:(ML;;NW;;;LW)");
        assert_eq!(plan(&file_done, &forms.file), Ok(Plan::Done));
        assert_eq!(unmarked("(A;OICIID;FA;;;SY)"), "(A;OICI;FA;;;SY)");
        assert_eq!(unmarked("(A;ID;FA;;;SY)"), "(A;;FA;;;SY)");
        assert_eq!(unmarked("(ML;OICIID;NW;;;LW)"), "(ML;OICI;NW;;;LW)");
        // `ID` only as a whole flag: `CI` then `IO` is kept.
        assert_eq!(unmarked("(A;CIIO;FA;;;SY)"), "(A;CIIO;FA;;;SY)");
        // A conditional entry's expression is kept.
        assert_eq!(
            unmarked("(XA;ID;FA;;;WD;(Member_of {SID(BA)}))"),
            "(XA;;FA;;;WD;(Member_of {SID(BA)}))"
        );
        // A directory's inheritance flags still differ from a file's.
        assert_ne!(plan(&file_done, &forms.directory), Ok(Plan::Done));
    }

    /// A NULL SACL, which writing back an empty one leaves, gains the label
    /// without its `NO_ACCESS_CONTROL`.
    #[test]
    fn a_null_sacl_gains_the_label() {
        let forms = Forms::spelled(&g());
        let entry = format!("(A;ID;0x1301df;;;{G})");
        assert_eq!(
            plan(
                &format!("D:AI(A;ID;FA;;;SY){entry}S:NO_ACCESS_CONTROL"),
                &forms.file
            ),
            Ok(write("S:(ML;ID;NW;;;LW)".into(), false, true))
        );
    }

    /// Writing back reads only each part's flags: a conditional entry whose
    /// quoted text spells `NO_ACCESS_CONTROL` or `AR` still has its DACL
    /// written, with `AR`, and its entries as written. A NULL DACL isn't
    /// written; a missing or NULL SACL goes back empty.
    #[test]
    fn a_write_back_reads_only_each_part_s_flags() {
        let tricky =
            r#"(XA;;FR;;;WD;((@User.Title == "NO_ACCESS_CONTROL") || (@User.Title == "AR")))"#;
        for (before, expected) in [
            (
                format!("D:AI{tricky}(A;ID;FA;;;SY)S:(ML;;NW;;;LW)"),
                (format!("D:ARAI{tricky}(A;ID;FA;;;SY)S:(ML;;NW;;;LW)"), true),
            ),
            (
                format!("D:PAI{tricky}S:NO_ACCESS_CONTROL"),
                (format!("D:ARPAI{tricky}S:"), true),
            ),
            (format!("D:{tricky}"), (format!("D:AR{tricky}S:"), true)),
            (
                "D:ARAI(A;ID;FA;;;SY)".to_owned(),
                ("D:ARAI(A;ID;FA;;;SY)S:".to_owned(), true),
            ),
            (
                "D:NO_ACCESS_CONTROLS:(ML;;NW;;;LW)".to_owned(),
                ("S:(ML;;NW;;;LW)".to_owned(), false),
            ),
        ] {
            assert_eq!(restoring(&before), Ok(expected), "{before}");
        }
        for malformed in ["", "S:(ML;;NW;;;LW)", r#"D:AI(XA;;FA;;;WD;("a)"#] {
            assert!(restoring(malformed).is_err(), "{malformed:?}");
        }
    }

    /// A NULL DACL stays: it already grants G everything, and an entry merged
    /// into it would take that from everyone else. An empty one gains G's.
    #[test]
    fn a_null_dacl_stays_and_an_empty_one_gains_the_entry() {
        let forms = Forms::spelled(&g());
        assert_eq!(
            plan("D:NO_ACCESS_CONTROL", &forms.file),
            Ok(write("S:(ML;ID;NW;;;LW)".into(), false, true))
        );
        assert_eq!(
            plan("D:NO_ACCESS_CONTROLS:(ML;ID;NW;;;LW)", &forms.file),
            Ok(Plan::Done)
        );
        assert_eq!(
            plan("D:", &forms.file),
            Ok(write(
                format!("D:AR(A;ID;0x1301df;;;{G})S:(ML;ID;NW;;;LW)"),
                true,
                true
            ))
        );
    }

    /// A conditional entry, whose expression holds parentheses, a quoted
    /// string with a parenthesis and a colon in it, is kept as written.
    #[test]
    fn a_conditional_entry_is_kept_as_written() {
        let forms = Forms::spelled(&g());
        let conditional = r#"(XA;;FA;;;WD;((@User.Title == "a:b)") && (Member_of {SID(BA)})))"#;
        let current = format!("D:AI{conditional}(A;ID;FA;;;SY)");
        assert_eq!(
            plan(&current, &forms.file),
            Ok(write(
                format!("{}(A;ID;0x1301df;;;{G})S:(ML;ID;NW;;;LW)", ar(&current)),
                true,
                true
            ))
        );
        assert_eq!(
            sddl_entries(&current[2..]),
            Ok(("AI", vec![conditional, "(A;ID;FA;;;SY)"]))
        );
    }

    /// SDDL that doesn't parse is refused, never guessed at.
    #[test]
    fn malformed_sddl_is_refused() {
        let forms = Forms::spelled(&g());
        for current in [
            "",
            "S:(ML;ID;NW;;;LW)",
            "D:AI(A;ID;FA;;;SY",
            "D:AI(A;ID;FA;;;SY))",
            "D:AI(A;ID;FA;;;SY)x(A;ID;FA;;;BA)",
            "xD:AI(A;ID;FA;;;SY)",
            ":AI(A;ID;FA;;;SY)",
            "D:AI(A;ID;FA;;;SY)S:(ML;ID;NW;;;LW",
            r#"D:AI(XA;;FA;;;WD;("a)"#,
        ] {
            assert!(plan(current, &forms.file).is_err(), "{current:?}");
        }
    }

    /// Parts split at their letters, owner and group included.
    #[test]
    fn sddl_splits_into_its_parts() {
        assert_eq!(
            sddl_parts("O:BAG:SYD:PAI(A;;FA;;;SY)S:AI(ML;;NW;;;LW)"),
            Ok(vec![
                (b'O', "BA"),
                (b'G', "SY"),
                (b'D', "PAI(A;;FA;;;SY)"),
                (b'S', "AI(ML;;NW;;;LW)"),
            ])
        );
        assert_eq!(sddl_parts(""), Ok(Vec::new()));
    }
}
