//! The walk itself, on Windows: the rules are [`super`]'s.
//!
//! Three passes, in order:
//! 1. below each grant's directory not yet marked, every name: a file
//!    changed; a directory that has G's entry and the label skipped whole,
//!    as a walk finished it, or else listed and then changed, once
//!    everything below it was; a file with several names only counted, and
//!    the directories it is in left pending, each held open;
//! 2. each file with several names, held open (pinned) since pass 1 counted
//!    it, changed through that handle where every name was counted inside
//!    the grants, its link count read again before and after the write;
//! 3. once nothing was refused and no bound reached, each pending directory,
//!    deepest first, through the handle it is held by, then each grant's
//!    directory: its entry means the grant is done.
//!
//! **Pre-marked before it is listed.** A name made in a directory after the
//! walk listed it but before it marked it would inherit nothing for G, and
//! the confined process couldn't open it. So before the walk lists a
//! directory it pre-marks it ([`Walker::premark`]): G's entry and the label,
//! each inherit-only and marked inherited, so whatever is made in it from
//! then on inherits both in their final forms, while the directory itself
//! isn't marked until everything below it is done. A walk cut off
//! anywhere leaves it unmarked,
//! listed again by the next. Once its names are done, and just before its
//! mark, it is listed again ([`Walker::sweep`]), comparing each name and the
//! file ID the first listing gave it: a name moved in meanwhile keeps its
//! own descriptor, so a new or replaced name is taken as pass 1 takes it.
//! The rest are left unopened, uncounted, the deadline checked at each. A
//! name is noted in the first listing only once taken, so one gone at its
//! open is taken by the second. Its mark drops the pre-mark's entry. A file
//! with several names that only that second listing meets, after pass 2,
//! is left as it is, as the race model leaves a link made after the count;
//! a directory first listed after pass 2 that holds one, at any depth, isn't
//! marked, for the next walk to count its links.
//!
//! **A grant's directory already marked** has its tree verified at each
//! walk, after pass 1 of the others and before pass 2 ([`Walker::verify`]):
//! every name, at every level, opened only to read its descriptor, and
//! each directory so found marked opened pinned, as pass 1 opens one, and
//! read in turn, held while its tree is read and, where that tree gave
//! work for pass 2 or 3, until the walk ends. One lacking G's entry or the
//! label (moved in with a descriptor of its own, at any level, during an
//! earlier walk or since; or left by an earlier walk's gap), and every file
//! with several names (counted as pass 1 counts it, so pass 2 sees each
//! name inside the grants, one with this grant's entry already included),
//! is taken as pass 1 takes it, a directory pre-marked, walked whole and
//! pending as any other, under the walk's own bounds: a large subtree found
//! so can take the rest of a start, which leaves it resumable as any. The
//! rest are read and not counted; a healthy directory another program's
//! hold keeps the walk from pinning is left for a later start. A
//! directory's entries are no proof that nothing was moved into it since
//! its mark, and one made under a pre-mark inherits them without any walk
//! having listed it: the verification reaches both. Its own bounds
//! ([`Verifying`]: names checked, names listed, and time) are shared out
//! among the marked grants, each a turn, and reaching them ends a turn, not
//! the walk; every grant's turn gets at least one check and one name
//! listed. Each turn starts where the grant's last one stopped, kept
//! between starts in a small stream on the first grant's directory
//! ([`WalkOptions::cursor`]: bounded, whole records of the grants given
//! only, opened through that directory's handle; its removal, where a
//! write fails, is best effort: a stream that can be neither written nor
//! removed keeps its older place, and one that can't be written restarts
//! each verification at its start), passing over the names before it in
//! each listing. That way back costs no share of the checks
//! or names listed anew, only the turn's time and the walk's ceiling of
//! names listed, so every name is checked within a bounded number of
//! starts where a turn can reach it; a place it can't reach is reported
//! ([`super::Walked::unreached`]) and kept, and what lies past it isn't
//! verified while that lasts. A marked directory whose names would be
//! past the levels bound stops the walk unfinished, as pass 1 does.
//!
//! Every entry is opened pinned (`open_at_pinned`: no `FILE_SHARE_DELETE`,
//! and with `FILE_READ_DATA`, without which Windows doesn't count an open's
//! sharing), and the grant's directory too: while the walk holds a handle to
//! it, no other open may ask for `DELETE`, so it can't be renamed out of the
//! grant, moved, deleted or replaced at its name. A directory's handle is held while
//! everything below it is walked and until its own write, so the directories
//! on the walk's path stay where they are; a pending directory's until pass
//! 3 writes it; a file with several names through each of its names until
//! pass 2 writes it, which keeps each counted name in place (on NTFS a
//! pinned handle keeps only the name it was opened by in place, seen on
//! windows-latest). The handles held at once are those of the names taken
//! under the entries bound ([`super::MAX_ENTRIES`]), plus one per grant,
//! plus the marked directories the verification keeps for later work (its
//! own bound): two allowances, not one. An open that meets a handle another
//! process holds with `DELETE`, or without sharing reading, fails, and the
//! entry is refused, for the next walk.

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::{OsStr, OsString};
use std::fs::OpenOptions;
use std::io;
use std::ops::ControlFlow;
use std::os::windows::fs::OpenOptionsExt as _;
use std::os::windows::io::{AsHandle as _, BorrowedHandle, OwnedHandle};
use std::path::Path;
use std::time::Instant;

use fc_sys::sandbox::acl::{SecurityDescriptor, info, set_kernel_object};
use fc_sys::sandbox::process::volume_information;
use fc_sys::windows::{self as win, Create, Expect, OpenAt};

use super::{
    Form, Forms, Grant, GrantSid, Hook, Malformed, Plan, Stop, WalkOptions, Walked, plan,
    premarking, restoring, sddl_entries, sddl_parts,
};
use crate::confine::Identity;

/// `READ_CONTROL`: reading the DACL and the label.
const READ_CONTROL: u32 = 0x0002_0000;
/// `WRITE_DAC`: writing the DACL.
const WRITE_DAC: u32 = 0x0004_0000;
/// `WRITE_OWNER`: writing the label.
const WRITE_OWNER: u32 = 0x0008_0000;
/// `FILE_SHARE_READ | FILE_SHARE_WRITE`: not `FILE_SHARE_DELETE`, so what is
/// open stays at its name (the module doc).
const SHARE_NO_DELETE: u32 = 0x0000_0003;

/// Why an entry the walk opens again is refused when it isn't what it
/// was: the next walk takes it as it then is.
const CHANGED: &str = "an entry changed during the walk";

/// The step a write that its open refused is reported under.
const OPEN_TO_WRITE: &str = "opening an entry to write its DACL and label";

/// Why a write is refused whose read back doesn't show what it wrote.
const NOT_READ_BACK: &str = "an entry written, but not read back with G's entry and the label";

/// The longest a start's verification of the marked grants reads
/// ([`Walker::verify`]): every start pays it where a grant is large, so it
/// stays short, and the cursor each grant's turn starts from spreads the
/// verification of a large grant over starts.
const VERIFY_MOST: std::time::Duration = std::time::Duration::from_secs(1);

/// What an entry is opened with to change its DACL and label.
const CHANGE: u32 = READ_CONTROL | WRITE_DAC | WRITE_OWNER;
/// What it is opened with where that is refused: enough to see whether it
/// needs no change.
const READ: u32 = READ_CONTROL;

pub(super) fn walk(
    grants: &[Grant<'_>],
    options: &WalkOptions,
    hook: &mut dyn FnMut(Hook, usize, &[OsString]),
) -> Walked {
    let mut walker = Walker {
        options,
        hook,
        walked: Walked::default(),
        entries: 0,
        linked: BTreeMap::new(),
        linked_decided: false,
        pending: Vec::new(),
        gone: false,
        verifying: Verifying::default(),
        held: Vec::new(),
        deferred: 0,
        done_already: false,
        stopped_at: None,
        partial: false,
    };
    let mut tops: Vec<Option<Top>> = grants.iter().map(|grant| walker.top(grant)).collect();
    // The cursor stream is the first grant's directory's, read through the
    // handle the walk accepted it by: none where that grant is refused.
    let cursors = cursor_owner(&tops, options)
        .map(|owner| read_cursors(owner, grants, options.max_levels))
        .unwrap_or_default();
    for (index, top) in tops.iter_mut().enumerate() {
        let Some(top) = top else { continue };
        if walker.walked.stopped.is_some() {
            break;
        }
        if top.marked {
            continue;
        }
        let parent = Parent {
            grant: index,
            forms: &top.forms,
            handle: top.handle.as_handle(),
            identity: top.identity,
            level: 1,
        };
        (walker.hook)(Hook::Premark, index, &[]);
        if walker.premark(parent.handle, None, parent.forms) {
            (walker.hook)(Hook::Listing, index, &[]);
            let (_, listing) = walker.list(parent, &mut Vec::new());
            top.listing = Some(listing);
        }
    }
    // Each grant's directory an earlier walk marked: its tree verified,
    // within what the walk's work left of its bounds, each grant its turn
    // with an equal share of what is left, from where its last turn got
    // to.
    walker.begin_verifying();
    let marked: Vec<usize> = tops
        .iter()
        .enumerate()
        .filter(|(_, top)| top.as_ref().is_some_and(|top| top.marked))
        .map(|(index, _)| index)
        .collect();
    let mut reached: Vec<(String, Vec<OsString>)> = Vec::new();
    for (turn, &index) in marked.iter().enumerate() {
        let Some(Some(top)) = tops.get(index) else {
            continue;
        };
        if walker.walked.stopped.is_some() {
            break;
        }
        let parent = Parent {
            grant: index,
            forms: &top.forms,
            handle: top.handle.as_handle(),
            identity: top.identity,
            level: 1,
        };
        let key = cursor_key(&grants[index]);
        let resume = cursors.get(&key).cloned().unwrap_or_default();
        walker.begin_turn(marked.len() - turn);
        walker.stopped_at = None;
        walker.verify(parent, &mut Vec::new(), &resume);
        // Where the turn stopped (its start, where it stopped before any
        // name), or, its tree read to the end, the start.
        let stopped = walker.stopped_at.take();
        if stopped.is_some() {
            walker.walked.turns_left += 1;
        }
        let at = stopped.unwrap_or_default();
        walker.partial |= walker.walked.turns_left > 0 || !resume.is_empty();
        reached.push((key, at));
    }
    walker.decide_linked(&tops);
    walker.mark_pending(&tops);
    if walker.walked.stopped.is_none() && walker.walked.refused == 0 {
        for (index, top) in tops.iter().enumerate() {
            let Some(top) = top else { continue };
            let Some(listing) = top.listing.as_ref() else {
                continue;
            };
            let parent = Parent {
                grant: index,
                forms: &top.forms,
                handle: top.handle.as_handle(),
                identity: top.identity,
                level: 1,
            };
            // `Pending`: a file with several names in it that only this
            // listing met, after pass 2, left to the process that made it.
            if walker.sweep(parent, listing, &mut Vec::new()) != Below::Open {
                (walker.hook)(Hook::Mark, index, &[]);
                walker.change(top.handle.as_handle(), None, &top.forms.directory);
            }
            if walker.walked.stopped.is_some() {
                break;
            }
        }
    }
    let walked = &mut walker.walked;
    // Every grant's directory marked, nothing refused, no bound reached:
    // the restricted token can serve this start.
    walked.ready = walked.stopped.is_none() && walked.refused == 0;
    // And everything verified that the start knew of: no turn left
    // partway or not taken, no place out of reach, no held directory left,
    // no file with several names left unconfirmed (one of its names may be
    // inside the grants, unread, and unmarked).
    walked.finished = walked.ready
        && walked.turns_left == 0
        && walked.unreached == 0
        && walked.held_skipped == 0
        && walked.linked_unconfirmed == 0;
    // Stopped at the entries bound having changed nothing: no evidence of
    // progress (a turn's place may still have moved).
    walked.no_change_at_bound = walked.stopped == Some(Stop::Entries) && walked.changed == 0;
    if let Some(owner) = cursor_owner(&tops, options) {
        // Only the grants given keep a place, each the one it reached.
        let mut kept = cursors;
        kept.extend(reached);
        write_cursors(owner, &kept, options.fail_cursor_write);
    }
    walker.walked
}

/// The directory the cursor stream is on, as the walk accepted it: the
/// first grant's, where it passed and `options` keep a cursor.
fn cursor_owner<'t>(tops: &'t [Option<Top>], options: &WalkOptions) -> Option<BorrowedHandle<'t>> {
    match tops.first() {
        Some(Some(top)) if options.cursor => Some(top.handle.as_handle()),
        _ => None,
    }
}

/// What a start's verification reached in each marked grant, by the
/// grant's key ([`cursor_key`]): the names from the grant's directory to
/// the next name to verify, empty for its start.
type Cursors = BTreeMap<String, Vec<OsString>>;

/// The longest name a cursor's place holds, in UTF-16 code units: NTFS's
/// longest component.
const NAME_MOST: usize = 255;

/// The last component of a place that resumes inside the directory before
/// it, from its first name (its own name checked already): empty, which no
/// name is.
const INSIDE: &str = "";

/// A grant's key in the cursor stream: its G and the first eight bytes of
/// a SHA-256 of its path as given (its UTF-16 units, little-endian), so
/// grants that share one G keep places of their own.
fn cursor_key(grant: &Grant<'_>) -> String {
    use sha2::{Digest, Sha256};
    use std::os::windows::ffi::OsStrExt as _;
    let mut digest = Sha256::new();
    for unit in grant.path.as_os_str().encode_wide() {
        digest.update(unit.to_le_bytes());
    }
    let digest = digest.finalize();
    let hex: String = digest
        .iter()
        .take(8)
        .map(|byte| format!("{byte:02x}"))
        .collect();
    format!("{}/{hex}", grant.sid)
}

/// The cursor stream's line for `grant` at the names `at`: its key, a
/// space, each name in UTF-16 code units as hex, comma-separated, and the
/// newline that ends a whole record.
pub(super) fn cursor_line(grant: &Grant<'_>, at: &[&OsStr]) -> String {
    use std::os::windows::ffi::OsStrExt as _;
    let names: Vec<String> = at
        .iter()
        .map(|name| {
            name.encode_wide()
                .map(|unit| format!("{unit:04x}"))
                .collect::<String>()
        })
        .collect();
    format!("{} {}\n", cursor_key(grant), names.join(","))
}

/// The cursor stream on the directory `owner` is open on, read: at most as
/// many bytes as the `grants`' records can take (each a key and up to
/// `levels` names of [`NAME_MOST`] units), read no further; only whole
/// records (each ends with its newline) of the grants given are decoded,
/// each name no longer than a component, no more names than levels.
/// Anything else, a stream past that bound, or one that can't be read, is
/// no cursor: that grant is verified from its start.
fn read_cursors(owner: BorrowedHandle<'_>, grants: &[Grant<'_>], levels: usize) -> Cursors {
    use std::io::Read as _;
    let how = OpenAt {
        access: win::access::READ,
        create: Create::No,
        expect: Expect::Any,
        follow: false,
    };
    let Ok(stream) = win::open_stream_at(owner, OsStr::new(super::WALK_CURSOR), how) else {
        return Cursors::new();
    };
    let keys: Vec<String> = grants.iter().map(cursor_key).collect();
    let record_most = keys
        .iter()
        .map(String::len)
        .max()
        .unwrap_or(0)
        .saturating_add(2)
        .saturating_add(levels.saturating_add(2).saturating_mul(NAME_MOST * 4 + 1));
    let bound = record_most.saturating_mul(grants.len().max(1));
    let mut bytes = Vec::new();
    let read = std::fs::File::from(stream)
        .take(u64::try_from(bound).unwrap_or(u64::MAX).saturating_add(1))
        .read_to_end(&mut bytes);
    if read.is_err() || bytes.len() > bound {
        return Cursors::new();
    }
    let Ok(text) = String::from_utf8(bytes) else {
        return Cursors::new();
    };
    // Whole records only: what follows the last newline was cut off.
    let whole = text.rfind('\n').map_or("", |end| &text[..end]);
    whole
        .split('\n')
        .filter_map(|line| {
            let (key, names) = line.split_once(' ')?;
            if !keys.iter().any(|known| known == key) {
                return None;
            }
            // Each name in hex; the last alone may be empty, [`INSIDE`].
            let parts: Vec<&str> = if names.is_empty() {
                Vec::new()
            } else {
                names.split(',').collect()
            };
            let last = parts.len().saturating_sub(1);
            let names: Vec<OsString> = parts
                .iter()
                .enumerate()
                .map(|(at, part)| {
                    if part.is_empty() {
                        (at == last && at > 0).then(|| OsString::from(INSIDE))
                    } else {
                        name_of_hex(part)
                    }
                })
                .collect::<Option<Vec<OsString>>>()?;
            (names.len() <= levels.saturating_add(2)).then(|| (key.to_owned(), names))
        })
        .collect()
}

/// `cursors` written to the cursor stream on the directory `owner` is open
/// on, whole; where every grant's place is its start, the stream is
/// removed, so a walk that finishes leaves nothing behind. A write that
/// fails removes it too: a stream cut off reads as no cursor, and so does
/// none, and the next start verifies from each grant's start.
fn write_cursors(owner: BorrowedHandle<'_>, cursors: &Cursors, fail: bool) {
    use std::io::Write as _;
    use std::os::windows::ffi::OsStrExt as _;
    let remove = || {
        let how = OpenAt {
            access: win::access::DELETE,
            create: Create::No,
            expect: Expect::Any,
            follow: false,
        };
        if let Ok(stream) = win::open_stream_at(owner, OsStr::new(super::WALK_CURSOR), how) {
            let _ = win::delete(stream.as_handle());
        }
    };
    if cursors.values().all(Vec::is_empty) {
        remove();
        return;
    }
    let mut text = String::new();
    for (key, names) in cursors {
        let spelled: Vec<String> = names
            .iter()
            .map(|name| {
                name.encode_wide()
                    .map(|unit| format!("{unit:04x}"))
                    .collect::<String>()
            })
            .collect();
        text.push_str(key);
        text.push(' ');
        text.push_str(&spelled.join(","));
        text.push('\n');
    }
    let how = OpenAt {
        access: win::access::READ | win::access::WRITE,
        create: Create::IfMissing,
        expect: Expect::Any,
        follow: false,
    };
    let written =
        win::open_stream_at(owner, OsStr::new(super::WALK_CURSOR), how).and_then(|stream| {
            if fail {
                return Err(io::Error::other("the test seam: the cursor's write failed"));
            }
            let mut file = std::fs::File::from(stream);
            file.set_len(0)?;
            file.write_all(text.as_bytes())
        });
    if written.is_err() {
        remove();
    }
}

/// A name spelled as [`cursor_line`] spells it, no longer than a component.
fn name_of_hex(hex: &str) -> Option<OsString> {
    use std::os::windows::ffi::OsStringExt as _;
    if !hex.len().is_multiple_of(4) || hex.len() / 4 > NAME_MOST || !hex.is_ascii() {
        return None;
    }
    let units = (0..hex.len())
        .step_by(4)
        .map(|at| u16::from_str_radix(&hex[at..at + 4], 16).ok())
        .collect::<Option<Vec<u16>>>()?;
    Some(OsString::from_wide(&units))
}

struct Walker<'o> {
    options: &'o WalkOptions,
    /// The test seam (`walk_with_hook`): a no-op otherwise.
    hook: &'o mut dyn FnMut(Hook, usize, &[OsString]),
    walked: Walked,
    /// The names read so far, below every grant's directory.
    entries: u64,
    /// The files with several names met so far, by identity.
    linked: BTreeMap<Identity, Linked>,
    /// Pass 2 has decided them: a file with several names met after it is
    /// one made during the walk, and a directory holding one can't be
    /// pending.
    linked_decided: bool,
    /// The directories done below but for a file with several names, each
    /// before the directory that holds it, each held open until pass 3.
    pending: Vec<Pending>,
    /// The name [`Walker::visit`] last took, at the level it returned
    /// from, was gone when it was opened.
    gone: bool,
    /// The verification of the grants marked by an earlier walk.
    verifying: Verifying,
    /// The marked directories a verification read whose trees gave work
    /// that waits for pass 2 or 3 (a file with several names counted, a
    /// pending directory): each held open (pinned) until the walk ends, so
    /// it can't leave the grant before that work is done.
    held: Vec<OwnedHandle>,
    /// How much such work there is: files' names counted, directories
    /// pending.
    deferred: u64,
    /// The name [`Walker::visit`] last took was done already: not a name
    /// the entries bound counts.
    done_already: bool,
    /// Where the current verification turn stopped: the names from the
    /// grant's directory to the next to verify.
    stopped_at: Option<Vec<OsString>>,
    /// Some grant's tree wasn't read whole this start: a verification turn
    /// started past its start or stopped before its end, or a healthy
    /// directory another program holds was left. A file with several names
    /// whose names weren't all counted may then have the rest inside.
    partial: bool,
}

/// The verification of the grants an earlier walk marked
/// ([`Walker::verify`]): its own bounds, reaching any of which ends a
/// grant's turn and not the walk, shared out among the marked grants.
#[derive(Default)]
struct Verifying {
    /// The names it has newly checked: descriptors read.
    reads: u64,
    /// The names its listings have newly given.
    listed: u64,
    /// Every name its listings have given, those passed over on the way
    /// back to a turn's place included: at most [`LISTED_PER_READ`] times
    /// [`WalkOptions::max_entries`] in a walk.
    listed_all: u64,
    /// Names listed kept back for the grants after the current one.
    reserve: u64,
    /// The walk's ceiling of names listed, set at the first turn.
    ceiling: u64,
    /// When it ends: halfway from its start to the walk's deadline, so the
    /// work it finds, and the passes after it, keep the rest, and
    /// [`VERIFY_MOST`] after its start at most.
    until: Option<Instant>,
    /// The current grant's turn: its share of each bound, and whether it
    /// has reached one.
    turn_reads: u64,
    turn_listed: u64,
    turn_until: Option<Instant>,
    turn_over: bool,
}

/// The listings a start's verification reads, as a multiple of the names
/// it checks ([`WalkOptions::max_entries`]): a listing passes over the names
/// before where the last turn got to, which costs far less than a check.
const LISTED_PER_READ: u64 = 10;

/// How everything below a directory went.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Below {
    /// Every entry has G's entry and the label, or was skipped: the directory
    /// may be marked.
    Done,
    /// The same, but for a file with several names, decided once every grant
    /// has been walked: the directory is marked after it.
    Pending,
    /// Something was refused, or the walk stopped: the directory stays as it
    /// is, for the next walk.
    Open,
}

/// What [`Walker::change`] did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Changed {
    /// It had G's entry and the label: skipped.
    Already,
    /// Written, and read back with both.
    Written,
    /// Refused: not opened to write, not written, or written but not read
    /// back with both (then written back as it was).
    Refused,
    /// The deadline or the test seam came before the write.
    Stopped,
}

/// A file with several names, decided once every grant has been walked,
/// held open (pinned) through each of its names pass 1 counts until pass 2
/// writes it: none of those names can be renamed or deleted meanwhile. One
/// handle wouldn't do: on NTFS a pinned handle keeps only the name it was
/// opened by in place (seen on windows-latest).
struct Linked {
    /// Its link count, as it read when met.
    links: u32,
    /// Its names counted inside the grants: each directory's identity, and
    /// the name in it.
    names: BTreeSet<(Identity, OsString)>,
    /// The grants it was met in, each once, with the names from that grant's
    /// directory of the first of its names met there (for the test seam).
    grants: Vec<(usize, Vec<OsString>)>,
    /// A handle for each name counted, the first written through, and why
    /// opening that one to write was refused, if it was.
    handles: Vec<OwnedHandle>,
    denied: Option<io::Error>,
}

/// A pending directory, held open (pinned) until pass 3 writes it.
struct Pending {
    grant: usize,
    /// Its names from its grant's directory, for the test seam.
    names: Vec<OsString>,
    handle: OwnedHandle,
    identity: Identity,
    /// The level of the names in it.
    level: usize,
    /// Its names and file IDs as pass 1 listed them ([`Walker::sweep`]).
    listing: Listing,
    /// Why opening it to write was refused, if it was.
    denied: Option<io::Error>,
}

/// A grant's directory, open to change (pinned), or, marked already, open
/// to read its names.
struct Top {
    handle: OwnedHandle,
    identity: Identity,
    forms: Forms,
    /// Marked by an earlier walk: its tree is verified, and it isn't
    /// written.
    marked: bool,
    /// Its names and file IDs as pass 1 listed them, once pre-marked and
    /// listed: the grant's directory is marked only then.
    listing: Option<Listing>,
}

/// A directory's names as a listing gave them, each with its file ID (0
/// where the file system gives none).
type Listing = BTreeMap<OsString, u64>;

/// The directory a name is listed in.
#[derive(Clone, Copy)]
struct Parent<'a> {
    /// Its grant's index.
    grant: usize,
    forms: &'a Forms,
    handle: BorrowedHandle<'a>,
    identity: Identity,
    /// The level of the names in it: 1 in the grant's directory.
    level: usize,
}

/// What a verification found of a directory in a marked one.
enum Marked {
    /// Marked: held open (pinned), with its identity.
    Yes(OwnedHandle, Identity),
    /// Marked, as its descriptor alone shows, but another program's hold
    /// refuses the open that pins it: not read this start.
    Held,
    /// Not marked, or not a directory, or not to be told so.
    No,
}

/// An entry opened by name, pinned.
enum Opened {
    /// To change.
    Change(OwnedHandle),
    /// Only to read, opening to change being refused, with why.
    Read(OwnedHandle, io::Error),
    /// Nothing there any more.
    Gone,
    Refused(io::Error),
}

impl Walker<'_> {
    /// Opens `grant`'s directory, by its path, never following a reparse
    /// point there: `Some` if it is to be walked, or, marked already
    /// (skipped), its tree verified; `None` on a volume without persistent
    /// ACLs, or refused.
    fn top(&mut self, grant: &Grant<'_>) -> Option<Top> {
        let forms = match spelled_by_windows(&grant.sid) {
            Ok(forms) => forms,
            Err(error) => {
                self.refuse("spelling G's entry through SDDL", &error);
                return None;
            }
        };
        let (handle, denied) = match open_top(grant.path, CHANGE) {
            Ok(handle) => (handle, None),
            Err(denied) if denied.kind() == io::ErrorKind::PermissionDenied => {
                match open_top(grant.path, READ) {
                    Ok(handle) => (handle, Some(denied)),
                    Err(error) => {
                        self.refuse("opening a grant's directory", &error);
                        return None;
                    }
                }
            }
            Err(error) => {
                self.refuse("opening a grant's directory", &error);
                return None;
            }
        };
        match win::file_information(handle.as_handle()) {
            Ok(found) if found.directory() && !found.reparse_point() => {}
            Ok(found) => {
                self.refuse_because(format!(
                    "a grant's directory: {}",
                    if found.reparse_point() {
                        "a reparse point, not followed"
                    } else {
                        "not a directory"
                    }
                ));
                return None;
            }
            Err(error) => {
                self.refuse("reading a grant's directory's attributes", &error);
                return None;
            }
        }
        match volume_information(handle.as_handle()) {
            Ok(volume) if !volume.persistent_acls() => {
                self.walked.without_acls += 1;
                return None;
            }
            Ok(_) => {}
            Err(error) => {
                self.refuse("reading a grant's volume", &error);
                return None;
            }
        }
        let identity = match identity(handle.as_handle()) {
            Ok(identity) => identity,
            Err(error) => {
                self.refuse("reading a grant's directory's identity", &error);
                return None;
            }
        };
        match decide(handle.as_handle(), &forms.directory) {
            Ok(Plan::Done) => {
                self.walked.skipped += 1;
                Some(Top {
                    handle,
                    identity,
                    forms,
                    marked: true,
                    listing: None,
                })
            }
            Ok(Plan::Write { .. }) => match denied {
                Some(denied) => {
                    self.refuse(OPEN_TO_WRITE, &denied);
                    None
                }
                None => Some(Top {
                    handle,
                    identity,
                    forms,
                    marked: false,
                    listing: None,
                }),
            },
            Err(why) => {
                self.refuse_because(why);
                None
            }
        }
    }

    /// Every name in `parent`'s directory, and below it, and how that went;
    /// and the names and file IDs it listed, for [`Walker::sweep`].
    fn list(&mut self, parent: Parent<'_>, path: &mut Vec<OsString>) -> (Below, Listing) {
        let refused = self.walked.refused;
        let mut pending = false;
        let mut listing = Listing::new();
        let listed = win::visit_dir(parent.handle, &mut |name, attributes| {
            // Noted only once taken: a name gone at its open, and back
            // with the same file ID by the second listing, is taken then.
            self.gone = false;
            let flow = self.entry(parent, name.clone(), attributes, path, &mut pending);
            if flow.is_continue() && !self.gone {
                listing.insert(name, attributes.file_id);
            }
            flow
        });
        if let Err(error) = listed {
            self.refuse("listing a directory", &error);
        }
        let below = if self.walked.stopped.is_some() || self.walked.refused > refused {
            Below::Open
        } else if pending {
            Below::Pending
        } else {
            Below::Done
        };
        (below, listing)
    }

    /// Lists the directory `dir` is again, once its names are done and just
    /// before its mark, and takes each name the `listing` didn't give, or
    /// gave another file ID, as pass 1 takes a name: one made meanwhile
    /// inherited the pre-mark and is skipped, one moved in keeps its own
    /// descriptor and is changed. The rest aren't opened or counted again
    /// (the entries bound is of names taken), but the deadline is checked
    /// at each. How that went: `Done` if the directory may be marked now;
    /// `Pending` for a file with several names in it, counted before pass 2,
    /// or after it met and left to the process that made it.
    fn sweep(&mut self, dir: Parent<'_>, listing: &Listing, path: &mut Vec<OsString>) -> Below {
        let refused = self.walked.refused;
        let mut pending = false;
        let listed = win::visit_dir(dir.handle, &mut |name, attributes| {
            let known = listing
                .get(&name)
                .is_some_and(|id| *id != 0 && *id == attributes.file_id);
            if known {
                if self.walked.stopped.is_some() {
                    return ControlFlow::Break(());
                }
                if self.past_deadline() {
                    return self.stop(Stop::Budget);
                }
                return ControlFlow::Continue(());
            }
            self.entry(dir, name, attributes, path, &mut pending)
        });
        if let Err(error) = listed {
            self.refuse("listing a directory again", &error);
        }
        if self.walked.stopped.is_some() || self.walked.refused > refused {
            Below::Open
        } else if pending {
            Below::Pending
        } else {
            Below::Done
        }
    }

    /// The verification's bounds, from now: the names it checks are
    /// [`WalkOptions::max_entries`] at most, counted apart from the walk's,
    /// or one per marked grant where those are more; the names its
    /// listings give are the walk's ceiling ([`LISTED_PER_READ`] times
    /// `max_entries`, or two per marked grant where that is more), and one
    /// more where a turn meets its place on the last name its share lists
    /// ([`Walker::verify`]); and, with a deadline, it ends halfway to it,
    /// after [`VERIFY_MOST`] at most.
    fn begin_verifying(&mut self) {
        let now = Instant::now();
        self.verifying = Verifying {
            until: self.options.deadline.map(|deadline| {
                now + (deadline.saturating_duration_since(now) / 2).min(VERIFY_MOST)
            }),
            ..Verifying::default()
        };
    }

    /// A grant's turn, `left` grants (this one included) still to verify:
    /// an equal share of what is left of each bound.
    fn begin_turn(&mut self, left: usize) {
        let left = u64::try_from(left).unwrap_or(u64::MAX).max(1);
        let now = Instant::now();
        let most_listed = self.options.max_entries.saturating_mul(LISTED_PER_READ);
        let v = &mut self.verifying;
        // The walk's ceiling of names listed: ten per name it may check, or
        // two for each marked grant, where that is more, so each turn can
        // take a name and see the next.
        if v.ceiling == 0 {
            v.ceiling = most_listed.max(left.saturating_mul(2));
        }
        // An equal share of what is left, no more than leaves what each
        // grant after this one needs (a check, two names listed), and at
        // least one of each: every grant gets a turn, and the names listed
        // stay within the ceiling (one past it at most: a place met on a
        // turn's last name is checked). On the first turn of a start whose
        // ceiling is two per grant, that share is two names listed: a name
        // taken and the next seen, or, resuming, the name before the place
        // passed and the place. The names checked can pass `max_entries`
        // only where the marked grants are more: one each.
        let share = |most: u64, spent: u64, reserve: u64| {
            let rest = most.saturating_sub(spent);
            (rest / left)
                .max(1)
                .min(rest.saturating_sub(reserve).max(1))
        };
        v.turn_reads = v.reads + share(self.options.max_entries, v.reads, left - 1);
        v.reserve = (left - 1).saturating_mul(2);
        v.turn_listed = v.listed + share(v.ceiling, v.listed_all, v.reserve);
        v.turn_until = v.until.map(|until| {
            now + until.saturating_duration_since(now) / u32::try_from(left).unwrap_or(u32::MAX)
        });
        v.turn_over = false;
    }

    /// Whether the current grant's turn has reached a bound: its share of
    /// names newly checked or listed, its time, or the walk's ceiling of
    /// names listed.
    fn turn_over(&mut self) -> bool {
        let v = &mut self.verifying;
        if !v.turn_over {
            let past = v.turn_until.is_some_and(|until| Instant::now() >= until);
            v.turn_over = past
                || v.reads >= v.turn_reads
                || v.listed >= v.turn_listed
                || v.listed_all >= v.ceiling.saturating_sub(v.reserve);
        }
        v.turn_over
    }

    /// Whether the walk back to a turn's place has reached a bound: its
    /// time, or the walk's ceiling of names listed. The way back costs no
    /// share of names checked or listed anew.
    fn way_back_over(&mut self) -> bool {
        let v = &self.verifying;
        let past = v.turn_until.is_some_and(|until| Instant::now() >= until);
        if past || v.listed_all >= v.ceiling.saturating_sub(v.reserve) {
            self.verifying.turn_over = true;
        }
        self.verifying.turn_over
    }

    /// Whether a turn's place, met on the way back, may be checked: the
    /// turn's time and its share of names checked, but not the names
    /// listed, as the name is listed already. A place met on the last name
    /// the turn may list is so checked, and the next name, if any, is the
    /// next place: one name past the ceiling at most, as each later turn's
    /// limit is two past this one's.
    fn place_over(&mut self) -> bool {
        let v = &mut self.verifying;
        if !v.turn_over {
            let past = v.turn_until.is_some_and(|until| Instant::now() >= until);
            v.turn_over = past || v.reads >= v.turn_reads;
        }
        v.turn_over
    }

    /// The turn stopped at `names` (the names from the grant's directory to
    /// the next to verify), where none stopped it deeper.
    fn stop_turn_at(&mut self, names: Vec<OsString>) {
        if self.stopped_at.is_none() {
            self.stopped_at = Some(names);
        }
    }

    /// A marked grant's tree below `dir`, verified at every level: each name
    /// opened only to read its descriptor, and each directory so found
    /// marked opened pinned, as pass 1 opens one, and read in turn, held
    /// while its tree is read (and, where that tree gave work for pass 2 or
    /// 3, until the walk ends), so it can't leave the grant while anything
    /// below it is changed. A name lacking G's entry or the label (moved in
    /// with a descriptor of its own, at any level, during an earlier walk
    /// or since, or left by an earlier walk's gap), a file with several
    /// names (counted as pass 1 counts it, healthy or not, so pass 2 sees
    /// every name inside the grants), or one that can't be read so, is
    /// taken as pass 1 takes it. The rest are read and not counted. A
    /// healthy directory another program holds is left for a later start.
    /// The grant's turn ([`Walker::begin_turn`]) ends it, not the walk, and
    /// records where (`stopped_at`). `resume`: the names from `dir` to where
    /// the last turn stopped: the listing passes over the names before it
    /// (each counted as listed), and where it isn't found any more, the
    /// directory is read from its start.
    fn verify(&mut self, dir: Parent<'_>, path: &mut Vec<OsString>, resume: &[OsString]) {
        // A place inside this directory, from its first name, is its start.
        let resume: &[OsString] = match resume {
            [inside] if inside.is_empty() => &[],
            resume => resume,
        };
        let mut found = resume.is_empty();
        for pass in 0..2 {
            if self.walked.stopped.is_some() {
                return;
            }
            let over = if found {
                self.turn_over()
            } else {
                self.way_back_over()
            };
            if over {
                let mut at = path.clone();
                if found {
                    // Stopped before listing this directory, its own name
                    // checked: the next turn resumes inside it, from its
                    // first name ([`INSIDE`]), not at its name again.
                    if !at.is_empty() {
                        at.push(OsString::from(INSIDE));
                    }
                } else {
                    self.walked.unreached += 1;
                    at.extend(resume.iter().cloned());
                }
                self.stop_turn_at(at);
                return;
            }
            let listed = win::visit_dir(dir.handle, &mut |name, attributes| {
                self.verifying.listed_all += 1;
                if self.walked.stopped.is_some() {
                    return ControlFlow::Break(());
                }
                if !found {
                    if resume.first() == Some(&name) {
                        found = true;
                        // An ancestor on the place's path, verified at an
                        // earlier start, is walked through, not checked
                        // anew.
                        if resume.len() > 1 {
                            return self.verify_name(
                                dir,
                                name,
                                attributes,
                                path,
                                &resume[1..],
                                false,
                            );
                        }
                        // The place itself, the next name to check: met on
                        // a name the turn could list, it is checked within
                        // the turn's share of checks and time, whatever the
                        // names listed ([`Walker::place_over`]).
                        if self.place_over() {
                            let mut at = path.clone();
                            at.push(name);
                            self.stop_turn_at(at);
                            return ControlFlow::Break(());
                        }
                        self.verifying.listed += 1;
                        return self.verify_name(dir, name, attributes, path, &[], true);
                    }
                    // On the way back to the turn's place: a bound reached
                    // here leaves the place as it was, unreached.
                    if self.way_back_over() {
                        let mut at = path.clone();
                        at.extend(resume.iter().cloned());
                        self.stop_turn_at(at);
                        self.walked.unreached += 1;
                        return ControlFlow::Break(());
                    }
                    return ControlFlow::Continue(());
                }
                // The share checked before the name is counted: a share of
                // one takes one name.
                if self.turn_over() {
                    let mut at = path.clone();
                    at.push(name);
                    self.stop_turn_at(at);
                    return ControlFlow::Break(());
                }
                self.verifying.listed += 1;
                self.verify_name(dir, name, attributes, path, &[], true)
            });
            if let Err(error) = listed {
                self.refuse("listing a marked directory", &error);
                return;
            }
            // Read from where the last turn stopped to the end, or, that
            // name gone, from the start too.
            if found || pass == 1 || self.stopped_at.is_some() {
                return;
            }
            found = true;
        }
    }

    /// One name of a marked directory, verified ([`Walker::verify`]).
    /// `checked`: a name newly checked, counted against the turn's share; a
    /// directory walked through on the way back to a turn's place isn't.
    fn verify_name(
        &mut self,
        dir: Parent<'_>,
        name: OsString,
        listed: win::Attributes,
        path: &mut Vec<OsString>,
        resume: &[OsString],
        checked: bool,
    ) -> ControlFlow<()> {
        if checked {
            self.verifying.reads += 1;
        }
        if listed.reparse_point() {
            return ControlFlow::Continue(());
        }
        if listed.directory() {
            match self.marked_directory(dir, &name) {
                Marked::Yes(handle, _) if dir.level >= self.options.max_levels => {
                    // Its names would be past the levels bound: a directory
                    // holding any can't be verified, and the walk says so,
                    // as pass 1 does.
                    let mut any = false;
                    let probed = win::visit_dir(handle.as_handle(), &mut |_, _| {
                        any = true;
                        ControlFlow::Break(())
                    });
                    if let Err(error) = probed {
                        self.refuse("listing a marked directory at the levels bound", &error);
                        return ControlFlow::Continue(());
                    }
                    if any {
                        return self.stop(Stop::Levels);
                    }
                    return ControlFlow::Continue(());
                }
                Marked::Yes(handle, identity) => {
                    let deferred = self.deferred;
                    path.push(name);
                    let child = Parent {
                        grant: dir.grant,
                        forms: dir.forms,
                        handle: handle.as_handle(),
                        identity,
                        level: dir.level + 1,
                    };
                    self.verify(child, path, resume);
                    path.pop();
                    if self.deferred > deferred {
                        self.held.push(handle);
                    }
                    return if self.walked.stopped.is_some() || self.stopped_at.is_some() {
                        ControlFlow::Break(())
                    } else {
                        ControlFlow::Continue(())
                    };
                }
                Marked::Held => {
                    self.partial = true;
                    self.walked.held_skipped += 1;
                    return ControlFlow::Continue(());
                }
                Marked::No => {}
            }
        } else if self.file_done(dir, &name) {
            return ControlFlow::Continue(());
        }
        path.push(name.clone());
        (self.hook)(Hook::Repair, dir.grant, path);
        if self.budget(dir).is_break() {
            self.stop_turn_at(path.clone());
            path.pop();
            return ControlFlow::Break(());
        }
        let at = path.clone();
        path.pop();
        let mut pending = false;
        let flow = self.visit(dir, name, listed, path, &mut pending);
        // Stopped while taking it: the next turn starts at it again.
        if self.walked.stopped.is_some() {
            self.stop_turn_at(at);
        }
        flow
    }

    /// The directory `name` in `dir`'s, opened pinned, as pass 1 opens one,
    /// to read its descriptor and list it, where it is a directory (no
    /// reparse point) with G's entry and the label in a directory's form;
    /// [`Marked::Held`] where another program's hold refuses that open but
    /// its descriptor, read through a handle that asks for nothing else,
    /// is done; [`Marked::No`] otherwise: pass 1 then tells.
    fn marked_directory(&self, dir: Parent<'_>, name: &OsStr) -> Marked {
        let how = OpenAt {
            access: READ | win::access::ATTRIBUTES,
            create: Create::No,
            expect: Expect::Directory,
            follow: false,
        };
        let Ok(handle) = win::open_at_pinned(dir.handle, name, how) else {
            let unpinned = OpenAt {
                access: READ,
                create: Create::No,
                expect: Expect::Any,
                follow: false,
            };
            let done = win::open_at(dir.handle, name, unpinned).is_ok_and(|handle| {
                matches!(
                    decide(handle.as_handle(), &dir.forms.directory),
                    Ok(Plan::Done)
                )
            });
            return if done { Marked::Held } else { Marked::No };
        };
        match win::file_information(handle.as_handle()) {
            Ok(found) if found.directory() && !found.reparse_point() => {}
            _ => return Marked::No,
        }
        if !matches!(
            decide(handle.as_handle(), &dir.forms.directory),
            Ok(Plan::Done)
        ) {
            return Marked::No;
        }
        match identity(handle.as_handle()) {
            Ok(identity) => Marked::Yes(handle, identity),
            Err(_) => Marked::No,
        }
    }

    /// Whether the file `name` in `dir`'s directory needs nothing: G's entry
    /// and the label in a file's form, read through a handle that only reads
    /// its descriptor and attributes, and one name only. A file with several
    /// names is pass 1's to count, whatever its descriptor holds; one that
    /// can't be read so, pass 1's to tell.
    fn file_done(&self, dir: Parent<'_>, name: &OsStr) -> bool {
        let how = OpenAt {
            access: READ | win::access::ATTRIBUTES,
            create: Create::No,
            expect: Expect::Any,
            follow: false,
        };
        let Ok(handle) = win::open_at(dir.handle, name, how) else {
            return false;
        };
        matches!(win::file_information(handle.as_handle()), Ok(found) if found.links <= 1)
            && matches!(decide(handle.as_handle(), &dir.forms.file), Ok(Plan::Done))
    }

    /// Pre-marks the directory `handle` is open on (`forms`' pre-mark),
    /// unless it has the pre-mark already: whether it may be listed now.
    /// The deadline stops it before the write; one opened only to read is
    /// refused, as its mark would be.
    fn premark(
        &mut self,
        handle: BorrowedHandle<'_>,
        denied: Option<&io::Error>,
        forms: &Forms,
    ) -> bool {
        if self.past_deadline() {
            self.walked.stopped = Some(Stop::Budget);
            return false;
        }
        let planned = read(handle).and_then(|current| {
            premarking(&current, &forms.premark)
                .map_err(|Malformed(why)| format!("an entry's DACL and label: {why}"))
        });
        match (planned, denied) {
            (Ok(Plan::Done), _) => true,
            (Ok(Plan::Write { .. }), Some(denied)) => {
                self.refuse(OPEN_TO_WRITE, denied);
                false
            }
            (Ok(Plan::Write { sddl, dacl, label }), None) => {
                match write(handle, &sddl, dacl, label) {
                    Ok(()) => true,
                    Err(error) => {
                        self.refuse("pre-marking a directory", &error);
                        false
                    }
                }
            }
            (Err(why), _) => {
                self.refuse_because(why);
                false
            }
        }
    }

    /// One name in `parent`'s directory, as it was listed: a file changed; a
    /// directory skipped whole if it has G's entry and the label, or else
    /// listed, then changed once everything below it has them (held open
    /// until then); a file with several names counted (and `pending` set).
    fn entry(
        &mut self,
        parent: Parent<'_>,
        name: OsString,
        listed: win::Attributes,
        path: &mut Vec<OsString>,
        pending: &mut bool,
    ) -> ControlFlow<()> {
        if self.budget(parent).is_break() {
            return ControlFlow::Break(());
        }
        self.done_already = false;
        let flow = self.visit(parent, name, listed, path, pending);
        // A name done already (by an earlier walk, or gone, or a reparse
        // point) isn't a name the entries bound counts: a walk that resumes
        // a wide directory goes past what the last one did.
        if self.done_already {
            self.entries = self.entries.saturating_sub(1);
        }
        flow
    }

    /// One more name read in `parent`'s directory, within the walk's
    /// bounds: the deadline, the entries and the levels, which every name
    /// taken counts against, whichever listing reads it, until it turns
    /// out done already ([`Walker::entry`]).
    fn budget(&mut self, parent: Parent<'_>) -> ControlFlow<()> {
        if self.walked.stopped.is_some() {
            return ControlFlow::Break(());
        }
        if self.past_deadline() {
            return self.stop(Stop::Budget);
        }
        self.entries += 1;
        if self.entries > self.options.max_entries {
            return self.stop(Stop::Entries);
        }
        if parent.level > self.options.max_levels {
            return self.stop(Stop::Levels);
        }
        ControlFlow::Continue(())
    }

    /// [`Walker::entry`] once the name is counted.
    fn visit(
        &mut self,
        parent: Parent<'_>,
        name: OsString,
        listed: win::Attributes,
        path: &mut Vec<OsString>,
        pending: &mut bool,
    ) -> ControlFlow<()> {
        if listed.reparse_point() {
            self.reparse_point();
            self.done_already = true;
            return ControlFlow::Continue(());
        }
        let (handle, denied) = match open(parent.handle, &name) {
            Opened::Change(handle) => (handle, None),
            Opened::Read(handle, denied) => (handle, Some(denied)),
            Opened::Gone => {
                self.gone = true;
                self.done_already = true;
                self.walked.skipped += 1;
                return ControlFlow::Continue(());
            }
            Opened::Refused(error) => {
                self.refuse("opening an entry", &error);
                return ControlFlow::Continue(());
            }
        };
        let found = match win::file_information(handle.as_handle()) {
            Ok(found) => found,
            Err(error) => {
                self.refuse("reading an entry's attributes", &error);
                return ControlFlow::Continue(());
            }
        };
        // Listed as something else: replaced meanwhile by a reparse point.
        if found.reparse_point() {
            self.reparse_point();
            self.done_already = true;
            return ControlFlow::Continue(());
        }
        if found.directory() {
            let identity = match identity(handle.as_handle()) {
                Ok(identity) => identity,
                Err(error) => {
                    self.refuse("reading a directory's identity", &error);
                    return ControlFlow::Continue(());
                }
            };
            // Marked only after everything below it: a walk finished it.
            match decide(handle.as_handle(), &parent.forms.directory) {
                Ok(Plan::Done) => {
                    self.walked.skipped += 1;
                    self.done_already = true;
                    // Its names aren't counted: a file with several names
                    // may have one in it.
                    self.partial = true;
                    return ControlFlow::Continue(());
                }
                Ok(Plan::Write { .. }) => {}
                Err(why) => {
                    self.refuse_because(why);
                    return ControlFlow::Continue(());
                }
            }
            // Pre-marked before it is listed, so what is made in it from
            // now on inherits G's entry and the label.
            path.push(name);
            (self.hook)(Hook::Premark, parent.grant, path);
            if !self.premark(handle.as_handle(), denied.as_ref(), parent.forms) {
                path.pop();
                return if self.walked.stopped.is_some() {
                    ControlFlow::Break(())
                } else {
                    ControlFlow::Continue(())
                };
            }
            (self.hook)(Hook::Listing, parent.grant, path);
            let child = Parent {
                grant: parent.grant,
                forms: parent.forms,
                handle: handle.as_handle(),
                identity,
                level: parent.level + 1,
            };
            let deferred = self.deferred;
            let (below, listing) = self.list(child, path);
            let below = match below {
                Below::Done => {
                    (self.hook)(Hook::DirectoryWrite, parent.grant, path);
                    self.sweep(child, &listing, path)
                }
                below => below,
            };
            match below {
                Below::Done => {
                    (self.hook)(Hook::Mark, parent.grant, path);
                    self.change(handle.as_handle(), denied.as_ref(), &parent.forms.directory);
                }
                // A file with several names below it, met after pass 2: one
                // made during the walk. Left unmarked, for the next walk.
                Below::Pending if self.linked_decided => {
                    self.refuse_because(format!(
                        "{CHANGED}: a directory made during the walk holds a file with several names"
                    ));
                }
                Below::Pending => {
                    *pending = true;
                    self.deferred += 1;
                    self.pending.push(Pending {
                        grant: parent.grant,
                        names: path.clone(),
                        handle,
                        identity,
                        level: parent.level + 1,
                        listing,
                        denied,
                    });
                }
                // Refused or stopped below: not marked; but a file with
                // several names counted below it is still pass 2's, and this
                // directory stays held while that work waits.
                Below::Open => {
                    if self.deferred > deferred {
                        self.held.push(handle);
                    }
                }
            }
            path.pop();
            // Its own open found it: what its names' opens found isn't its.
            self.gone = false;
            self.done_already = false;
        } else if found.links > 1 && self.linked_decided {
            // Met after pass 2 decided the files with several names: left as
            // it is, and its directory pending, which after pass 2 means
            // this: one listed before pass 2 (a grant's, or a pending one)
            // is marked, the file a link made during the walk, left to the
            // process that made it, as the race model leaves one; one first
            // listed since (moved in, with its links maybe older than the
            // walk) stays unmarked, for the next walk to count them.
            *pending = true;
            self.walked.skipped += 1;
        } else if found.links > 1 {
            *pending = true;
            match identity(handle.as_handle()) {
                Ok(identity) => {
                    let names = (found.links, name, path.as_slice());
                    self.count(parent, identity, names, handle, denied);
                }
                Err(error) => self.refuse("reading a file's identity", &error),
            }
        } else {
            let changed = self.change(handle.as_handle(), denied.as_ref(), &parent.forms.file);
            self.done_already = changed == Changed::Already;
        }
        if self.walked.stopped.is_some() {
            ControlFlow::Break(())
        } else {
            ControlFlow::Continue(())
        }
    }

    /// Counts the name `name` of the file `identity`, which has `links`
    /// names, in `parent`'s directory (`names`: the link count, the name, and
    /// the names to its directory), keeping the handle it was opened by
    /// through that name, pinned, until pass 2.
    fn count(
        &mut self,
        parent: Parent<'_>,
        identity: Identity,
        names: (u32, OsString, &[OsString]),
        handle: OwnedHandle,
        denied: Option<io::Error>,
    ) {
        let (links, name, path) = names;
        self.deferred += 1;
        let file = match self.linked.entry(identity) {
            std::collections::btree_map::Entry::Occupied(file) => {
                let file = file.into_mut();
                file.handles.push(handle);
                file
            }
            std::collections::btree_map::Entry::Vacant(place) => place.insert(Linked {
                links,
                names: BTreeSet::new(),
                grants: Vec::new(),
                handles: vec![handle],
                denied,
            }),
        };
        file.links = file.links.max(links);
        if !file.grants.iter().any(|(grant, _)| *grant == parent.grant) {
            let mut names = path.to_vec();
            names.push(name.clone());
            file.grants.push((parent.grant, names));
        }
        file.names.insert((parent.identity, name));
    }

    /// Each file with several names: changed, under each grant it was met
    /// in, where every name was counted inside the grants; skipped
    /// otherwise.
    fn decide_linked(&mut self, tops: &[Option<Top>]) {
        self.linked_decided = true;
        for file in std::mem::take(&mut self.linked).into_values() {
            let inside = file.names.len() as u64 >= u64::from(file.links);
            for (grant, names) in &file.grants {
                if self.walked.stopped.is_some() {
                    return;
                }
                // Each file's turn checks the deadline, a write or not.
                if self.past_deadline() {
                    self.walked.stopped = Some(Stop::Budget);
                    return;
                }
                if !inside {
                    if self.partial || self.walked.refused > 0 {
                        self.walked.linked_unconfirmed += 1;
                    } else {
                        self.walked.linked_outside += 1;
                    }
                    self.walked.skipped += 1;
                    continue;
                }
                if let Some(Some(top)) = tops.get(*grant) {
                    self.change_linked(top, &file, *grant, names);
                }
            }
        }
    }

    /// Changes `file`, under `grant`, through the first handle it has been
    /// held by since pass 1, each of its counted names held by one, so none
    /// of them has moved. A link made meanwhile
    /// isn't refused by sharing, so its link count is read again before the
    /// write and after it: changed before, the file is refused; changed
    /// after, the descriptor read before the write is written back, and the
    /// file refused. Either way the next walk counts its names again.
    fn change_linked(&mut self, top: &Top, file: &Linked, grant: usize, names: &[OsString]) {
        let Some(handle) = file.handles.first().map(|handle| handle.as_handle()) else {
            return;
        };
        (self.hook)(Hook::Linked, grant, names);
        match win::file_information(handle) {
            Ok(found) if found.links == file.links => {}
            Ok(_) => {
                self.refuse_because(CHANGED.to_owned());
                return;
            }
            Err(error) => {
                self.refuse("reading a file's link count again", &error);
                return;
            }
        }
        let before = match read(handle) {
            Ok(before) => before,
            Err(why) => {
                self.refuse_because(why);
                return;
            }
        };
        (self.hook)(Hook::LinkedWrite, grant, names);
        if self.change(handle, file.denied.as_ref(), &top.forms.file) != Changed::Written {
            return;
        }
        let after = win::file_information(handle);
        if matches!(&after, Ok(found) if found.links == file.links) {
            return;
        }
        // A link made during the write, maybe outside the grants: undone.
        self.walked.changed -= 1;
        let why = match (after, restore(handle, &before)) {
            (_, Err(error)) => because(
                "a file given a link during its write: writing its DACL and label back",
                &error,
            ),
            (Err(error), Ok(())) => because("reading a file's link count after its write", &error),
            (Ok(_), Ok(())) => format!("{CHANGED}: a link made during its write, undone"),
        };
        self.refuse_because(why);
    }

    /// Each pending directory, deepest first, through the handle that has
    /// held it pinned since pass 1, once nothing was refused and no bound
    /// reached: everything below it is done now.
    fn mark_pending(&mut self, tops: &[Option<Top>]) {
        for pending in std::mem::take(&mut self.pending) {
            if self.walked.stopped.is_some() || self.walked.refused > 0 {
                return;
            }
            let Some(Some(top)) = tops.get(pending.grant) else {
                continue;
            };
            (self.hook)(Hook::PendingWrite, pending.grant, &pending.names);
            let dir = Parent {
                grant: pending.grant,
                forms: &top.forms,
                handle: pending.handle.as_handle(),
                identity: pending.identity,
                level: pending.level,
            };
            let mut names = pending.names.clone();
            // `Pending`: a link only this listing met, left as a grant's is.
            if self.sweep(dir, &pending.listing, &mut names) != Below::Open {
                self.change(
                    pending.handle.as_handle(),
                    pending.denied.as_ref(),
                    &top.forms.directory,
                );
            }
        }
    }

    /// Gives the entry `handle` is open on G's entry and the label in
    /// `form`'s form, unless it has both (skipped), and reads it back: changed
    /// only if it then has both. A write that doesn't read back so is
    /// written back as it was read before it, so nothing is taken for done
    /// that wasn't seen done, and the entry is refused. Opened only to read
    /// (`denied` says why), it is refused unless it has both. The deadline
    /// and the test seam stop it before a write.
    fn change(
        &mut self,
        handle: BorrowedHandle<'_>,
        denied: Option<&io::Error>,
        form: &Form,
    ) -> Changed {
        let planned = read(handle).and_then(|current| {
            plan(&current, form)
                .map(|planned| (current, planned))
                .map_err(|Malformed(why)| format!("an entry's DACL and label: {why}"))
        });
        match (planned, denied) {
            (Ok((_, Plan::Done)), _) => {
                self.walked.skipped += 1;
                Changed::Already
            }
            (Ok((_, Plan::Write { .. })), Some(denied)) => {
                self.refuse(OPEN_TO_WRITE, denied);
                Changed::Refused
            }
            (Ok((before, Plan::Write { sddl, dacl, label })), None) => {
                if self.past_deadline() {
                    self.walked.stopped = Some(Stop::Budget);
                    return Changed::Stopped;
                }
                if self
                    .options
                    .stop_after
                    .is_some_and(|after| self.walked.changed >= after)
                {
                    self.walked.stopped = Some(Stop::Seam);
                    return Changed::Stopped;
                }
                if let Err(error) = write(handle, &sddl, dacl, label) {
                    self.refuse("writing an entry's DACL and label", &error);
                    return Changed::Refused;
                }
                // Counted only once it reads back with both.
                let seam = self
                    .options
                    .fail_readback
                    .is_some_and(|at| self.walked.changed == at);
                let read_back = if seam {
                    Err("the test seam: the read back failed".to_owned())
                } else {
                    decide(handle, form)
                };
                if matches!(read_back, Ok(Plan::Done)) {
                    self.walked.changed += 1;
                    return Changed::Written;
                }
                let restored = if self.options.fail_restore {
                    Err(io::Error::other("the test seam: the write back failed"))
                } else {
                    restore(handle, &before)
                };
                let why = match (read_back, restored) {
                    (_, Err(error)) => {
                        because("writing back an entry whose write didn't read back", &error)
                    }
                    (Err(why), Ok(())) => format!("{why}; written back as it was"),
                    (Ok(_), Ok(())) => format!("{NOT_READ_BACK}; written back as it was"),
                };
                self.refuse_because(why);
                Changed::Refused
            }
            (Err(why), _) => {
                self.refuse_because(why);
                Changed::Refused
            }
        }
    }

    /// Whether the walk's deadline has come.
    fn past_deadline(&self) -> bool {
        self.options
            .deadline
            .is_some_and(|deadline| Instant::now() >= deadline)
    }

    fn reparse_point(&mut self) {
        self.walked.reparse_points += 1;
        self.walked.skipped += 1;
    }

    fn stop(&mut self, why: Stop) -> ControlFlow<()> {
        self.walked.stopped = Some(why);
        ControlFlow::Break(())
    }

    fn refuse(&mut self, step: &str, error: &io::Error) {
        self.refuse_because(because(step, error));
    }

    fn refuse_because(&mut self, why: String) {
        self.walked.refused += 1;
        if self.walked.refusal.is_none() {
            self.walked.refusal = Some(why);
        }
    }
}

/// `step` and `error`'s Win32 code (or its kind, without one): never a path.
fn because(step: &str, error: &io::Error) -> String {
    match error.raw_os_error() {
        Some(code) => format!("{step}: Win32 error {code}"),
        None => format!("{step}: {}", error.kind()),
    }
}

/// The DACL and label of the entry `handle` is open on, read through that
/// handle alone (`GetKernelObjectSecurity`, the read `SetKernelObjectSecurity`
/// writes back), as Windows writes them in SDDL. Not `GetSecurityInfo`: in a
/// Microsoft account's filtered administrator token on Windows 11, that call
/// refused exactly this read, the DACL and the label asked together, with
/// error 5, while the kernel read of the same handle answered, and the thread
/// was left without its impersonation token (#619; design 0010's amendment of
/// 2026-12-06). Each refusal names its call.
fn read(handle: BorrowedHandle<'_>) -> Result<String, String> {
    let parts = info::DACL | info::LABEL;
    let descriptor = SecurityDescriptor::of_kernel_object(handle, parts).map_err(|error| {
        because(
            "reading an entry's DACL and label (GetKernelObjectSecurity)",
            &error,
        )
    })?;
    descriptor.to_sddl(parts).map_err(|error| {
        because(
            "spelling an entry's DACL and label as SDDL (ConvertSecurityDescriptorToStringSecurityDescriptorW)",
            &error,
        )
    })
}

/// What the entry `handle` is open on needs for `form`, from its DACL and
/// label as Windows writes them in SDDL.
fn decide(handle: BorrowedHandle<'_>, form: &Form) -> Result<Plan, String> {
    let current = read(handle)?;
    plan(&current, form).map_err(|Malformed(why)| format!("an entry's DACL and label: {why}"))
}

/// Writes `before` (`read`'s SDDL) back to the entry `handle` is open on,
/// through the handle alone, as [`restoring`] spells it.
fn restore(handle: BorrowedHandle<'_>, before: &str) -> io::Result<()> {
    let (sddl, dacl) = restoring(before)
        .map_err(|Malformed(why)| io::Error::new(io::ErrorKind::InvalidData, why.to_owned()))?;
    let descriptor = SecurityDescriptor::from_sddl(&sddl)?;
    let parts = info::LABEL | if dacl { info::DACL } else { 0 };
    set_kernel_object(handle, &descriptor, parts)
}

/// Writes the parts `dacl` and `label` name of the descriptor `sddl` spells
/// to the entry `handle` is open on, and only to it
/// (`SetKernelObjectSecurity`, which propagates nothing).
fn write(handle: BorrowedHandle<'_>, sddl: &str, dacl: bool, label: bool) -> io::Result<()> {
    let descriptor = SecurityDescriptor::from_sddl(sddl)?;
    let parts = (if dacl { info::DACL } else { 0 }) | (if label { info::LABEL } else { 0 });
    set_kernel_object(handle, &descriptor, parts)
}

/// `name` in the directory `parent` is open on, opened itself (a reparse
/// point never followed) and pinned: to change, or where that is refused, to
/// read, keeping why.
fn open(parent: BorrowedHandle<'_>, name: &OsStr) -> Opened {
    let how = |access| OpenAt {
        access,
        create: Create::No,
        expect: Expect::Any,
        follow: false,
    };
    match win::open_at_pinned(parent, name, how(CHANGE)) {
        Ok(handle) => Opened::Change(handle),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Opened::Gone,
        Err(denied) if denied.kind() == io::ErrorKind::PermissionDenied => {
            match win::open_at_pinned(parent, name, how(READ)) {
                Ok(handle) => Opened::Read(handle, denied),
                Err(error) if error.kind() == io::ErrorKind::NotFound => Opened::Gone,
                Err(error) => Opened::Refused(error),
            }
        }
        Err(error) => Opened::Refused(error),
    }
}

/// A grant's directory, by its path as given, with `access`, pinned (with
/// `FILE_LIST_DIRECTORY`, as `open_at_pinned` adds it, so Windows counts its
/// sharing): a reparse point there is opened itself, never followed (the
/// names before it are resolved as any path is).
fn open_top(path: &Path, access: u32) -> io::Result<OwnedHandle> {
    let file = OpenOptions::new()
        .access_mode(access | win::access::ATTRIBUTES | win::access::LIST)
        .share_mode(SHARE_NO_DELETE)
        .custom_flags(win::flags::BACKUP_SEMANTICS | win::flags::OPEN_REPARSE_POINT)
        .open(path)?;
    Ok(OwnedHandle::from(file))
}

/// The identity of what `handle` is open on: its volume's serial number and
/// its file ID (`FileIdInfo`), or its file index where the file system lacks
/// that, as [`crate::confine::OpenDir`] reads it.
fn identity(handle: BorrowedHandle<'_>) -> io::Result<Identity> {
    let (volume, file) = win::file_id(handle).or_else(|_| win::file_index(handle))?;
    Ok(Identity { volume, file })
}

/// Each of `g`'s forms as Windows spells it: read back through its own SDDL
/// conversion, so a comparison with what it writes for an entry holds.
fn spelled_by_windows(g: &GrantSid) -> io::Result<Forms> {
    let spelled = Forms::spelled(g);
    let form = |form: Form| -> io::Result<Form> {
        Ok(Form {
            ace: windows_spelling(b'D', info::DACL, &form.ace)?,
            label: windows_spelling(b'S', info::LABEL, &form.label)?,
            premark: None,
        })
    };
    let premark = form(spelled.premark)?;
    Ok(Forms {
        directory: Form {
            premark: Some(premark.ace.clone()),
            ..form(spelled.directory)?
        },
        file: form(spelled.file)?,
        premark,
    })
}

/// The one SDDL entry `entry`, in the part `letter`, as Windows writes it
/// back.
fn windows_spelling(letter: u8, part: u32, entry: &str) -> io::Result<String> {
    let invalid = |why: &str| io::Error::new(io::ErrorKind::InvalidData, why.to_owned());
    let text =
        SecurityDescriptor::from_sddl(&format!("{}:{entry}", char::from(letter)))?.to_sddl(part)?;
    let parts = sddl_parts(&text).map_err(|Malformed(why)| invalid(why))?;
    let body = parts
        .iter()
        .find(|(found, _)| *found == letter)
        .map(|(_, body)| *body)
        .ok_or_else(|| invalid("the part isn't read back"))?;
    let (_, entries) = sddl_entries(body).map_err(|Malformed(why)| invalid(why))?;
    match entries.as_slice() {
        [only] => Ok((*only).to_owned()),
        _ => Err(invalid("not one entry read back")),
    }
}
