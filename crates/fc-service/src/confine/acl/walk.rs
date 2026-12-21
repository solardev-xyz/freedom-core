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
//! **Listed again once marked.** A name made in a directory after the walk
//! listed it but before it marked it inherits nothing for G, and the
//! confined process can't open it. So once a directory is marked (in pass
//! 1, pass 3 or as a grant's), its names are read again
//! ([`Walker::sweep`]): one made meanwhile, lacking G's entry or the label,
//! is changed as pass 1 changes it, a directory walked whole. Anything made
//! after the mark inherits both. A sweep that can't finish (a refusal, a
//! bound) takes the mark back ([`Walker::mark`]), so the next walk lists
//! the directory again. A grant's directory already marked is read the
//! same way at each walk, its names only: what an earlier walk's gap left
//! there is changed then. A file with several names made meanwhile is left
//! as it is, as the race model leaves a link made after the count. A sweep
//! counts only what it changes or refuses.
//!
//! **A sweep only where a name may have come.** Making, removing or
//! renaming a name in a directory sets the directory's last write time. So
//! the walk reads it before it lists the directory, and once the directory
//! is marked, it skips the second read where the time is the same
//! ([`settled`]). That holds only for a time older than [`SETTLED`]: the
//! clock a file system stamps with moves in ticks, so a name made in the
//! tick of the directory's last change could leave the time as it was. A
//! directory changed within the last two seconds is always read again. A
//! first walk of a grant whose directories are older (a Radicle home, a
//! node's store) costs one attribute read more per directory, no second
//! read of its names.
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
//! windows-latest). At most one handle per name read is held at once:
//! [`super::MAX_ENTRIES`] at worst, plus one per grant. An open that meets a handle another process holds with
//! `DELETE`, or without sharing reading, fails, and the entry is refused,
//! for the next walk.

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
    restoring, sddl_entries, sddl_parts,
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

/// What an entry is opened with to change its DACL and label.
const CHANGE: u32 = READ_CONTROL | WRITE_DAC | WRITE_OWNER;
/// What it is opened with where that is refused: enough to see whether it
/// needs no change.
const READ: u32 = READ_CONTROL;

/// How old a directory's last write must be for an unchanged one to show
/// that no name came while the walk listed it: two seconds, in the 100 ns
/// units of a file time, well past the file system's clock tick.
const SETTLED: u64 = 2 * 10_000_000;

/// A file time's count at the Unix epoch: 100 ns units since 1601.
const UNIX_EPOCH_TICKS: u64 = 116_444_736_000_000_000;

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
        swept: 0,
        linked: BTreeMap::new(),
        pending: Vec::new(),
    };
    let tops: Vec<Option<Top>> = grants.iter().map(|grant| walker.top(grant)).collect();
    for (index, top) in tops.iter().enumerate() {
        let Some(top) = top else { continue };
        if walker.walked.stopped.is_some() {
            break;
        }
        let parent = top.parent(index);
        if top.marked {
            // Its names only: what an earlier walk's gap left there.
            walker.sweep(parent, &mut Vec::new());
        } else {
            walker.list(parent, &mut Vec::new());
        }
    }
    walker.decide_linked(&tops);
    walker.mark_pending(&tops);
    if walker.walked.stopped.is_none() && walker.walked.refused == 0 {
        for (index, top) in tops.iter().enumerate() {
            let Some(top) = top.as_ref().filter(|top| !top.marked) else {
                continue;
            };
            walker.mark(top.parent(index), None, &mut Vec::new(), top.settled);
            if walker.walked.stopped.is_some() {
                break;
            }
        }
    }
    walker.walked.finished = walker.walked.stopped.is_none() && walker.walked.refused == 0;
    walker.walked
}

struct Walker<'o> {
    options: &'o WalkOptions,
    /// The test seam (`walk_with_hook`): a no-op otherwise.
    hook: &'o mut dyn FnMut(Hook, usize, &[OsString]),
    walked: Walked,
    /// The names read so far, below every grant's directory.
    entries: u64,
    /// The names read again by sweeps, bounded as `entries` is.
    swept: u64,
    /// The files with several names met so far, by identity.
    linked: BTreeMap<Identity, Linked>,
    /// The directories done below but for a file with several names, each
    /// before the directory that holds it, each held open until pass 3.
    pending: Vec<Pending>,
}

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
    /// Its last write as it was before the walk listed it ([`settled`]).
    settled: Option<u64>,
    /// Why opening it to write was refused, if it was.
    denied: Option<io::Error>,
}

/// A grant's directory, open to change (pinned), or, marked already, open
/// to read its names again.
struct Top {
    handle: OwnedHandle,
    identity: Identity,
    forms: Forms,
    marked: bool,
    /// Its last write as it was before the walk listed it ([`settled`]).
    settled: Option<u64>,
}

impl Top {
    /// The directory its names are listed in, for grant `grant`.
    fn parent(&self, grant: usize) -> Parent<'_> {
        Parent {
            grant,
            forms: &self.forms,
            handle: self.handle.as_handle(),
            identity: self.identity,
            level: 1,
        }
    }
}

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
    /// (skipped), its names read again; `None` on a volume without
    /// persistent ACLs, or refused.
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
                    settled: None,
                })
            }
            Ok(Plan::Write { .. }) => match denied {
                Some(denied) => {
                    self.refuse(OPEN_TO_WRITE, &denied);
                    None
                }
                None => {
                    let settled = settled(handle.as_handle());
                    Some(Top {
                        handle,
                        identity,
                        forms,
                        marked: false,
                        settled,
                    })
                }
            },
            Err(why) => {
                self.refuse_because(why);
                None
            }
        }
    }

    /// Every name in `parent`'s directory, and below it, and how that went.
    fn list(&mut self, parent: Parent<'_>, path: &mut Vec<OsString>) -> Below {
        let refused = self.walked.refused;
        let mut pending = false;
        let listed = win::visit_dir(parent.handle, &mut |name, attributes| {
            self.entry(parent, name, attributes, path, &mut pending)
        });
        if let Err(error) = listed {
            self.refuse("listing a directory", &error);
        }
        if self.walked.stopped.is_some() || self.walked.refused > refused {
            Below::Open
        } else if pending {
            Below::Pending
        } else {
            Below::Done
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
        if listed.reparse_point() {
            self.reparse_point();
            return ControlFlow::Continue(());
        }
        let (handle, denied) = match open(parent.handle, &name) {
            Opened::Change(handle) => (handle, None),
            Opened::Read(handle, denied) => (handle, Some(denied)),
            Opened::Gone => {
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
                    return ControlFlow::Continue(());
                }
                Ok(Plan::Write { .. }) => {}
                Err(why) => {
                    self.refuse_because(why);
                    return ControlFlow::Continue(());
                }
            }
            path.push(name);
            let child = Parent {
                grant: parent.grant,
                forms: parent.forms,
                handle: handle.as_handle(),
                identity,
                level: parent.level + 1,
            };
            let settled = settled(handle.as_handle());
            match self.list(child, path) {
                Below::Done => {
                    (self.hook)(Hook::DirectoryWrite, parent.grant, path);
                    self.mark(child, denied.as_ref(), path, settled);
                }
                Below::Pending => {
                    *pending = true;
                    self.pending.push(Pending {
                        grant: parent.grant,
                        names: path.clone(),
                        handle,
                        identity,
                        level: parent.level + 1,
                        settled,
                        denied,
                    });
                }
                Below::Open => {}
            }
            path.pop();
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
            self.change(handle.as_handle(), denied.as_ref(), &parent.forms.file);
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
        for file in std::mem::take(&mut self.linked).into_values() {
            let inside = file.names.len() as u64 >= u64::from(file.links);
            for (grant, names) in &file.grants {
                if self.walked.stopped.is_some() {
                    return;
                }
                if !inside {
                    self.walked.linked_outside += 1;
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
        let changed = self.walked.changed;
        self.change(handle, file.denied.as_ref(), &top.forms.file);
        if self.walked.changed == changed {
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
            let directory = Parent {
                grant: pending.grant,
                forms: &top.forms,
                handle: pending.handle.as_handle(),
                identity: pending.identity,
                level: pending.level,
            };
            let mut names = pending.names.clone();
            self.mark(
                directory,
                pending.denied.as_ref(),
                &mut names,
                pending.settled,
            );
        }
    }

    /// Marks the directory `dir` is (G's entry and the label, as
    /// [`Walker::change`] writes them), then reads its names again
    /// ([`Walker::sweep`]): one made after the walk listed it, before the
    /// mark, inherited nothing and is changed now. Not where its last write
    /// is still `settled`, as read before its listing: no name came. A
    /// sweep that can't finish takes the mark back (the descriptor read
    /// before it written back, as a link made during a write is undone), so
    /// the next walk lists the directory again; the walk is then
    /// unfinished.
    fn mark(
        &mut self,
        dir: Parent<'_>,
        denied: Option<&io::Error>,
        path: &mut Vec<OsString>,
        settled: Option<u64>,
    ) {
        let before = match read(dir.handle) {
            Ok(before) => before,
            Err(why) => {
                self.refuse_because(why);
                return;
            }
        };
        let changed = self.walked.changed;
        self.change(dir.handle, denied, &dir.forms.directory);
        if self.walked.changed == changed {
            return;
        }
        let unchanged = settled.is_some_and(|before| {
            win::file_information(dir.handle).is_ok_and(|found| found.last_write == before)
        });
        let refused = self.walked.refused;
        if unchanged || self.sweep(dir, path) {
            return;
        }
        self.walked.changed -= 1;
        let why = match restore(dir.handle, &before) {
            Ok(()) => format!(
                "{CHANGED}: a name made in a directory during its walk isn't done, the directory's mark taken back"
            ),
            Err(error) => because("taking a directory's mark back", &error),
        };
        // Counted once: a sweep that refused something already made the
        // walk unfinished, and a bound or the deadline says why it stopped.
        if self.walked.refused == refused && self.walked.stopped.is_none() {
            self.refuse_because(why);
        } else if self.walked.refusal.is_none() {
            self.walked.refusal = Some(why);
        }
    }

    /// Reads the names of the directory `dir` is again, once it is marked
    /// (or, a grant's directory, was marked by an earlier walk), and gives
    /// each one that lacks G's entry or the label both, as pass 1 does (a
    /// directory walked whole and marked in turn): whether every one now
    /// has them. Names that have them are read and not counted; a reparse
    /// point and a file with several names are left as they are.
    fn sweep(&mut self, dir: Parent<'_>, path: &mut Vec<OsString>) -> bool {
        let refused = self.walked.refused;
        let mut done = true;
        let listed = win::visit_dir(dir.handle, &mut |name, attributes| {
            if self.swept(dir, name, attributes, path) {
                ControlFlow::Continue(())
            } else {
                done = false;
                ControlFlow::Break(())
            }
        });
        if let Err(error) = listed {
            self.refuse("listing a directory again once marked", &error);
            return false;
        }
        done && self.walked.refused == refused && self.walked.stopped.is_none()
    }

    /// One name a sweep reads (see [`Walker::sweep`]): whether it is done.
    fn swept(
        &mut self,
        dir: Parent<'_>,
        name: OsString,
        listed: win::Attributes,
        path: &mut Vec<OsString>,
    ) -> bool {
        if self.walked.stopped.is_some() {
            return false;
        }
        if self.past_deadline() {
            self.walked.stopped = Some(Stop::Budget);
            return false;
        }
        self.swept += 1;
        if self.swept > self.options.max_entries {
            self.walked.stopped = Some(Stop::Entries);
            return false;
        }
        if listed.reparse_point() {
            return true;
        }
        let (handle, denied) = match open(dir.handle, &name) {
            Opened::Change(handle) => (handle, None),
            Opened::Read(handle, denied) => (handle, Some(denied)),
            Opened::Gone => return true,
            Opened::Refused(error) => {
                self.refuse("opening an entry made during the walk", &error);
                return false;
            }
        };
        let found = match win::file_information(handle.as_handle()) {
            Ok(found) => found,
            Err(error) => {
                self.refuse("reading an entry's attributes", &error);
                return false;
            }
        };
        if found.reparse_point() {
            return true;
        }
        let form = if found.directory() {
            &dir.forms.directory
        } else {
            &dir.forms.file
        };
        match decide(handle.as_handle(), form) {
            Ok(Plan::Done) => return true,
            Ok(Plan::Write { .. }) => {}
            Err(why) => {
                self.refuse_because(why);
                return false;
            }
        }
        if found.directory() {
            let identity = match identity(handle.as_handle()) {
                Ok(identity) => identity,
                Err(error) => {
                    self.refuse("reading a directory's identity", &error);
                    return false;
                }
            };
            if dir.level > self.options.max_levels {
                self.walked.stopped = Some(Stop::Levels);
                return false;
            }
            path.push(name);
            let child = Parent {
                grant: dir.grant,
                forms: dir.forms,
                handle: handle.as_handle(),
                identity,
                level: dir.level + 1,
            };
            let refused = self.walked.refused;
            let settled = settled(handle.as_handle());
            let done = match self.list(child, path) {
                Below::Done => {
                    let changed = self.walked.changed;
                    self.mark(child, denied.as_ref(), path, settled);
                    self.walked.changed > changed
                }
                // A file with several names below it, met after pass 2:
                // left for the next walk, which counts its names.
                Below::Pending | Below::Open => false,
            };
            path.pop();
            if !done && self.walked.refused == refused && self.walked.stopped.is_none() {
                self.refuse_because(format!(
                    "{CHANGED}: a directory made during the walk isn't done"
                ));
            }
            done
        } else if found.links > 1 {
            // A link made during the walk: the race model's, left as it is.
            true
        } else {
            let changed = self.walked.changed;
            self.change(handle.as_handle(), denied.as_ref(), &dir.forms.file);
            self.walked.changed > changed
        }
    }

    /// Gives the entry `handle` is open on G's entry and the label in
    /// `form`'s form, unless it has both (skipped), and reads it back: changed
    /// only if it then has both. Opened only to read (`denied` says why), it
    /// is refused unless it has both. The deadline and the test seam stop it
    /// before a write.
    fn change(&mut self, handle: BorrowedHandle<'_>, denied: Option<&io::Error>, form: &Form) {
        match (decide(handle, form), denied) {
            (Ok(Plan::Done), _) => self.walked.skipped += 1,
            (Ok(Plan::Write { .. }), Some(denied)) => self.refuse(OPEN_TO_WRITE, denied),
            (Ok(Plan::Write { sddl, dacl, label }), None) => {
                if self.past_deadline() {
                    self.walked.stopped = Some(Stop::Budget);
                    return;
                }
                if self
                    .options
                    .stop_after
                    .is_some_and(|after| self.walked.changed >= after)
                {
                    self.walked.stopped = Some(Stop::Seam);
                    return;
                }
                if let Err(error) = write(handle, &sddl, dacl, label) {
                    self.refuse("writing an entry's DACL and label", &error);
                    return;
                }
                // Counted only once it reads back with both.
                match decide(handle, form) {
                    Ok(Plan::Done) => self.walked.changed += 1,
                    Ok(Plan::Write { .. }) => self.refuse_because(
                        "an entry written, but not read back with G's entry and the label"
                            .to_owned(),
                    ),
                    Err(why) => self.refuse_because(why),
                }
            }
            (Err(why), _) => self.refuse_because(why),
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

/// The last write of the directory `handle` is open on, read before the
/// walk lists it, where it is older than [`SETTLED`]: once the directory is
/// marked, the same time shows that no name was made, removed or renamed in
/// it meanwhile. `None` for a recent one, or where it can't be read: its
/// names are read again.
fn settled(handle: BorrowedHandle<'_>) -> Option<u64> {
    let written = win::file_information(handle).ok()?.last_write;
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .ok()
        .and_then(|since| u64::try_from(since.as_nanos() / 100).ok())?
        .checked_add(UNIX_EPOCH_TICKS)?;
    (written.checked_add(SETTLED)? <= now).then_some(written)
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
        })
    };
    Ok(Forms {
        directory: form(spelled.directory)?,
        file: form(spelled.file)?,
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
