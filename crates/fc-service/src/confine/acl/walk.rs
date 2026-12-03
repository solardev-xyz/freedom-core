//! The walk itself, on Windows: the rules are [`super`]'s.
//!
//! Three passes, in order:
//! 1. below each grant's directory not yet marked, every name: a file
//!    changed; a directory that has G's entry and the label skipped whole,
//!    as a walk finished it, or else listed and then changed, once
//!    everything below it was; a file with several names only counted, and
//!    the directories it is in left pending;
//! 2. each file with several names, changed where every name was counted
//!    inside the grants;
//! 3. once nothing was refused and no bound reached, each pending directory,
//!    deepest first, then each grant's directory: its entry means the grant
//!    is done.

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::{OsStr, OsString};
use std::fs::OpenOptions;
use std::io;
use std::ops::ControlFlow;
use std::os::windows::fs::OpenOptionsExt as _;
use std::os::windows::io::{AsHandle as _, BorrowedHandle, OwnedHandle};
use std::path::Path;
use std::time::Instant;

use fc_sys::sandbox::acl::{ObjectKind, SecurityDescriptor, info, set_kernel_object};
use fc_sys::sandbox::process::volume_information;
use fc_sys::windows::{self as win, Create, Expect, OpenAt};

use super::{
    Form, Forms, Grant, GrantSid, Malformed, Plan, Stop, WalkOptions, Walked, plan, sddl_entries,
    sddl_parts,
};
use crate::confine::Identity;

/// `READ_CONTROL`: reading the DACL and the label.
const READ_CONTROL: u32 = 0x0002_0000;
/// `WRITE_DAC`: writing the DACL.
const WRITE_DAC: u32 = 0x0004_0000;
/// `WRITE_OWNER`: writing the label.
const WRITE_OWNER: u32 = 0x0008_0000;
/// `FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE`.
const SHARE_ALL: u32 = 0x0000_0007;

/// Why an entry the walk opens again is refused when it isn't what it
/// was: the next walk takes it as it then is.
const CHANGED: &str = "an entry changed during the walk";

/// What an entry is opened with to change its DACL and label.
const CHANGE: u32 = READ_CONTROL | WRITE_DAC | WRITE_OWNER;
/// What it is opened with where that is refused: enough to see whether it
/// needs no change.
const READ: u32 = READ_CONTROL;

pub(super) fn walk(grants: &[Grant<'_>], options: &WalkOptions) -> Walked {
    let mut walker = Walker {
        options,
        walked: Walked::default(),
        entries: 0,
        linked: BTreeMap::new(),
        pending: Vec::new(),
    };
    let tops: Vec<Option<Top>> = grants.iter().map(|grant| walker.top(grant)).collect();
    for (index, top) in tops.iter().enumerate() {
        let Some(top) = top else { continue };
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
        walker.list(parent, &mut Vec::new());
    }
    walker.decide_linked(&tops);
    walker.mark_pending(&tops);
    if walker.walked.stopped.is_none() && walker.walked.refused == 0 {
        for top in tops.iter().flatten() {
            walker.change(top.handle.as_handle(), true, &top.forms.directory);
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
    walked: Walked,
    /// The names read so far, below every grant's directory.
    entries: u64,
    /// The files with several names met so far, by identity.
    linked: BTreeMap<Identity, Linked>,
    /// The directories done below but for a file with several names, each
    /// before the directory that holds it: its grant's index, and the names
    /// from that grant's directory.
    pending: Vec<(usize, Vec<OsString>)>,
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

/// A file with several names, decided once every grant has been walked.
struct Linked {
    /// Its link count, as it read when met.
    links: u32,
    /// Its names counted inside the grants: each directory's identity, and
    /// the name in it.
    names: BTreeSet<(Identity, OsString)>,
    /// Where to open it again, once per grant it was met in: the grant's
    /// index, and the names from that grant's directory.
    at: Vec<(usize, Vec<OsString>)>,
}

/// A grant's directory, open to change, not yet marked.
struct Top {
    handle: OwnedHandle,
    identity: Identity,
    forms: Forms,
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

/// An entry opened by name.
enum Opened {
    /// To change.
    Change(OwnedHandle),
    /// Only to read, changing being refused.
    Read(OwnedHandle),
    /// Nothing there any more.
    Gone,
    Refused(io::Error),
}

impl Walker<'_> {
    /// Opens `grant`'s directory, by its path, never following a reparse
    /// point there: `Some` if it is to be walked; `None` if it is marked
    /// already (skipped), on a volume without persistent ACLs, or refused.
    fn top(&mut self, grant: &Grant<'_>) -> Option<Top> {
        let forms = match spelled_by_windows(&grant.sid) {
            Ok(forms) => forms,
            Err(error) => {
                self.refuse("spelling G's entry through SDDL", &error);
                return None;
            }
        };
        let (handle, writable) = match open_top(grant.path, CHANGE) {
            Ok(handle) => (handle, true),
            Err(error) if error.kind() == io::ErrorKind::PermissionDenied => {
                match open_top(grant.path, READ) {
                    Ok(handle) => (handle, false),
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
                None
            }
            Ok(Plan::Write { .. }) if !writable => {
                self.refuse_because(
                    "a grant's directory without G's entry: opening it to write its ACL: access denied"
                        .to_owned(),
                );
                None
            }
            Ok(Plan::Write { .. }) => Some(Top {
                handle,
                identity,
                forms,
            }),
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
    /// listed, then changed once everything below it has them; a file with
    /// several names counted (and `pending` set).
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
        let (handle, writable) = match open(parent.handle, &name) {
            Opened::Change(handle) => (handle, true),
            Opened::Read(handle) => (handle, false),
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
            match self.list(child, path) {
                Below::Done => self.change(handle.as_handle(), writable, &parent.forms.directory),
                Below::Pending => {
                    *pending = true;
                    self.pending.push((parent.grant, path.clone()));
                }
                Below::Open => {}
            }
            path.pop();
        } else if found.links > 1 {
            *pending = true;
            match identity(handle.as_handle()) {
                Ok(identity) => self.count(parent, identity, found.links, name, path),
                Err(error) => self.refuse("reading a file's identity", &error),
            }
        } else {
            self.change(handle.as_handle(), writable, &parent.forms.file);
        }
        if self.walked.stopped.is_some() {
            ControlFlow::Break(())
        } else {
            ControlFlow::Continue(())
        }
    }

    /// Counts the name `name` of the file `identity`, which has `links`
    /// names, in `parent`'s directory, and where to open it again.
    fn count(
        &mut self,
        parent: Parent<'_>,
        identity: Identity,
        links: u32,
        name: OsString,
        path: &[OsString],
    ) {
        let file = self.linked.entry(identity).or_insert_with(|| Linked {
            links,
            names: BTreeSet::new(),
            at: Vec::new(),
        });
        file.links = file.links.max(links);
        if !file.at.iter().any(|(grant, _)| *grant == parent.grant) {
            let mut names = path.to_vec();
            names.push(name.clone());
            file.at.push((parent.grant, names));
        }
        file.names.insert((parent.identity, name));
    }

    /// Each file with several names: changed, under each grant it was met
    /// in, where every name was counted inside the grants; skipped
    /// otherwise.
    fn decide_linked(&mut self, tops: &[Option<Top>]) {
        for (identity, file) in std::mem::take(&mut self.linked) {
            let inside = file.names.len() as u64 >= u64::from(file.links);
            for (grant, names) in &file.at {
                if self.walked.stopped.is_some() {
                    return;
                }
                if !inside {
                    self.walked.linked_outside += 1;
                    self.walked.skipped += 1;
                    continue;
                }
                if let Some(Some(top)) = tops.get(*grant) {
                    self.change_linked(top, names, identity, file.links);
                }
            }
        }
    }

    /// Opens the file `identity` with `links` names again, by `names` from
    /// `top`'s directory, and changes it if it is still that file with those
    /// names.
    fn change_linked(&mut self, top: &Top, names: &[OsString], identity: Identity, links: u32) {
        let Some((handle, writable, found)) = self.reopen(top, names) else {
            return;
        };
        match self::identity(handle.as_handle()) {
            Ok(again) if again == identity && found.links == links && !found.directory() => {
                self.change(handle.as_handle(), writable, &top.forms.file);
            }
            Ok(_) => self.refuse_because(CHANGED.to_owned()),
            Err(error) => self.refuse("reading a file's identity again", &error),
        }
    }

    /// Each pending directory, deepest first, once nothing was refused and
    /// no bound reached: everything below it is done now.
    fn mark_pending(&mut self, tops: &[Option<Top>]) {
        for (grant, names) in std::mem::take(&mut self.pending) {
            if self.walked.stopped.is_some() || self.walked.refused > 0 {
                return;
            }
            let Some(Some(top)) = tops.get(grant) else {
                continue;
            };
            let Some((handle, writable, found)) = self.reopen(top, &names) else {
                continue;
            };
            if found.directory() {
                self.change(handle.as_handle(), writable, &top.forms.directory);
            } else {
                self.refuse_because(CHANGED.to_owned());
            }
        }
    }

    /// Opens `names` again from `top`'s directory, name by name and following
    /// nothing, each but the last as a directory: the last one's handle,
    /// whether it is open to change, and its attributes. `None` once
    /// something on the way is gone, replaced or refused, each refused: it
    /// changed during the walk, and the next walk takes it as it then is.
    fn reopen(
        &mut self,
        top: &Top,
        names: &[OsString],
    ) -> Option<(OwnedHandle, bool, win::FileInformation)> {
        let (last, directories) = names.split_last()?;
        let mut held: Option<OwnedHandle> = None;
        for directory in directories {
            let parent = held
                .as_ref()
                .map_or(top.handle.as_handle(), |handle| handle.as_handle());
            let how = OpenAt {
                access: 0,
                create: Create::No,
                expect: Expect::Directory,
                follow: false,
            };
            let opened = match win::open_at(parent, directory, how) {
                Ok(opened) => opened,
                Err(error) => {
                    self.refuse("opening a directory again", &error);
                    return None;
                }
            };
            match win::file_information(opened.as_handle()) {
                Ok(found) if found.directory() && !found.reparse_point() => held = Some(opened),
                Ok(_) => {
                    self.refuse_because(CHANGED.to_owned());
                    return None;
                }
                Err(error) => {
                    self.refuse("reading a directory's attributes again", &error);
                    return None;
                }
            }
        }
        let parent = held
            .as_ref()
            .map_or(top.handle.as_handle(), |handle| handle.as_handle());
        let (handle, writable) = match open(parent, last) {
            Opened::Change(handle) => (handle, true),
            Opened::Read(handle) => (handle, false),
            Opened::Gone => {
                self.refuse_because(CHANGED.to_owned());
                return None;
            }
            Opened::Refused(error) => {
                self.refuse("opening an entry again", &error);
                return None;
            }
        };
        match win::file_information(handle.as_handle()) {
            Ok(found) if !found.reparse_point() => Some((handle, writable, found)),
            Ok(_) => {
                self.refuse_because(CHANGED.to_owned());
                None
            }
            Err(error) => {
                self.refuse("reading an entry's attributes again", &error);
                None
            }
        }
    }

    /// Gives the entry `handle` is open on G's entry and the label in
    /// `form`'s form, unless it has both (skipped), and reads it back: changed
    /// only if it then has both. Opened only to read, it is refused unless it
    /// has both. The test seam stops before a write.
    fn change(&mut self, handle: BorrowedHandle<'_>, writable: bool, form: &Form) {
        match decide(handle, form) {
            Ok(Plan::Done) => self.walked.skipped += 1,
            Ok(Plan::Write { .. }) if !writable => self.refuse_because(
                "an entry without G's entry: opening it to write its ACL: access denied".to_owned(),
            ),
            Ok(Plan::Write { sddl, dacl, label }) => {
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
            Err(why) => self.refuse_because(why),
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

/// What the entry `handle` is open on needs for `form`, from its DACL and
/// label as Windows writes them in SDDL.
fn decide(handle: BorrowedHandle<'_>, form: &Form) -> Result<Plan, String> {
    let parts = info::DACL | info::LABEL;
    let current = SecurityDescriptor::of_handle(handle, ObjectKind::File, parts)
        .and_then(|descriptor| descriptor.to_sddl(parts))
        .map_err(|error| because("reading an entry's DACL and label", &error))?;
    plan(&current, form).map_err(|Malformed(why)| format!("an entry's DACL and label: {why}"))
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
/// point never followed): to change, or where that is refused, to read.
fn open(parent: BorrowedHandle<'_>, name: &OsStr) -> Opened {
    let how = |access| OpenAt {
        access,
        create: Create::No,
        expect: Expect::Any,
        follow: false,
    };
    match win::open_at(parent, name, how(CHANGE)) {
        Ok(handle) => Opened::Change(handle),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Opened::Gone,
        Err(error) if error.kind() == io::ErrorKind::PermissionDenied => {
            match win::open_at(parent, name, how(READ)) {
                Ok(handle) => Opened::Read(handle),
                Err(error) if error.kind() == io::ErrorKind::NotFound => Opened::Gone,
                Err(error) => Opened::Refused(error),
            }
        }
        Err(error) => Opened::Refused(error),
    }
}

/// A grant's directory, by its path as given, with `access`: a reparse point
/// there is opened itself, never followed (the names before it are resolved
/// as any path is).
fn open_top(path: &Path, access: u32) -> io::Result<OwnedHandle> {
    let file = OpenOptions::new()
        .access_mode(access | win::access::ATTRIBUTES)
        .share_mode(SHARE_ALL)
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
