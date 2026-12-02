//! `swarm.publish`'s list (design 0015, "A folder's list"; SWM U-4): a
//! collection's entries carried in pieces, as a part main streams, so a
//! picked folder of any number of files fits no request frame.
//!
//! - **The params** name the list instead of `parts`: `list: { bytes, part
//!   }`, a part of `bytes` bytes ([`LIST_MAX_BYTES`] at most) that the core
//!   asks for with `shell.swarm_part`, once, before anything else of the
//!   publish.
//! - **Its bytes** are the entries in the tar's order, each `{ path, bytes,
//!   part }` as main's JSON (what `JSON.stringify` writes), followed by a
//!   newline (`0x0A`), which no JSON text written without whitespace holds.
//!   Each is a `parts[i]` of the single-frame form, read with the same
//!   rules ([`super::read_part`]): a non-empty `path`, `bytes` within a tar
//!   entry's size field, and a `part` named once, the list's own number
//!   among those; with no `base64`: an entry's bytes always stream. An
//!   entry is at most [`ENTRY_MAX_BYTES`] with its newline.
//! - **What the core keeps** of them ([`Entries`]) is each path's text
//!   (lone surrogates as U+FFFD, as the tar names them), its length and its
//!   part: never more than the list's own bytes ([`Entries`]' bound), so
//!   [`list_charge`] covers it from the list's length alone, reserved
//!   before the part is asked for ([`crate::machine::Need::Reserve`]).

use std::mem::size_of;

use fc_json::JsValue;

use super::{Invalid, Members, read_part, safe_integer};
use crate::machine::node::WINDOW;
use crate::value::Source;

/// The longest list: 16 MiB of entries, some 200,000 files at 80 bytes an
/// entry. Its charge ([`list_charge`]) is then 26.2 MiB, which the swarm
/// thread's 32 MiB budget for lists holds once, beside smaller ones.
pub const LIST_MAX_BYTES: u64 = 16 << 20;

/// The longest entry, with its newline: 64 KiB, a path of more than 21,000
/// UTF-16 units even with every one written as three UTF-8 bytes, past
/// what Linux (4,096 bytes) and macOS (1,024 bytes) open.
pub const ENTRY_MAX_BYTES: usize = 64 << 10;

/// The shortest entry, with its newline: `{"path":"a","bytes":0,"part":0}`
/// and `\n`. No list holds more than its length over this many entries.
pub const ENTRY_MIN_BYTES: usize = 32;

/// The most the generic JSON reader holds for one entry, per byte of it:
/// a dense array of one-digit numbers gives a 32-byte value for each two
/// bytes, and its vector may hold twice the values it has.
const PARSE_PER_BYTE: usize = 32;

/// Beside that, the object around those values: an entry's members, their
/// keys and the reader's index of them (a few hundred bytes, measured).
const PARSE_OBJECT: usize = 4 << 10;

/// The memory a list of `bytes` bytes needs, reserved before it is asked
/// for: the entries kept ([`Entries::reserve`]: the paths in `bytes`, one
/// 16-byte item for each [`ENTRY_MIN_BYTES`]), one entry's bytes, the
/// stream's window of data in flight, and the larger of an entry's parse
/// and the part numbers sorted for the check that none is named twice (4
/// bytes each), which never meet: the sort runs once the list has ended,
/// when no entry is being parsed. Within [`LIST_MAX_BYTES`] the sort is
/// never the larger.
pub fn list_charge(bytes: u64) -> usize {
    let bytes = usize::try_from(bytes.min(LIST_MAX_BYTES)).unwrap_or(usize::MAX);
    let items = bytes / ENTRY_MIN_BYTES;
    let kept = bytes + items * size_of::<Item>();
    let parse = PARSE_PER_BYTE * ENTRY_MAX_BYTES + PARSE_OBJECT;
    let sorted = items * size_of::<u32>();
    kept + ENTRY_MAX_BYTES + WINDOW as usize + parse.max(sorted)
}

/// `list`: the part that carries a collection's entries, and its length.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ListPart {
    pub part: u32,
    pub bytes: u64,
}

impl ListPart {
    /// `params.list`, read strictly: `{ bytes, part }`, `bytes` at most
    /// [`LIST_MAX_BYTES`].
    pub(super) fn parse(value: &JsValue) -> Result<ListPart, Invalid> {
        let m = Members::of(value, "params.list", &["bytes", "part"])?;
        let bytes = m
            .safe_integer("bytes")?
            .ok_or_else(|| m.bad("bytes", "missing"))?;
        if bytes > LIST_MAX_BYTES {
            return Err(m.bad("bytes", "past 16 MiB"));
        }
        let part = safe_integer(m.need("part")?)
            .and_then(|k| u32::try_from(k).ok())
            .ok_or_else(|| m.bad("part", "not a part number"))?;
        Ok(ListPart { part, bytes })
    }
}

/// One entry: where its path ends in [`Entries`]' text, its part, and its
/// length.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Item {
    end: u32,
    part: u32,
    len: u64,
}

/// A collection's entries as its list gave them, in order: every path in
/// one string, one after another, and a 16-byte item for each. Reserved
/// once from the list's length and never grown: an entry's path keeps at
/// most the bytes its JSON text has (an escape is never shorter than what
/// it stands for, a lone surrogate's six bytes keep U+FFFD's three), and
/// each entry is at least [`ENTRY_MIN_BYTES`] of the list.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Entries {
    paths: String,
    items: Vec<Item>,
}

impl Entries {
    /// Room for every entry a list of `bytes` bytes can hold.
    fn reserve(bytes: u64) -> Entries {
        let bytes = usize::try_from(bytes.min(LIST_MAX_BYTES)).unwrap_or(0);
        Entries {
            paths: String::with_capacity(bytes),
            items: Vec::with_capacity(bytes / ENTRY_MIN_BYTES),
        }
    }

    fn push(&mut self, path: &str, len: u64, part: u32) -> Result<(), ()> {
        // Never past the reservation (the type's bound): a list that
        // could break it is refused rather than grown.
        if self.items.len() == self.items.capacity()
            || self.paths.capacity() - self.paths.len() < path.len()
        {
            return Err(());
        }
        self.paths.push_str(path);
        let end = u32::try_from(self.paths.len()).map_err(|_| ())?;
        self.items.push(Item { end, part, len });
        Ok(())
    }

    /// How many entries.
    pub fn len(&self) -> usize {
        self.items.len()
    }

    pub fn is_empty(&self) -> bool {
        self.items.is_empty()
    }

    /// Entry `i`: its path, its length and its part.
    pub fn get(&self, i: usize) -> Option<(&str, u64, u32)> {
        let item = self.items.get(i)?;
        let start = match i.checked_sub(1) {
            Some(before) => self.items.get(before)?.end,
            None => 0,
        };
        let path = self
            .paths
            .get(usize::try_from(start).ok()?..usize::try_from(item.end).ok()?)?;
        Some((path, item.len, item.part))
    }

    /// Every entry in order: its path, its length and its part.
    pub fn iter(&self) -> impl Iterator<Item = (&str, u64, u32)> + '_ {
        (0..self.items.len()).filter_map(|i| self.get(i))
    }

    /// The memory the entries hold: their reservation.
    pub fn held(&self) -> usize {
        self.paths.capacity() + self.items.capacity() * size_of::<Item>()
    }
}

/// How a list's bytes failed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ListError {
    /// More or fewer bytes than its params gave: main broke the protocol
    /// (`swarm_part_length`).
    Length,
    /// An entry, or the list, that its rules refuse: `invalid_argument`.
    Invalid(Invalid),
}

/// A list read whole.
#[derive(Debug, PartialEq, Eq)]
pub struct ReadList {
    pub entries: Entries,
    /// The entries' lengths together, as the size the batch needs room for.
    pub size: u64,
    /// An entry's path is `index.html`: the default index document.
    pub top_index: bool,
}

/// Reads a list as its part's bytes arrive.
#[derive(Debug)]
pub struct ListReader {
    list: ListPart,
    entries: Entries,
    /// The entry being read, until its newline.
    line: Vec<u8>,
    received: u64,
    size: u64,
    top_index: bool,
}

impl ListReader {
    /// A reader for `list`, its memory taken: call it once the list's
    /// charge is reserved.
    pub fn new(list: ListPart) -> ListReader {
        ListReader {
            list,
            entries: Entries::reserve(list.bytes),
            line: Vec::with_capacity(
                ENTRY_MAX_BYTES.min(usize::try_from(list.bytes).unwrap_or(ENTRY_MAX_BYTES)),
            ),
            received: 0,
            size: 0,
            top_index: false,
        }
    }

    /// The next bytes of the list, each entry read as its newline comes.
    pub fn feed(&mut self, mut bytes: &[u8]) -> Result<(), ListError> {
        self.received = self.received.saturating_add(bytes.len() as u64);
        if self.received > self.list.bytes {
            return Err(ListError::Length);
        }
        while !bytes.is_empty() {
            let (head, rest, ends) = match bytes.iter().position(|b| *b == b'\n') {
                Some(i) => (&bytes[..i], &bytes[i + 1..], true),
                None => (bytes, &[][..], false),
            };
            // The entry with its newline, the one still to come included.
            if self.line.len() + head.len() + 1 > ENTRY_MAX_BYTES {
                return Err(self.invalid("an entry past 64 KiB"));
            }
            self.line.extend_from_slice(head);
            if ends {
                self.entry()?;
            }
            bytes = rest;
        }
        Ok(())
    }

    /// The list's end: every byte its params gave has come.
    pub fn finish(self) -> Result<ReadList, ListError> {
        if self.received != self.list.bytes {
            return Err(ListError::Length);
        }
        if !self.line.is_empty() {
            return Err(ListError::Invalid(Invalid(
                "params.list: its last entry has no newline".to_owned(),
            )));
        }
        let mut parts: Vec<u32> = self.entries.items.iter().map(|i| i.part).collect();
        parts.sort_unstable();
        if parts.windows(2).any(|w| w[0] == w[1]) {
            return Err(named_twice());
        }
        Ok(ReadList {
            entries: self.entries,
            size: self.size,
            top_index: self.top_index,
        })
    }

    /// The entry in `line`, read and kept.
    fn entry(&mut self) -> Result<(), ListError> {
        let text = std::str::from_utf8(&self.line).map_err(|_| self.invalid("not UTF-8"))?;
        let value = fc_json::parse(text).map_err(|_| self.invalid("not JSON"))?;
        let at = self.entries.len();
        let spec = read_part(&value, true, "params.list[]", false).map_err(|err| {
            ListError::Invalid(Invalid(err.0.replacen(
                "params.list[]",
                &format!("params.list[{at}]"),
                1,
            )))
        })?;
        let (Some(path), Source::Part(part)) = (spec.path, spec.source) else {
            return Err(self.invalid("not an entry"));
        };
        if part == self.list.part {
            return Err(named_twice());
        }
        self.entries
            .push(path.as_str(), spec.bytes, part)
            .map_err(|()| self.invalid("past the list's room"))?;
        self.size = self.size.saturating_add(spec.bytes);
        // `parts.some(p => p.path === 'index.html')`, as the single-frame
        // form reads it.
        if path == "index.html" {
            self.top_index = true;
        }
        self.line.clear();
        Ok(())
    }

    /// The entry being read is refused: `params.list[i]: why`.
    fn invalid(&self, why: &str) -> ListError {
        ListError::Invalid(Invalid(format!(
            "params.list[{}]: {why}",
            self.entries.len()
        )))
    }
}

fn named_twice() -> ListError {
    ListError::Invalid(Invalid("params.list: a part named twice".to_owned()))
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

    use super::*;

    fn list(entries: &str, part: u32) -> ListPart {
        ListPart {
            part,
            bytes: entries.len() as u64,
        }
    }

    /// `text` through a reader in pieces of `piece` bytes.
    fn read(text: &str, part: u32, piece: usize) -> Result<ReadList, ListError> {
        let mut reader = ListReader::new(list(text, part));
        for chunk in text.as_bytes().chunks(piece.max(1)) {
            reader.feed(chunk)?;
        }
        reader.finish()
    }

    fn invalid(text: &str) -> String {
        match read(text, 9, 7) {
            Err(ListError::Invalid(Invalid(why))) => why,
            other => panic!("{text:?}: {other:?}"),
        }
    }

    #[test]
    fn entries_are_read_in_order_whatever_the_pieces() {
        let text = concat!(
            r#"{"path":"index.html","bytes":4,"part":0}"#,
            "\n",
            r#"{"bytes":1,"part":1,"path":"a/b.txt"}"#,
            "\n",
            r#"{"path":"\ud800 x","bytes":0,"part":7}"#,
            "\n",
        );
        for piece in [1, 2, 3, 31, 64, 4096] {
            let read = read(text, 9, piece).unwrap();
            assert_eq!(read.size, 5);
            assert!(read.top_index);
            let got: Vec<_> = read.entries.iter().collect();
            assert_eq!(
                got,
                [
                    ("index.html", 4, 0),
                    ("a/b.txt", 1, 1),
                    ("\u{fffd} x", 0, 7)
                ]
            );
        }
        let none = read("", 0, 1).unwrap();
        assert!(none.entries.is_empty() && !none.top_index && none.size == 0);
        // Only a top-level index.html is the default.
        let nested = concat!(r#"{"path":"a/index.html","bytes":1,"part":0}"#, "\n");
        assert!(!read(nested, 1, 5).unwrap().top_index);
    }

    #[test]
    fn each_entry_rule_refuses() {
        let line = |s: &str| format!("{s}\n");
        for (text, why) in [
            (
                line(r#"{"path":"","bytes":1,"part":0}"#),
                "params.list[0].path: a collection's part needs one",
            ),
            (
                line(r#"{"bytes":1,"part":0}"#),
                "params.list[0].path: a collection's part needs one",
            ),
            (
                line(r#"{"path":"a","bytes":8589934592,"part":0}"#),
                "params.list[0].bytes: past a tar entry's size field",
            ),
            (
                line(r#"{"path":"a","bytes":-1,"part":0}"#),
                "params.list[0].bytes: not a safe non-negative integer",
            ),
            (
                line(r#"{"path":"a","bytes":1}"#),
                "params.list[0].part: missing",
            ),
            (
                line(r#"{"path":"a","bytes":1,"part":4294967296}"#),
                "params.list[0].part: not a part number",
            ),
            (
                line(r#"{"path":"a","bytes":1,"base64":"YQ=="}"#),
                "params.list[0]: an unknown member base64",
            ),
            (
                line(r#"{"path":"a","bytes":1,"part":0,"x":1}"#),
                "params.list[0]: an unknown member x",
            ),
            (
                line(r#"{"path":1,"bytes":1,"part":0}"#),
                "params.list[0].path: not a string",
            ),
            (line("[1]"), "params.list[0]: not an object"),
            (line("{"), "params.list[0]: not JSON"),
            ("\n".to_owned(), "params.list[0]: not JSON"),
            (
                format!(
                    "{}{}",
                    line(r#"{"path":"a","bytes":1,"part":0}"#),
                    line(r#"{"path":"b","bytes":1,"part":0}"#)
                ),
                "params.list: a part named twice",
            ),
            (
                line(r#"{"path":"a","bytes":1,"part":9}"#),
                "params.list: a part named twice",
            ),
            (
                r#"{"path":"a","bytes":1,"part":0}"#.to_owned(),
                "params.list: its last entry has no newline",
            ),
        ] {
            assert_eq!(invalid(&text), why, "{text:?}");
        }
        // Bytes that aren't UTF-8.
        let mut bytes = br#"{"path":"#.to_vec();
        bytes.extend_from_slice(&[0x22, 0xff, 0x22]);
        bytes.extend_from_slice(b",\"bytes\":1,\"part\":0}\n");
        let mut reader = ListReader::new(ListPart {
            part: 9,
            bytes: bytes.len() as u64,
        });
        assert_eq!(
            reader.feed(&bytes),
            Err(ListError::Invalid(Invalid(
                "params.list[0]: not UTF-8".to_owned()
            )))
        );
        // The index names the entry refused.
        let text = format!(
            "{}{}",
            line(r#"{"path":"a","bytes":1,"part":0}"#),
            line(r#"{"path":"b","bytes":1,"part":"1"}"#)
        );
        assert_eq!(invalid(&text), "params.list[1].part: not a part number");
    }

    #[test]
    fn an_entry_is_at_most_64_kib_with_its_newline() {
        let at = |path_len: usize| {
            let line = format!(
                r#"{{"path":"{}","bytes":1,"part":0}}"#,
                "p".repeat(path_len)
            );
            line + "\n"
        };
        let overhead = at(0).len();
        let longest = at(ENTRY_MAX_BYTES - overhead);
        assert_eq!(longest.len(), ENTRY_MAX_BYTES);
        let read = read(&longest, 9, 4096).unwrap();
        assert_eq!(read.entries.len(), 1);
        let past = at(ENTRY_MAX_BYTES - overhead + 1);
        assert_eq!(invalid(&past), "params.list[0]: an entry past 64 KiB");
        // Refused as the bytes come, before its newline.
        let mut reader = ListReader::new(ListPart {
            part: 9,
            bytes: LIST_MAX_BYTES,
        });
        assert_eq!(
            reader.feed(&vec![b'x'; ENTRY_MAX_BYTES]),
            Err(ListError::Invalid(Invalid(
                "params.list[0]: an entry past 64 KiB".to_owned()
            )))
        );
    }

    #[test]
    fn a_list_of_another_length_breaks_the_protocol() {
        let text = concat!(r#"{"path":"a","bytes":1,"part":0}"#, "\n");
        let mut short = ListReader::new(ListPart {
            part: 9,
            bytes: text.len() as u64 + 1,
        });
        short.feed(text.as_bytes()).unwrap();
        assert_eq!(short.finish(), Err(ListError::Length));
        let mut long = ListReader::new(ListPart {
            part: 9,
            bytes: text.len() as u64 - 1,
        });
        assert_eq!(long.feed(text.as_bytes()), Err(ListError::Length));
    }

    #[test]
    fn the_params_name_the_list_strictly() {
        let parse = |text: &str| ListPart::parse(&fc_json::parse(text).unwrap());
        assert_eq!(
            parse(r#"{"bytes":16777216,"part":3}"#).unwrap(),
            ListPart {
                part: 3,
                bytes: LIST_MAX_BYTES
            }
        );
        for (text, why) in [
            (
                r#"{"bytes":16777217,"part":3}"#,
                "params.list.bytes: past 16 MiB",
            ),
            (r#"{"part":3}"#, "params.list.bytes: missing"),
            (r#"{"bytes":1}"#, "params.list.part: missing"),
            (
                r#"{"bytes":1,"part":-1}"#,
                "params.list.part: not a part number",
            ),
            (
                r#"{"bytes":1,"part":3,"count":2}"#,
                "params.list: an unknown member count",
            ),
            ("[]", "params.list: not an object"),
        ] {
            assert_eq!(parse(text).unwrap_err().0, why, "{text}");
        }
    }

    /// What the entries keep never passes the reservation the charge
    /// counts, for the densest list (every entry the shortest), the
    /// longest paths, and paths written as escapes; the reservation is
    /// never grown.
    #[test]
    fn the_entries_stay_within_their_charge() {
        let dense: String = (0..10)
            .map(|k| format!(r#"{{"path":"a","bytes":0,"part":{k}}}"#) + "\n")
            .collect();
        assert!(dense.lines().all(|l| l.len() + 1 == ENTRY_MIN_BYTES));
        let long = format!(r#"{{"path":"{}","bytes":0,"part":0}}"#, "é".repeat(20_000)) + "\n";
        let escaped = format!(
            r#"{{"path":"{}","bytes":0,"part":0}}"#,
            r"\ud800\né".repeat(3_000)
        ) + "\n";
        for text in [dense, long, escaped] {
            let part = list(&text, u32::MAX);
            let reserved = Entries::reserve(part.bytes).held();
            let read = read(&text, u32::MAX, 1000).unwrap();
            assert_eq!(read.entries.held(), reserved);
            assert!(reserved <= list_charge(part.bytes));
            let kept = text.len() + text.len() / ENTRY_MIN_BYTES * size_of::<Item>();
            assert!(reserved <= kept, "{reserved} past {kept}");
        }
        // At the longest list, the charge the design names.
        assert_eq!(list_charge(LIST_MAX_BYTES), 27_463_680);
        assert!(list_charge(LIST_MAX_BYTES) * 2 <= 64 << 20);
    }
}
