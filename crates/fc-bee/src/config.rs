//! config.yaml's `password:` line, as `readConfigPassword` reads it.
//!
//! Ant (v0.5.77) loads config.yaml with serde_yaml 0.9 into
//! `password: Option<String>`, so the password that opens the keystore is
//! the decoded scalar, not the line's text. The reference decodes only
//! single-line scalars, plain, single-quoted and double-quoted, each with a
//! trailing comment, and keeps anything else (a block or multi-line scalar, a
//! tag, an anchor or alias, a flow collection, a duplicate or quoted key) as
//! its line, for Ant to read, rather than guess at the password.
//!
//! The reference's string operations work on UTF-16 code units and its
//! regular expressions have no `u` flag; on Rust text (no lone surrogate)
//! each rule below takes the same input to the same answer. `\s` is
//! JavaScript's set ([`js_space`]), not Unicode's White_Space: U+FEFF is in
//! it and U+0085 is not.

use std::fmt;

use zeroize::Zeroizing;

/// A keystore password decoded from a `password:` line. Wiped on drop; its
/// `Debug` doesn't print it.
pub struct Password(Zeroizing<String>);

impl Password {
    /// The password, as Ant reads it.
    pub fn expose(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for Password {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Password(..)")
    }
}

/// What a config.yaml gives Ant for its keystore password.
pub enum ConfigPassword<'t> {
    /// No `password` key, or a null one.
    None,
    /// The decoded password, never empty.
    Value(Password),
    /// A password this decoder doesn't decode, as its line stands in the
    /// text (without its line break): Ant reads it.
    Raw(&'t str),
}

impl fmt::Debug for ConfigPassword<'_> {
    // A raw line holds the password too.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            ConfigPassword::None => "None",
            ConfigPassword::Value(_) => "Value(..)",
            ConfigPassword::Raw(_) => "Raw(..)",
        })
    }
}

/// A scalar the decoder doesn't read: the line is kept raw.
struct Unsupported;

/// serde_yaml's null forms: `password:` with one of these is no password.
const NULL_PLAIN: [&str; 5] = ["", "~", "null", "Null", "NULL"];

/// JavaScript's `\s`: its WhiteSpace and LineTerminator code points.
fn js_space(c: char) -> bool {
    const SPACES: [char; 14] = [
        '\t', '\n', '\u{b}', '\u{c}', '\r', ' ', '\u{a0}', '\u{1680}', '\u{2028}', '\u{2029}',
        '\u{202f}', '\u{205f}', '\u{3000}', '\u{feff}',
    ];
    SPACES.contains(&c) || ('\u{2000}'..='\u{200a}').contains(&c)
}

/// `[ \t]`.
fn blank(c: char) -> bool {
    c == ' ' || c == '\t'
}

/// The text after a `^(?:password|"password"|'password')[ \t]*:` match.
fn after_key(line: &str) -> Option<&str> {
    let rest = ["password", "\"password\"", "'password'"]
        .iter()
        .find_map(|key| line.strip_prefix(key))?;
    rest.trim_start_matches(blank).strip_prefix(':')
}

/// `/^[ \t]+\S/` and not `/^[ \t]+#/`: an indented line that continues the
/// value over several lines.
fn continues(next: &str) -> bool {
    let rest = next.trim_start_matches(blank);
    rest.len() < next.len()
        && rest
            .chars()
            .next()
            .is_some_and(|c| !js_space(c) && c != '#')
}

/// `text.split(/\r?\n/)`: a `\r` goes with the `\n` after it, so a lone one,
/// at the end of the text too, stays in its line.
fn split_lines(text: &str) -> impl Iterator<Item = &str> {
    let mut parts = text.split('\n').peekable();
    std::iter::from_fn(move || {
        let part = parts.next()?;
        Some(match parts.peek() {
            // A `\n` ended this part.
            Some(_) => part.strip_suffix('\r').unwrap_or(part),
            None => part,
        })
    })
}

/// The decoded password `configText` gives Ant (`readConfigPassword`).
pub fn read_config_password(text: &str) -> ConfigPassword<'_> {
    let mut keys = split_lines(text)
        .enumerate()
        .filter(|(_, line)| after_key(line).is_some());
    let Some((index, line)) = keys.next() else {
        return ConfigPassword::None;
    };
    if keys.next().is_some() || !line.starts_with("password") {
        return ConfigPassword::Raw(line);
    }
    // libyaml breaks lines at NEL, LS and PS too.
    if line.contains(['\u{85}', '\u{2028}', '\u{2029}']) {
        return ConfigPassword::Raw(line);
    }
    if split_lines(text).nth(index + 1).is_some_and(continues) {
        return ConfigPassword::Raw(line);
    }
    let Some(after) = after_key(line) else {
        return ConfigPassword::Raw(line);
    };
    // `password:x` is a key.
    if after.chars().next().is_some_and(|c| !blank(c)) {
        return ConfigPassword::Raw(line);
    }
    let scalar = after.trim_start_matches(blank);
    // Nothing but a comment after the key: a null value.
    if scalar.starts_with('#') {
        return ConfigPassword::None;
    }
    let decoded = if let Some(quoted) = scalar.strip_prefix('"') {
        double_quoted(quoted)
    } else if let Some(quoted) = scalar.strip_prefix('\'') {
        single_quoted(quoted)
    } else {
        plain(scalar)
    };
    match decoded {
        Ok(None) => ConfigPassword::None,
        // An empty password ("") is Ant's to read; nothing Freedom would seal.
        Ok(Some(value)) if value.is_empty() => ConfigPassword::Raw(line),
        Ok(Some(value)) => ConfigPassword::Value(Password(value)),
        Err(Unsupported) => ConfigPassword::Raw(line),
    }
}

/// What may follow a quoted scalar on its line: nothing, or a comment after
/// whitespace (`/^(?:[ \t]+(?:#.*)?)?$/`; `.` stops at a line terminator).
fn trailer(rest: &str) -> Result<(), Unsupported> {
    let after = rest.trim_start_matches(blank);
    let ok = rest.is_empty()
        || (after.len() < rest.len()
            && (after.is_empty()
                || after.strip_prefix('#').is_some_and(|comment| {
                    !comment.contains(['\n', '\r', '\u{2028}', '\u{2029}'])
                })));
    if ok { Ok(()) } else { Err(Unsupported) }
}

/// A buffer for a decoded scalar that never reallocates, so no partial copy
/// of the password is left behind in freed memory: escapes take at most
/// half again their input's bytes (`\L` and `\P`, two bytes for three).
fn buffer(input: &str) -> Zeroizing<String> {
    Zeroizing::new(String::with_capacity(input.len() + input.len() / 2 + 4))
}

/// A double-quoted escape that stands for one character.
fn simple_escape(c: char) -> Option<char> {
    Some(match c {
        '0' => '\0',
        'a' => '\u{7}',
        'b' => '\u{8}',
        't' | '\t' => '\t',
        'n' => '\n',
        'v' => '\u{b}',
        'f' => '\u{c}',
        'r' => '\r',
        'e' => '\u{1b}',
        ' ' => ' ',
        '"' => '"',
        '/' => '/',
        '\\' => '\\',
        'N' => '\u{85}',
        '_' => '\u{a0}',
        'L' => '\u{2028}',
        'P' => '\u{2029}',
        _ => return None,
    })
}

/// The scalar after its opening `"`, with libyaml's escapes.
fn double_quoted(text: &str) -> Result<Option<Zeroizing<String>>, Unsupported> {
    let mut out = buffer(text);
    let mut chars = text.char_indices();
    while let Some((at, c)) = chars.next() {
        match c {
            '"' => {
                trailer(&text[at + 1..])?;
                return Ok(Some(out));
            }
            '\\' => {
                // A line-ending escape continues the scalar on the next line.
                let (_, escape) = chars.next().ok_or(Unsupported)?;
                if let Some(c) = simple_escape(escape) {
                    out.push(c);
                    continue;
                }
                let digits = match escape {
                    'x' => 2,
                    'u' => 4,
                    'U' => 8,
                    _ => return Err(Unsupported),
                };
                let mut code = 0u32;
                for _ in 0..digits {
                    let digit = chars
                        .next()
                        .and_then(|(_, c)| c.to_digit(16))
                        .ok_or(Unsupported)?;
                    code = (code << 4) | digit;
                }
                // libyaml refuses surrogates and code points past U+10FFFF.
                out.push(char::from_u32(code).ok_or(Unsupported)?);
            }
            c => out.push(c),
        }
    }
    // A double-quoted scalar that doesn't end on its line.
    Err(Unsupported)
}

/// The scalar after its opening `'`: `''` is a quote, nothing else escapes.
fn single_quoted(text: &str) -> Result<Option<Zeroizing<String>>, Unsupported> {
    let mut out = buffer(text);
    let mut chars = text.char_indices().peekable();
    while let Some((at, c)) = chars.next() {
        if c != '\'' {
            out.push(c);
        } else if chars.next_if(|&(_, c)| c == '\'').is_some() {
            out.push('\'');
        } else {
            trailer(&text[at + 1..])?;
            return Ok(Some(out));
        }
    }
    // A single-quoted scalar that doesn't end on its line.
    Err(Unsupported)
}

/// A plain scalar, up to a comment (a `#` after whitespace), trailing
/// whitespace dropped; null for serde_yaml's null forms.
fn plain(text: &str) -> Result<Option<Zeroizing<String>>, Unsupported> {
    let end = text
        .as_bytes()
        .windows(2)
        .position(|pair| (pair[0] == b' ' || pair[0] == b'\t') && pair[1] == b'#')
        .unwrap_or(text.len());
    let value = text[..end].trim_end_matches(blank);
    // A plain scalar can't start with an indicator (YAML 1.2, 7.3.3); `-`,
    // `?` and `:` may start one when a non-space follows.
    let mut chars = value.chars();
    let first = chars.next();
    if first.is_some_and(|c| ",[]{}#&*!|>'\"%@`".contains(c))
        || (first.is_some_and(|c| "-?:".contains(c)) && chars.next().is_none_or(blank))
    {
        return Err(Unsupported);
    }
    // `: ` (or a final `:`) would make the line a nested mapping.
    let mut colons = value.match_indices(':');
    if colons.any(|(at, _)| value[at + 1..].chars().next().is_none_or(blank)) {
        return Err(Unsupported);
    }
    if NULL_PLAIN.contains(&value) {
        return Ok(None);
    }
    let mut out = buffer(value);
    out.push_str(value);
    Ok(Some(out))
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::panic)]

    use super::*;

    #[test]
    fn debug_never_prints_the_password() {
        let text = "password: hunter2-secret\n";
        let decoded = read_config_password(text);
        assert!(matches!(&decoded, ConfigPassword::Value(p) if p.expose() == "hunter2-secret"));
        assert_eq!(format!("{decoded:?}"), "Value(..)");
        let raw = read_config_password("password: !!str hunter2-secret\n");
        assert_eq!(format!("{raw:?}"), "Raw(..)");
    }

    #[test]
    fn js_space_is_javascripts_set() {
        assert!(js_space('\u{feff}') && js_space('\u{a0}') && js_space('\u{3000}'));
        assert!(!js_space('\u{85}') && !js_space('\u{180e}') && !js_space('x'));
    }
}
