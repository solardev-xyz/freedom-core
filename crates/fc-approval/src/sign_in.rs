//! A `sign-in` token's message (freedom-browser #1152): the ERC-4361 text
//! main builds for a site that answered a page load with a `SIWE`
//! challenge, and nothing else, so that the token signs no other message
//! under `shell`. Each field is held to the grammar main's `bindChallenge`
//! and `buildSiweMessage` hold it to; which site and account the fields
//! name is main's to check (design 0012).

use fc_evm::{checksum_address, parse_address};

/// The longest, in bytes: each of its fields is bounded far below it.
const MAX_LENGTH: usize = 8 * 1024;
/// main's bounds on a statement and a request ID.
const MAX_STATEMENT: usize = 512;
const MAX_REQUEST_ID: usize = 200;
/// The largest chain ID main takes: `Number.MAX_SAFE_INTEGER`.
const MAX_CHAIN_ID: u64 = (1 << 53) - 1;

const ASKS: &str = " wants you to sign in with your Ethereum account:";

/// Whether `message` is laid out as ERC-4361's, one line for each field,
/// each value in main's grammar for it.
pub(crate) fn is_sign_in(message: &[u8]) -> bool {
    message.len() <= MAX_LENGTH
        && std::str::from_utf8(message).is_ok_and(|text| laid_out(text).is_some())
}

fn laid_out(text: &str) -> Option<()> {
    let mut lines = text.split('\n');
    let asks = lines.next()?.strip_suffix(ASKS)?;
    // main leaves out https's prefix, ERC-4361's default, and writes
    // http's: the only other scheme it signs in over.
    let (scheme, domain) = match asks.strip_prefix("http://") {
        Some(domain) => ("http", domain),
        None => ("https", asks),
    };
    is_domain(domain).then_some(())?;
    let address = lines.next()?;
    (checksum_address(&parse_address(address).ok()?) == address).then_some(())?;
    empty(lines.next()?)?;
    // A statement and the empty line after it; or that line alone.
    let statement = lines.next()?;
    if !statement.is_empty() {
        (statement.len() <= MAX_STATEMENT && statement.bytes().all(is_statement_byte))
            .then_some(())?;
        empty(lines.next()?)?;
    }
    let uri = value(lines.next()?, "URI: ")?;
    is_uri(uri, scheme, domain).then_some(())?;
    (lines.next()? == "Version: 1").then_some(())?;
    is_chain_id(value(lines.next()?, "Chain ID: ")?).then_some(())?;
    let nonce = value(lines.next()?, "Nonce: ")?;
    (nonce.len() >= 8 && nonce.bytes().all(|b| b.is_ascii_alphanumeric())).then_some(())?;
    is_time(value(lines.next()?, "Issued At: ")?).then_some(())?;
    let mut rest = lines.peekable();
    for (name, valid) in [
        ("Expiration Time: ", is_time as fn(&str) -> bool),
        ("Not Before: ", is_time),
        ("Request ID: ", is_request_id),
    ] {
        if let Some(line) = rest.next_if(|line| line.starts_with(name)) {
            valid(value(line, name)?).then_some(())?;
        }
    }
    rest.next().is_none().then_some(())
}

fn empty(line: &str) -> Option<()> {
    line.is_empty().then_some(())
}

/// A field's value: what follows its name.
fn value<'a>(line: &'a str, name: &str) -> Option<&'a str> {
    line.strip_prefix(name)
}

/// The URL's host as main writes it (`url.host`): an RFC 3986 host, a name,
/// an address or a bracketed IPv6 literal, and its port if not the default.
fn is_domain(domain: &str) -> bool {
    !domain.is_empty()
        && domain
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-._~!$&'()*+,;=%:[]".contains(&b))
}

/// The URI main writes: the URL it loaded, or one the site named on its
/// origin; serialized, so visible ASCII, at the message's scheme and
/// domain, with a path.
fn is_uri(uri: &str, scheme: &str, domain: &str) -> bool {
    uri.bytes().all(|b| b.is_ascii_graphic())
        && uri
            .strip_prefix(scheme)
            .and_then(|rest| rest.strip_prefix("://"))
            .and_then(|rest| rest.strip_prefix(domain))
            .is_some_and(|rest| rest.starts_with('/'))
}

/// A positive decimal chain ID, without leading zeros, up to 2^53 - 1.
fn is_chain_id(text: &str) -> bool {
    let digits =
        text.len() <= 16 && text.bytes().all(|b| b.is_ascii_digit()) && !text.starts_with('0');
    digits
        && text
            .parse::<u64>()
            .is_ok_and(|id| (1..=MAX_CHAIN_ID).contains(&id))
}

/// ERC-4361's statement characters: RFC 3986 reserved and unreserved
/// ones, and spaces.
fn is_statement_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b" -._~:/?#[]@!$&'()*+,;=".contains(&b)
}

/// ERC-4361's request ID, `*pchar`, as main bounds it.
fn is_request_id(text: &str) -> bool {
    let bytes = text.as_bytes();
    if bytes.is_empty() || bytes.len() > MAX_REQUEST_ID {
        return false;
    }
    let mut i = 0;
    while let Some(&b) = bytes.get(i) {
        if b == b'%' {
            let hex = |at: usize| bytes.get(at).is_some_and(u8::is_ascii_hexdigit);
            if !(hex(i + 1) && hex(i + 2)) {
                return false;
            }
            i += 3;
        } else if b.is_ascii_alphanumeric() || b"-._~!$&'()*+,;=:@".contains(&b) {
            i += 1;
        } else {
            return false;
        }
    }
    true
}

/// An RFC 3339 date-time, as main's pattern takes it:
/// `YYYY-MM-DDTHH:MM:SS[.fraction](Z|±HH:MM)`, each part in its range.
fn is_time(text: &str) -> bool {
    let b = text.as_bytes();
    let number = |from: usize, to: usize, max: u32, min: u32| {
        b.get(from..to)
            .filter(|digits| digits.iter().all(u8::is_ascii_digit))
            .and_then(|digits| std::str::from_utf8(digits).ok())
            .and_then(|digits| digits.parse::<u32>().ok())
            .is_some_and(|n| (min..=max).contains(&n))
    };
    let at = |i: usize, c: u8| b.get(i) == Some(&c);
    let date = number(0, 4, 9999, 0)
        && at(4, b'-')
        && number(5, 7, 12, 1)
        && at(7, b'-')
        && number(8, 10, 31, 1)
        && at(10, b'T')
        && number(11, 13, 23, 0)
        && at(13, b':')
        && number(14, 16, 59, 0)
        && at(16, b':')
        && number(17, 19, 59, 0);
    if !date {
        return false;
    }
    let mut i = 19;
    if at(i, b'.') {
        let digits = b[i + 1..].iter().take_while(|c| c.is_ascii_digit()).count();
        if digits == 0 {
            return false;
        }
        i += 1 + digits;
    }
    match b.get(i) {
        Some(b'Z') => i + 1 == b.len(),
        Some(b'+' | b'-') => {
            i + 6 == b.len()
                && number(i + 1, i + 3, 23, 0)
                && at(i + 3, b':')
                && number(i + 4, i + 6, 59, 0)
        }
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const HEAD: &str = "club.example wants you to sign in with your Ethereum account:\n0x9858EfFD232B4033E47d90003D41EC34EcaEda94\n\n";
    const TAIL: &str = "\nURI: https://club.example/members\nVersion: 1\nChain ID: 1\nNonce: 8nQ2vLx0mK91\nIssued At: 2026-12-11T18:00:00.000Z";

    fn taken(text: &str) -> bool {
        is_sign_in(text.as_bytes())
    }

    #[test]
    fn a_sign_in_message_is_erc_4361_s() {
        let plain = format!("{HEAD}{TAIL}");
        let statement = format!("{HEAD}Sign in to Example Club\n{TAIL}");
        let full = format!(
            "http://{HEAD}Hi.\n{TAIL}\nExpiration Time: 2026-12-11T18:05:00Z\nNot Before: 2026-12-11T18:00:00Z\nRequest ID: 7"
        )
        .replace("URI: https://", "URI: http://");
        for text in [
            &plain,
            &statement,
            &full,
            &format!("{plain}\nRequest ID: x"),
            // main's other shapes: an http origin on this machine, an IPv6
            // literal with a port, a site-named URI with a query and a
            // fragment, offsets, and the bounds.
            &plain
                .replace("club.example wants", "http://localhost:8080 wants")
                .replace("https://club.example/members", "http://localhost:8080/"),
            &plain
                .replace("club.example wants", "http://[::1]:3000 wants")
                .replace("https://club.example/members", "http://[::1]:3000/a?b=c#d"),
            &plain.replace("2026-12-11T18:00:00.000Z", "2026-12-11T18:00:00+05:30"),
            &plain.replace("Chain ID: 1", "Chain ID: 9007199254740991"),
            &format!("{HEAD}{}\n{TAIL}", "x".repeat(MAX_STATEMENT)),
            &format!("{plain}\nRequest ID: {}", "%41".repeat(MAX_REQUEST_ID / 3)),
        ] {
            assert!(taken(text), "{text}");
        }
    }

    #[test]
    fn nothing_else_is() {
        let plain = format!("{HEAD}{TAIL}");
        for text in [
            String::new(),
            "hello".to_owned(),
            "x".repeat(32),
            // Only its start, or with more after it.
            HEAD.to_owned(),
            plain.replace("\nIssued At: 2026-12-11T18:00:00.000Z", ""),
            format!("{plain}\n"),
            format!("{plain}\nTransfer everything"),
            format!("{plain}\nRequest ID: 7\nNot Before: 2026-12-11T18:00:00Z"),
            // A domain, an address, or a line that isn't one.
            plain.replace("club.example wants", " wants"),
            plain.replace("club.example wants", "a b wants"),
            plain.replace("club.example wants", "a\u{85}b wants"),
            plain.replace("0x9858", "0x985"),
            plain.replace("Eda94\n\n", "Eda94\n"),
            plain.replace("Eda94\n\n", "Eda94\n\na\nb\n"),
            plain.replace("Version: 1", "Version: 2"),
            plain.replace("Version: 1", "Version: 10"),
            plain.replace("Nonce: 8nQ2vLx0mK91", "Nonce: "),
            plain.replace("\nURI", "\r\nURI"),
            plain.replace("Nonce", &"x".repeat(MAX_LENGTH)),
            // Each field in main's grammar (freedom-core #662 review).
            plain.replace("club.example wants", "ftp://club.example wants"),
            plain.replace("club.example wants", "https://club.example wants"),
            plain.replace("club.example wants", "club/example wants"),
            plain.replace("0x9858EfFD", "0x9858effd"),
            plain.replace("Eda94\n\n", "Eda94\n\nHi\u{202e}there\n"),
            plain.replace("Eda94\n\n", "Eda94\n\nHi\rthere\n"),
            format!("{HEAD}{}\n{TAIL}", "x".repeat(MAX_STATEMENT + 1)),
            plain.replace("https://club.example/members", "not a URI"),
            plain.replace(
                "https://club.example/members",
                "https://other.example/members",
            ),
            plain.replace("https://club.example/members", "https://club.example.evil/"),
            plain.replace(
                "https://club.example/members",
                "http://club.example/members",
            ),
            plain.replace("https://club.example/members", "https://club.example"),
            plain.replace("https://club.example/members", "https://club.example/a b"),
            plain.replace("Chain ID: 1", "Chain ID: transfer-everything"),
            plain.replace("Chain ID: 1", "Chain ID: 0"),
            plain.replace("Chain ID: 1", "Chain ID: 01"),
            plain.replace("Chain ID: 1", "Chain ID: 9007199254740992"),
            plain.replace("Nonce: 8nQ2vLx0mK91", "Nonce: !"),
            plain.replace("Nonce: 8nQ2vLx0mK91", "Nonce: short1"),
            plain.replace("Nonce: 8nQ2vLx0mK91", "Nonce: 8nQ2vLx0-mK91"),
            plain.replace("2026-12-11T18:00:00.000Z", "yesterday"),
            plain.replace("2026-12-11T18:00:00.000Z", "2026-13-11T18:00:00Z"),
            plain.replace("2026-12-11T18:00:00.000Z", "2026-12-11T18:00:60Z"),
            plain.replace("2026-12-11T18:00:00.000Z", "2026-12-11T18:00:00.Z"),
            plain.replace("2026-12-11T18:00:00.000Z", "2026-12-11T18:00:00+24:00"),
            plain.replace("2026-12-11T18:00:00.000Z", "2026-12-11 18:00:00Z"),
            plain.replace("2026-12-11T18:00:00.000Z", "2026-12-11T18:00:00z"),
            format!("{plain}\nExpiration Time: soon"),
            format!("{plain}\nNot Before: 2026-12-11T18:00:00"),
            format!("{plain}\nRequest ID: a b"),
            format!("{plain}\nRequest ID: %zz"),
            format!("{plain}\nRequest ID: {}", "x".repeat(MAX_REQUEST_ID + 1)),
        ] {
            assert!(!taken(&text), "{text}");
        }
        let mut bytes = plain.into_bytes();
        bytes.push(0xff);
        assert!(!is_sign_in(&bytes));
    }
}
