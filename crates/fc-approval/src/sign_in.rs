//! A `sign-in` token's message (freedom-browser #1152): the ERC-4361 text
//! main builds for a site that answered a page load with a `SIWE`
//! challenge, and nothing else, so that the token signs no other message
//! under `shell`.

use fc_evm::parse_address;

/// The longest, in bytes: each of its fields is bounded far below it.
const MAX_LENGTH: usize = 8 * 1024;

const ASKS: &str = " wants you to sign in with your Ethereum account:";
/// The lines that follow the statement, in ERC-4361's order.
const REQUIRED: [&str; 5] = [
    "URI: ",
    "Version: 1",
    "Chain ID: ",
    "Nonce: ",
    "Issued At: ",
];
/// Those that may follow them.
const OPTIONAL: [&str; 3] = ["Expiration Time: ", "Not Before: ", "Request ID: "];

/// Whether `message` is laid out as ERC-4361's, one line for each field.
pub(crate) fn is_sign_in(message: &[u8]) -> bool {
    message.len() <= MAX_LENGTH
        && std::str::from_utf8(message).is_ok_and(|text| laid_out(text).is_some())
}

fn laid_out(text: &str) -> Option<()> {
    let mut lines = text.split('\n');
    let domain = lines.next()?.strip_suffix(ASKS)?;
    if domain.is_empty() || domain.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return None;
    }
    parse_address(lines.next()?).ok()?;
    empty(lines.next()?)?;
    // A statement and the empty line after it; or that line alone.
    if !lines.next()?.is_empty() {
        empty(lines.next()?)?;
    }
    for name in REQUIRED {
        field(lines.next()?, name)?;
    }
    let mut rest = lines.peekable();
    for name in OPTIONAL {
        let here = |line: &&str| field(line, name).is_some();
        rest.next_if(here);
    }
    rest.next().is_none().then_some(())
}

fn empty(line: &str) -> Option<()> {
    line.is_empty().then_some(())
}

/// A field's line: its name, then a value, but for the version's, which is
/// the whole line.
fn field(line: &str, name: &str) -> Option<()> {
    let value = line.strip_prefix(name)?;
    (value.is_empty() != name.ends_with(' ')).then_some(())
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
        );
        for text in [
            &plain,
            &statement,
            &full,
            &format!("{plain}\nRequest ID: x"),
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
        ] {
            assert!(!taken(&text), "{text}");
        }
        let mut bytes = plain.into_bytes();
        bytes.push(0xff);
        assert!(!is_sign_in(&bytes));
    }
}
