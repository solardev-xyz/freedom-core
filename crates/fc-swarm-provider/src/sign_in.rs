//! The storage sign-in (freedom-browser main's #1416, `swarm_signIn`): the
//! ERC-4361 message main's storage service builds for a page's origin, and
//! its strict reading, which the vault makes before the Bee wallet signs it
//! (design 0002's amendment "The Bee wallet's storage sign-in").
//!
//! The message, lines joined by `\n`, no newline at its end:
//!
//! ```text
//! <scheme://, for http only><host> wants you to sign in with your Ethereum account:
//! <the Bee wallet's address, EIP-55>
//!
//! Sign in with the key that owns your Swarm storage.
//!
//! URI: <scheme>://<host>
//! Version: 1
//! Chain ID: 100
//! Nonce: <the page's, [A-Za-z0-9]{8,}>
//! Issued At: <now, whole seconds, Z>
//! Expiration Time: <the page's, verbatim>      (only if given)
//! Resources:
//! - urn:swarm-provider:storage-owner
//! ```
//!
//! Only web origins sign in: `https`, or `http` on a loopback host
//! (siwe-auth's `isLoopbackHost`). The page supplies the nonce and the
//! expiry, and nothing else of the text.

use crate::stores::history::date_parse;
use fc_json::JsString;

/// The fixed statement (the SWIP storage extension's).
pub const STATEMENT: &str = "Sign in with the key that owns your Swarm storage.";
/// The one resource.
pub const RESOURCE: &str = "urn:swarm-provider:storage-owner";
/// Gnosis: where the storage is paid for.
pub const CHAIN_ID: u64 = 100;

const HEADER_TAIL: &str = " wants you to sign in with your Ethereum account:";

/// A web origin that may sign in.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WebOrigin {
    https: bool,
    /// `url.host`, lowercase: the hostname and any port.
    host: String,
}

impl WebOrigin {
    /// An origin's own text, `scheme://host`, as `PageContext.origin`
    /// carries it (`url.origin`): `https`, or `http` on a loopback host.
    /// `None` for any other.
    pub fn of(origin: &str) -> Option<WebOrigin> {
        let (https, host) = if let Some(host) = origin.strip_prefix("https://") {
            (true, host)
        } else {
            (false, origin.strip_prefix("http://")?)
        };
        if !host_text(host) || (!https && !loopback(hostname(host))) {
            return None;
        }
        Some(WebOrigin {
            https,
            host: host.to_owned(),
        })
    }

    /// `url.origin`.
    pub fn uri(&self) -> String {
        format!(
            "{}://{}",
            if self.https { "https" } else { "http" },
            self.host
        )
    }

    /// The first line's lead: the host, with `http://` for http (ERC-4361
    /// leaves the scheme out for https, its default).
    fn lead(&self) -> String {
        if self.https {
            self.host.clone()
        } else {
            format!("http://{}", self.host)
        }
    }
}

/// A host as `url.host` writes one, lowercase: a name or an IPv4 address,
/// an IPv6 address in brackets, and a port. Nothing that could end a line
/// or a field.
fn host_text(host: &str) -> bool {
    !host.is_empty()
        && host.bytes().all(|b| {
            b.is_ascii_lowercase()
                || b.is_ascii_digit()
                || matches!(b, b'.' | b'-' | b'_' | b':' | b'[' | b']')
        })
}

/// The hostname of a host: without its port.
fn hostname(host: &str) -> &str {
    match host.rfind(':') {
        Some(at) if !host.ends_with(']') => &host[..at],
        _ => host,
    }
}

/// siwe-auth's `isLoopbackHost(url.hostname)`.
fn loopback(hostname: &str) -> bool {
    hostname == "localhost"
        || hostname.ends_with(".localhost")
        || hostname == "127.0.0.1"
        || hostname == "[::1]"
}

/// `/^[A-Za-z0-9]{8,}$/`: the page's nonce.
pub fn nonce_ok(nonce: &str) -> bool {
    nonce.len() >= 8 && nonce.bytes().all(|b| b.is_ascii_alphanumeric())
}

/// The page's expiry as main takes it: its `RFC3339` pattern
/// (`/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d+)?(Z|[+-]\d{2}:\d{2})$/`),
/// and, unlike main, a time `Date.parse` reads (deviation
/// `sign-in-expiry`, freedom-browser #1479): its milliseconds.
pub fn expiry_ms(text: &str) -> Option<f64> {
    if !rfc3339(text) {
        return None;
    }
    let ms = date_parse(&JsString::from(text));
    ms.is_finite().then_some(ms)
}

/// Main's `RFC3339` pattern alone.
fn rfc3339(text: &str) -> bool {
    let b = text.as_bytes();
    let digits = |range: std::ops::Range<usize>| {
        b.get(range)
            .is_some_and(|d| d.iter().all(u8::is_ascii_digit))
    };
    let fixed = digits(0..4)
        && b.get(4) == Some(&b'-')
        && digits(5..7)
        && b.get(7) == Some(&b'-')
        && digits(8..10)
        && b.get(10) == Some(&b'T')
        && digits(11..13)
        && b.get(13) == Some(&b':')
        && digits(14..16)
        && b.get(16) == Some(&b':')
        && digits(17..19);
    if !fixed {
        return false;
    }
    let mut i = 19;
    if b.get(i) == Some(&b'.') {
        let start = i + 1;
        i = start;
        while b.get(i).is_some_and(u8::is_ascii_digit) {
            i += 1;
        }
        if i == start {
            return false;
        }
    }
    match b.get(i) {
        Some(b'Z') => i + 1 == b.len(),
        Some(b'+' | b'-') => {
            i + 6 == b.len()
                && digits(i + 1..i + 3)
                && b.get(i + 3) == Some(&b':')
                && digits(i + 4..i + 6)
        }
        _ => false,
    }
}

/// `Issued At`: whole seconds in UTC, as main writes it
/// (`toISOString()` without its milliseconds).
fn issued_at_ok(text: &str) -> bool {
    text.len() == 20
        && text.ends_with('Z')
        && rfc3339(text)
        && date_parse(&JsString::from(text)).is_finite()
}

/// `new Date(ms).toISOString()` in whole seconds, `Z`: `Issued At`.
pub fn issued_at(now_ms: u64) -> String {
    let secs = now_ms / 1000;
    let (days, rest) = (secs / 86_400, secs % 86_400);
    let (year, month, day) = civil_from_days(days as i64);
    format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}Z",
        rest / 3600,
        rest % 3600 / 60,
        rest % 60
    )
}

/// Howard Hinnant's civil_from_days.
fn civil_from_days(days: i64) -> (i64, i64, i64) {
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    (year, month, day)
}

/// What the message says, as [`build`] takes it and [`read`] gives it back.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignIn {
    pub origin: WebOrigin,
    /// The address, EIP-55.
    pub address: String,
    pub nonce: String,
    pub issued_at: String,
    pub expiration_time: Option<String>,
}

/// `CHAIN_ID` as the message writes it.
const CHAIN_ID_TEXT: &str = "100";

/// Where [`lay_out`] puts the message's pieces: a count of their bytes
/// ([`len`]) or the message itself ([`build`]).
trait Out {
    fn put(&mut self, text: &str);
}

impl Out for usize {
    fn put(&mut self, text: &str) {
        *self = self.saturating_add(text.len());
    }
}

impl Out for String {
    fn put(&mut self, text: &str) {
        self.push_str(text);
    }
}

/// The message, piece by piece, as main's `buildSiweMessage` lays it out
/// for the storage sign-in, lines joined by `\n`: the one layout [`len`]
/// counts and [`build`] writes, with no text made on the way.
fn lay_out(sign_in: &SignIn, out: &mut impl Out) {
    let origin = &sign_in.origin;
    // The header: the host, with `http://` for http (ERC-4361 leaves the
    // scheme out for https, its default).
    if !origin.https {
        out.put("http://");
    }
    out.put(&origin.host);
    out.put(HEADER_TAIL);
    out.put("\n");
    out.put(&sign_in.address);
    out.put("\n\n");
    out.put(STATEMENT);
    out.put("\n\nURI: ");
    out.put(if origin.https { "https" } else { "http" });
    out.put("://");
    out.put(&origin.host);
    out.put("\nVersion: 1\nChain ID: ");
    out.put(CHAIN_ID_TEXT);
    out.put("\nNonce: ");
    out.put(&sign_in.nonce);
    out.put("\nIssued At: ");
    out.put(&sign_in.issued_at);
    if let Some(expiry) = &sign_in.expiration_time {
        out.put("\nExpiration Time: ");
        out.put(expiry);
    }
    out.put("\nResources:\n- ");
    out.put(RESOURCE);
}

/// The message's length in bytes, as [`build`] will write it, and the
/// capacity it will have: what a sign-in reserves for it before building it
/// (the machine's `Cx::sign_in_room`). Counted, with nothing allocated.
pub fn len(sign_in: &SignIn) -> usize {
    let mut len = 0;
    lay_out(sign_in, &mut len);
    len
}

/// The message, as main's `buildSiweMessage` lays it out for the storage
/// sign-in: written into one string of exactly [`len`]'s capacity, its one
/// allocation.
pub fn build(sign_in: &SignIn) -> String {
    let mut message = String::with_capacity(len(sign_in));
    lay_out(sign_in, &mut message);
    message
}

/// The message read back, only if it is exactly a storage sign-in: every
/// line as [`build`] writes it, the first line's host the URI's, a web
/// origin, an EIP-55 address, the nonce's and the times' grammars. Any
/// other text is `None`.
pub fn read(message: &str) -> Option<SignIn> {
    let lines: Vec<&str> = message.split('\n').collect();
    let (head, tail) = match lines.len() {
        12 => (&lines[..10], &lines[10..]),
        13 => (&lines[..11], &lines[11..]),
        _ => return None,
    };
    if tail != ["Resources:", &format!("- {RESOURCE}")[..]] {
        return None;
    }
    let uri = head[5].strip_prefix("URI: ")?;
    let origin = WebOrigin::of(uri)?;
    if head[0] != format!("{}{HEADER_TAIL}", origin.lead()) {
        return None;
    }
    let address = head[1];
    if !eip55(address) {
        return None;
    }
    if head[2..5] != ["", STATEMENT, ""]
        || head[6] != "Version: 1"
        || head[7] != format!("Chain ID: {CHAIN_ID}")
    {
        return None;
    }
    let nonce = head[8].strip_prefix("Nonce: ").filter(|n| nonce_ok(n))?;
    let issued_at = head[9]
        .strip_prefix("Issued At: ")
        .filter(|t| issued_at_ok(t))?;
    let expiration_time = match head.get(10) {
        None => None,
        Some(line) => Some(
            line.strip_prefix("Expiration Time: ")
                .filter(|t| expiry_ms(t).is_some())?
                .to_owned(),
        ),
    };
    Some(SignIn {
        origin,
        address: address.to_owned(),
        nonce: nonce.to_owned(),
        issued_at: issued_at.to_owned(),
        expiration_time,
    })
}

/// `0x` and 40 hex digits in EIP-55's mixed case.
fn eip55(text: &str) -> bool {
    fc_evm::parse_address(text).is_ok_and(|address| fc_evm::checksum_address(&address) == text)
}

#[cfg(test)]
mod tests {
    use super::*;

    const ADDRESS: &str = "0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266";

    fn swip() -> SignIn {
        SignIn {
            origin: WebOrigin::of("https://storage.example").unwrap(),
            address: ADDRESS.to_owned(),
            nonce: "8f3a2c1d9e7b4a60".to_owned(),
            issued_at: "2026-11-29T12:00:00Z".to_owned(),
            expiration_time: None,
        }
    }

    /// The SWIP storage extension's test vector, as main's test lays it out.
    const SWIP: &str = "storage.example wants you to sign in with your Ethereum account:\n\
        0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266\n\
        \n\
        Sign in with the key that owns your Swarm storage.\n\
        \n\
        URI: https://storage.example\n\
        Version: 1\n\
        Chain ID: 100\n\
        Nonce: 8f3a2c1d9e7b4a60\n\
        Issued At: 2026-11-29T12:00:00Z\n\
        Resources:\n\
        - urn:swarm-provider:storage-owner";

    #[test]
    fn the_swip_message_is_built_and_read_back() {
        assert_eq!(build(&swip()), SWIP);
        assert_eq!(read(SWIP), Some(swip()));
        // 2026-11-29T12:00:00Z.
        assert_eq!(issued_at(1_795_953_600_999), "2026-11-29T12:00:00Z");
    }

    /// [`len`] counts what [`build`] writes, byte for byte, and `build`
    /// writes it into a string of exactly that capacity: the SWIP's, one
    /// with an expiry, one with a non-ASCII expiry (no sign-in, but its
    /// bytes count as UTF-8), the loopback forms, and the longest nonce a
    /// request's frame can carry.
    #[test]
    fn len_counts_what_build_writes() {
        assert_eq!(CHAIN_ID.to_string(), CHAIN_ID_TEXT);
        let with = |origin: &str, nonce: &str, expiry: Option<&str>| SignIn {
            origin: WebOrigin::of(origin).unwrap(),
            nonce: nonce.to_owned(),
            expiration_time: expiry.map(str::to_owned),
            ..swip()
        };
        for sign_in in [
            swip(),
            with(
                "https://app.storage.example:8443",
                "ABCDefgh12345678",
                Some("2026-11-29T13:05:00.5+01:00"),
            ),
            with(
                "https://storage.example",
                "8f3a2c1d",
                Some("2026-11-29T13:05:00Zé🔐"),
            ),
            with(
                "http://localhost:8787",
                "abcdefgh",
                Some("2026-11-30T00:00:00Z"),
            ),
            with("http://[::1]:3000", "0123456789abcdefABCDEF", None),
            with("https://storage.example", &"a".repeat(1 << 20), None),
        ] {
            let message = build(&sign_in);
            assert_eq!(
                (message.len(), message.capacity()),
                (len(&sign_in), len(&sign_in)),
                "{}",
                &message[..message.len().min(80)]
            );
            if message.is_ascii() {
                assert_eq!(read(&message), Some(sign_in.clone()));
            }
        }
        assert_eq!(len(&swip()), SWIP.len());
    }

    #[test]
    fn web_origins_only() {
        for (origin, lead) in [
            ("https://storage.example", "storage.example"),
            ("https://app.example:8443", "app.example:8443"),
            ("https://[2001:db8::1]", "[2001:db8::1]"),
            ("http://localhost:8787", "http://localhost:8787"),
            ("http://localhost", "http://localhost"),
            ("http://app.localhost:3000", "http://app.localhost:3000"),
            ("http://127.0.0.1:8080", "http://127.0.0.1:8080"),
            ("http://[::1]:8787", "http://[::1]:8787"),
        ] {
            let parsed = WebOrigin::of(origin).unwrap_or_else(|| panic!("{origin}"));
            assert_eq!(
                (parsed.uri(), parsed.lead()),
                (origin.to_owned(), lead.to_owned())
            );
        }
        for origin in [
            "http://storage.example",
            "http://127.0.0.2",
            "http://[::2]",
            "http://localhost.example",
            "bzz://5a5a",
            "ens://app.eth",
            "app.eth",
            "https://",
            "https://Storage.example",
            "https://storage.example/",
            "https://storage.example/path",
            "https://a b.example",
            "https://storage.example\nURI: https://other.example",
            "https://storage.example?x",
            "https://user@storage.example",
            "ftp://storage.example",
        ] {
            assert_eq!(WebOrigin::of(origin), None, "{origin}");
        }
    }

    #[test]
    fn the_page_s_nonce_and_expiry() {
        assert!(nonce_ok("8f3a2c1d") && nonce_ok("ABCDefgh12345678"));
        for nonce in [
            "",
            "1234567",
            "8f3a2c1d-",
            "8f3a 2c1d",
            "8f3a2c1dé",
            "8f3a2c1d\n",
        ] {
            assert!(!nonce_ok(nonce), "{nonce:?}");
        }
        // Date.parse as V8 reads main's pattern: a day past its month's
        // end runs on, `24:00:00` is the next day.
        for (text, ms) in [
            ("2027-01-01T00:00:00Z", 1_798_761_600_000.0),
            ("2027-02-30T00:00:00Z", 1_803_945_600_000.0),
            ("2027-01-01T24:00:00Z", 1_798_848_000_000.0),
            ("2027-01-01T00:00:00.123456789Z", 1_798_761_600_123.0),
            ("2027-01-01T00:00:00+23:59", 1_798_675_260_000.0),
            ("2027-01-01T00:00:00-00:00", 1_798_761_600_000.0),
        ] {
            assert_eq!(expiry_ms(text), Some(ms), "{text}");
        }
        // NaN to Date.parse (deviation sign-in-expiry), or not main's
        // pattern.
        for text in [
            "2027-13-45T99:99:99Z",
            "2027-00-01T00:00:00Z",
            "2027-01-00T00:00:00Z",
            "2027-01-32T00:00:00Z",
            "2027-01-01T24:00:01Z",
            "2027-01-01T23:59:60Z",
            "2027-01-01T00:60:00Z",
            "2027-01-01T00:00:00+24:00",
            "2027-01-01T00:00:00+99:99",
            "2027-01-01T00:00:00.Z",
            "2027-01-01T00:00:00",
            "2027-01-01t00:00:00z",
            "2027-01-01T00:00Z",
            "2027-01-01",
            "+002027-01-01T00:00:00Z",
            "2027-01-01T00:00:00+0100",
            " 2027-01-01T00:00:00Z",
        ] {
            assert_eq!(expiry_ms(text), None, "{text}");
        }
    }

    /// Every line exactly as built: any other text isn't a storage sign-in.
    #[test]
    fn only_a_storage_sign_in_reads() {
        let with_expiry = SignIn {
            expiration_time: Some("2026-11-29T13:05:00.5+01:00".to_owned()),
            ..swip()
        };
        assert_eq!(read(&build(&with_expiry)), Some(with_expiry.clone()));
        let loopback = SignIn {
            origin: WebOrigin::of("http://[::1]:8787").unwrap(),
            ..swip()
        };
        assert_eq!(read(&build(&loopback)), Some(loopback));
        let swap = |from: &str, to: &str| SWIP.replacen(from, to, 1);
        for (why, message) in [
            ("a trailing newline", format!("{SWIP}\n")),
            ("CRLF", SWIP.replace('\n', "\r\n")),
            (
                "another statement",
                swap("Swarm storage.", "Swarm storage!"),
            ),
            (
                "no statement",
                swap(
                    "\nSign in with the key that owns your Swarm storage.\n",
                    "\n",
                ),
            ),
            ("another chain", swap("Chain ID: 100", "Chain ID: 1")),
            ("another version", swap("Version: 1", "Version: 2")),
            ("another resource", swap("storage-owner", "storage-admin")),
            (
                "a second resource",
                format!("{SWIP}\n- https://example.com/terms"),
            ),
            (
                "no resources",
                SWIP.replace("\nResources:\n- urn:swarm-provider:storage-owner", ""),
            ),
            (
                "a URI with a path",
                swap(
                    "URI: https://storage.example",
                    "URI: https://storage.example/login",
                ),
            ),
            (
                "a URI for another host",
                swap("URI: https://storage.example", "URI: https://other.example"),
            ),
            (
                "a header for another host",
                swap("storage.example wants", "other.example wants"),
            ),
            (
                "http on a public host",
                SWIP.replace("storage.example wants", "http://storage.example wants")
                    .replace("URI: https://", "URI: http://"),
            ),
            (
                "http without its scheme in the header",
                swap(
                    "URI: https://storage.example",
                    "URI: http://storage.example",
                ),
            ),
            (
                "a lowercase address",
                SWIP.replace(ADDRESS, &ADDRESS.to_lowercase()),
            ),
            (
                "a bad checksum",
                SWIP.replace(ADDRESS, "0xF39Fd6e51aad88F6F4ce6aB8827279cffFb92266"),
            ),
            (
                "a short nonce",
                swap("Nonce: 8f3a2c1d9e7b4a60", "Nonce: 8f3a2c1"),
            ),
            (
                "a nonce with a space",
                swap("Nonce: 8f3a2c1d9e7b4a60", "Nonce: 8f3a2c1d 9e7b4a60"),
            ),
            ("milliseconds issued", swap("12:00:00Z", "12:00:00.000Z")),
            ("an offset issued", swap("12:00:00Z", "12:00:00+00:00")),
            (
                "an impossible issue",
                swap("2026-11-29T12", "2026-13-29T12"),
            ),
            (
                "an impossible expiry",
                swap(
                    "\nResources:",
                    "\nExpiration Time: 2027-13-45T99:99:99Z\nResources:",
                ),
            ),
            (
                "a Not Before",
                swap(
                    "\nResources:",
                    "\nNot Before: 2026-11-29T12:00:00Z\nResources:",
                ),
            ),
            (
                "a Request ID",
                swap("\nResources:", "\nRequest ID: 1\nResources:"),
            ),
            (
                "lines out of order",
                swap("Version: 1\nChain ID: 100", "Chain ID: 100\nVersion: 1"),
            ),
        ] {
            assert_eq!(read(&message), None, "{why}");
        }
        // 32 bytes: what a SOC's or a stamp's signature covers.
        assert_eq!(read(&"a".repeat(32)), None);
        assert_eq!(read(""), None);
    }

    /// The vectors' sign-ins (`signing.json`'s `storageSignIns`, signed by
    /// ethers there): each reads as one, and is built back byte for byte.
    #[test]
    fn the_vectors_sign_ins_read_and_build_back() {
        let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../../vectors/signing.json");
        let root = fc_json::parse(&std::fs::read_to_string(path).unwrap()).unwrap();
        let cases = root
            .get("storageSignIns")
            .and_then(|c| c.as_array())
            .unwrap();
        assert_eq!(cases.len(), 5);
        for case in cases {
            let message = case.get("message").and_then(|m| m.as_str()).unwrap();
            let sign_in = read(message).unwrap_or_else(|| panic!("{message}"));
            assert_eq!(build(&sign_in), message);
        }
    }
}
