//! What the hops share: the roles and the environment's names, the line
//! format, the grant SID G, and the access masks the test names.

use std::io;
use std::os::windows::ffi::OsStrExt;
use std::path::Path;

use fc_sys::sandbox::sid::Sid;
use sha2::{Digest, Sha256};

/// Set in hop 1 and the probe: which role this process plays. Unset in hop
/// 0, the test as CI runs it.
pub const ROLE: &str = "FC_TOKEN_COMPAT_ROLE";
pub const ROLE_HOP1: &str = "hop1";
pub const ROLE_PROBE: &str = "probe";

/// The probe's environment, set by hop 1 beside main's allowlist.
pub mod env {
    /// The run's name (`C+`, `S1-L`, ...).
    pub const RUN: &str = "FC_TC_RUN";
    /// `A` or `B` (the plan's T7).
    pub const MECH: &str = "FC_TC_MECH";
    /// The integrity level the run ends at: `Medium` or `Low`. Under B the
    /// token starts at Medium and the probe lowers it after its revert.
    pub const IL: &str = "FC_TC_IL";
    /// The run's restricting SIDs, comma-separated, as SID strings.
    pub const RESTRICTING: &str = "FC_TC_RESTRICTING";
    /// The user's SID string.
    pub const USER: &str = "FC_TC_USER";
    /// The run's grant SID G, as a SID string.
    pub const G: &str = "FC_TC_G";
    /// The run's directories: `lock\`, `data\` (the grant) and `outside\`.
    pub const LOCK: &str = "FC_TC_LOCK";
    pub const DATA: &str = "FC_TC_DATA";
    pub const OUTSIDE: &str = "FC_TC_OUTSIDE";
    /// The window station and desktop hop 1 made for the run.
    pub const STATION: &str = "FC_TC_STATION";
    pub const DESKTOP: &str = "FC_TC_DESKTOP";
    /// Under A: the listed `gate.lock` handle's value and its file ID, and
    /// the listed `gate-file.lock` handle's value.
    pub const GATE_LOCK: &str = "FC_TC_GATE_LOCK";
    pub const GATE_LOCK_ID: &str = "FC_TC_GATE_LOCK_ID";
    pub const GATE_FILE: &str = "FC_TC_GATE_FILE";
    /// An inheritable handle hop 1 didn't list (H4): its value and file ID.
    pub const UNLISTED: &str = "FC_TC_UNLISTED";
    pub const UNLISTED_ID: &str = "FC_TC_UNLISTED_ID";
    /// Hop 1's process ID (K3).
    pub const HOP1_PID: &str = "FC_TC_HOP1_PID";
    /// Hop 1's loopback echo ports: TCP on 127.0.0.1 and ::1, UDP on
    /// 127.0.0.1 (N1, N2).
    pub const TCP4: &str = "FC_TC_TCP4";
    pub const TCP6: &str = "FC_TC_TCP6";
    pub const UDP: &str = "FC_TC_UDP";
    /// github.com:443 as hop 1 resolved it (N3).
    pub const GITHUB: &str = "FC_TC_GITHUB";
    /// The DNS servers of the adapters that are up, as hop 1's `ipconfig`
    /// lists them (N5), comma-separated.
    pub const DNS: &str = "FC_TC_DNS";
    /// The adapters that are up, by name (`{GUID}`), comma-separated (N7).
    pub const ADAPTERS: &str = "FC_TC_ADAPTERS";
    /// A named pipe hop 1 made with default security (K6).
    pub const PIPE: &str = "FC_TC_PIPE";
    /// A user-scope DPAPI blob hop 1 made, in hex (K5).
    pub const DPAPI: &str = "FC_TC_DPAPI";
    /// The user's `%APPDATA%`, which main's allowlist doesn't pass (K2).
    pub const APPDATA: &str = "FC_TC_APPDATA";
    /// What the propagating edit on `data\` granted G outside it, as hop 1
    /// read the descriptors back (D6): any of `outside`, `linked`,
    /// `canary`, comma-separated. A check of an object so granted measures
    /// the propagation, not the token, and is left out of K1 and K2.
    pub const GRANTED: &str = "FC_TC_GRANTED";
}

/// What main passes a service from its own environment (freedom-browser's
/// `service-client.js` allowlist; Winsock needs `SystemRoot`).
pub const MAIN_ALLOWLIST: [&str; 6] = [
    "PATH",
    "HOME",
    "USERPROFILE",
    "LANG",
    "RUST_LOG",
    "SystemRoot",
];

/// The namespace G is derived in for this test (§2a).
pub const NAMESPACE: &str = "token-compat";

/// Access masks (winnt.h, WinUser.h). The test names them itself: it calls
/// Windows only through std and fc-sys.
pub mod mask {
    pub const GENERIC_ALL: u32 = 0x1000_0000;
    pub const GENERIC_READ: u32 = 0x8000_0000;
    pub const GENERIC_EXECUTE: u32 = 0x2000_0000;
    pub const DELETE: u32 = 0x0001_0000;
    pub const READ_CONTROL: u32 = 0x0002_0000;
    pub const WRITE_DAC: u32 = 0x0004_0000;
    pub const WRITE_OWNER: u32 = 0x0008_0000;
    pub const MAXIMUM_ALLOWED: u32 = 0x0200_0000;
    pub const FILE_WRITE_ATTRIBUTES: u32 = 0x0100;
    /// T10's entry for G: `FILE_GENERIC_READ | FILE_GENERIC_WRITE | DELETE
    /// | FILE_DELETE_CHILD`, no execute, `WRITE_DAC` or `WRITE_OWNER`.
    pub const GRANT: u32 = 0x0013_01DF;
    pub const PROCESS_VM_READ: u32 = 0x0010;
    pub const PROCESS_DUP_HANDLE: u32 = 0x0040;
    pub const PROCESS_QUERY_INFORMATION: u32 = 0x0400;
    pub const PROCESS_QUERY_LIMITED_INFORMATION: u32 = 0x1000;
    pub const WINSTA_ENUMDESKTOPS: u32 = 0x0001;
    pub const WINSTA_READATTRIBUTES: u32 = 0x0002;
    pub const WINSTA_CREATEDESKTOP: u32 = 0x0008;
    /// `WINSTA_ALL_ACCESS` without the standard rights.
    pub const WINSTA_ALL: u32 = 0x037F;
    pub const DESKTOP_READOBJECTS: u32 = 0x0001;
}

/// G as T6 derives it, in [`NAMESPACE`]: S-1-9-1179796557-a-b-c-d, with
/// a–d the first 16 bytes (big-endian words) of SHA-256 over
/// `freedom-sandbox/1`, a NUL, the namespace, a NUL, and the grant path as
/// UTF-16LE. The exact encoding is WSB-3's to fix; here it only has to be
/// stable per path and differ between paths.
pub fn grant_sid(path: &Path) -> Sid {
    let mut hash = Sha256::new();
    hash.update(b"freedom-sandbox/1\0");
    hash.update(NAMESPACE.as_bytes());
    hash.update(b"\0");
    for unit in path.as_os_str().encode_wide() {
        hash.update(unit.to_le_bytes());
    }
    let digest = hash.finalize();
    let word = |at: usize| {
        u32::from_be_bytes([digest[at], digest[at + 1], digest[at + 2], digest[at + 3]])
    };
    Sid::grant([word(0), word(4), word(8), word(12)])
}

/// A SID as Windows prints it, or its debug form if that fails.
pub fn sid_text(sid: &Sid) -> String {
    sid.to_string_sid().unwrap_or_else(|_| format!("{sid:?}"))
}

/// A file's identity (volume serial, file ID) as one word.
pub fn file_id_text(id: (u64, u128)) -> String {
    format!("{:x}:{:x}", id.0, id.1)
}

/// An error as its Win32 code, or its text when it has none.
pub fn code(error: &io::Error) -> String {
    match error.raw_os_error() {
        Some(code) => code.to_string(),
        None => one_line(&error.to_string()),
    }
}

/// `text` on one line: each run of whitespace a single space, so a detail
/// never breaks the line protocol.
pub fn one_line(text: &str) -> String {
    text.split_whitespace().collect::<Vec<_>>().join(" ")
}

/// An exit status as Windows prints an NTSTATUS: `0xC0000142`.
pub fn status_text(code: u32) -> String {
    format!("{code:#010X}").replacen("0X", "0x", 1)
}

/// `bytes` in lowercase hex, and back.
pub fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

pub fn unhex(text: &str) -> Option<Vec<u8>> {
    if !text.len().is_multiple_of(2) {
        return None;
    }
    (0..text.len())
        .step_by(2)
        .map(|at| u8::from_str_radix(text.get(at..at + 2)?, 16).ok())
        .collect()
}

/// 64 bits that differ from call to call and process to process (std's
/// randomly keyed hasher, over nothing): nonces and DNS query IDs.
pub fn random_u64() -> u64 {
    use std::hash::{BuildHasher, Hasher};
    std::collections::hash_map::RandomState::new()
        .build_hasher()
        .finish()
}
