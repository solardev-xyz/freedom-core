//! The process's network policy, `--network` (design 0007, "Spawn",
//! "Modes"): fixed for the process's life, so confinement applies it before
//! `ipfs.hello` (design 0010), and `ipfs.hello` reports it.
//!
//! ```text
//! --network direct
//! --network socks5:<ip>:<port>
//! --network none
//! ```
//!
//! - **`direct` and `socks5`** are fc-service's forms
//!   ([`fc_service::network::NetworkPolicy`]), which freedom-radicled takes
//!   too, parsed and reported by it.
//! - **`none`** is this service's alone: the process opens no connection and
//!   resolves no name. It is for a process that serves only what its store
//!   holds: freedom-browser's cache-only node, which serves saved pages
//!   while IPFS is off (freedom-browser #1476). Its instances take offline
//!   routing only (`params.rs`), and each one's network is revoked before
//!   the instance is built (`network.rs`), so every connection and lookup
//!   is refused by the service itself; no NAT64 discovery runs, and no DNS
//!   configuration is read (`dns.rs`). Confinement denies every socket where
//!   the OS can ([`NetworkPolicy::confinement`]).
//!
//! It lives apart from `network.rs`, which builds freedom-ipfs's networks,
//! so that a test can confine a process with the service's own policy
//! (`confinement.rs`) using fc-service and fc-nat64 alone
//! (`tests/nat64_confined.rs`).

use std::net::SocketAddr;

use fc_service::confine;
use fc_service::network::NetworkPolicy as Online;
use serde_json::{Value, json};

/// The process's network policy.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NetworkPolicy {
    /// Direct connections, behind the service's own gate.
    Direct,
    /// Every connection through the SOCKS5 proxy at this endpoint.
    Socks5 { proxy: SocketAddr },
    /// No connection and no lookup at all.
    None,
}

impl NetworkPolicy {
    /// Parses `--network`'s value; `None` (no policy) is a usage error.
    pub fn parse(arg: &str) -> Option<NetworkPolicy> {
        if arg == "none" {
            return Some(NetworkPolicy::None);
        }
        Online::parse(arg).map(|online| match online {
            Online::Direct => NetworkPolicy::Direct,
            Online::Socks5 { proxy } => NetworkPolicy::Socks5 { proxy },
        })
    }

    /// fc-service's form of `direct` and `socks5`; nothing for `none`.
    fn online(self) -> Option<Online> {
        match self {
            NetworkPolicy::Direct => Some(Online::Direct),
            NetworkPolicy::Socks5 { proxy } => Some(Online::Socks5 { proxy }),
            NetworkPolicy::None => None,
        }
    }

    /// The policy as `ipfs.hello` reports it: `{ "mode": "direct" }`,
    /// `{ "mode": "socks5", "ip": "127.0.0.1", "port": 9150 }`, or
    /// `{ "mode": "none" }`.
    pub fn to_json(self) -> Value {
        match self.online() {
            Some(online) => online.to_json(),
            None => json!({ "mode": "none" }),
        }
    }

    /// What confinement enforces of it: under `none`, no network at all
    /// (fc-service's `Offline`, as the Radicle import and colibrid have it):
    /// on macOS a Seatbelt profile with no network rule, on Linux seccomp
    /// refusing every socket family and, from Landlock ABI 4, TCP connect
    /// and bind handled with no rule. Windows has no per-process network
    /// rule, so there the service's revoked network is what enforces it
    /// (design 0010, "Windows").
    pub fn confinement(self) -> confine::Network {
        match self.online() {
            Some(online) => online.confinement(),
            None => confine::Network::Offline,
        }
    }
}

// Each test imports what it uses: tests/nat64_confined.rs includes this
// file in a test without the harness, where `cfg(test)` holds but no
// `#[test]` function is built.
#[cfg(test)]
mod tests {
    #[test]
    fn none_beside_fc_services_forms() {
        use super::*;

        assert_eq!(NetworkPolicy::parse("none"), Some(NetworkPolicy::None));
        assert_eq!(NetworkPolicy::parse("direct"), Some(NetworkPolicy::Direct));
        assert_eq!(
            NetworkPolicy::parse("socks5:127.0.0.1:9150"),
            Some(NetworkPolicy::Socks5 {
                proxy: "127.0.0.1:9150".parse().unwrap()
            })
        );
        // fc-service's refusals stand, and `none` is that word alone.
        for arg in [
            "",
            "None",
            "NONE",
            "none ",
            " none",
            "no",
            "off",
            "offline",
            "socks5:none",
            "socks5:localhost:9150",
        ] {
            assert_eq!(NetworkPolicy::parse(arg), None, "{arg:?}");
        }
    }

    #[test]
    fn hello_reports_it_and_confinement_takes_it() {
        use super::*;

        assert_eq!(NetworkPolicy::None.to_json(), json!({ "mode": "none" }));
        assert_eq!(NetworkPolicy::Direct.to_json(), json!({ "mode": "direct" }));
        let socks5 = NetworkPolicy::parse("socks5:[::1]:9150").unwrap();
        assert_eq!(
            socks5.to_json(),
            json!({ "mode": "socks5", "ip": "::1", "port": 9150 })
        );
        assert_eq!(NetworkPolicy::None.confinement(), confine::Network::Offline);
        assert_eq!(
            NetworkPolicy::Direct.confinement(),
            confine::Network::Direct
        );
        assert_eq!(
            socks5.confinement(),
            confine::Network::Socks5 {
                port: 9150,
                loopback: true
            }
        );
    }
}
