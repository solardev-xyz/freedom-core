//! The process's one DNS configuration (design 0010, "Name resolution
//! through glibc"; freedom-ipfs #82, #93). In `direct` mode it is first
//! read confined, before `ipfs.hello`, and every instance's network asks
//! it: the gate's HTTP resolver, libp2p's DNS layer and `/dnsaddr`
//! expansion alike. The `resolution` the report gives is that first read.
//! `socks5` reads none: its names go to the proxy. Neither does `none`,
//! which resolves no name.
//!
//! On Unix it is `/etc/resolv.conf` as freedom-ipfs parses it (its first
//! three nameservers, every name looked up as written), or, where that
//! can't be read or parsed, Cloudflare's resolvers, which the report names
//! as the fallback with its reason. On Windows it is the adapters' servers,
//! as hickory reads them.
//!
//! **It follows the system's while the process runs** (freedom-core #616):
//! freedom-ipfs's `SharedDns` reads it again before a lookup once 30 s have
//! passed since the last read, and at once (at most once per 5 s) after a
//! lookup that heard no response from any server: one that failed because
//! every server failed to connect or timed out, or one its caller dropped
//! after 3 s or more, as the delegated routing request's 10 s drops a
//! lookup hickory's default timeouts would keep for about 30 s
//! (freedom-core #629). It swaps it in when its nameservers change. A
//! lookup under way finishes on the configuration it began with. A read
//! runs on the process runtime's blocking pool: no thread of its own, so
//! none starts before `serve`.
//! - **Logged:** each change, with the count of servers and the generation,
//!   and a read that can't be used, with its reason's kind alone
//!   (`unreadable`, `unparseable`), once while reads keep failing so. Never
//!   an address: an unparseable file's reason can quote one.
//! - **In `ipfs.stats`:** the generation and when it last changed
//!   ([`stats`]).
//! - **What confinement keeps from it** (design 0010): on Linux, a
//!   resolv.conf that sits in `/etc` itself and is replaced by a rename
//!   (NetworkManager without systemd-resolved writes it so) can't be read
//!   again, so the current configuration stays until the next process.

use std::time::UNIX_EPOCH;

use fc_service::confine::{Report, Resolution};
use fc_service::log;
use freedom_ipfs_gateway::net::{DnsConfig, DnsEvent, DnsSource, SharedDns, Timing};
use serde_json::{Value, json};

use crate::network::NetworkPolicy;
use crate::testhooks;

/// The longest `resolution` reason, in bytes: the fallback's cause, as
/// freedom-ipfs gives it, can quote an I/O or parse error.
const MAX_REASON: usize = 256;

/// The process's DNS configuration, and where it first came from.
#[derive(Clone, Debug)]
pub struct Dns {
    /// What every `direct` instance's network asks: the configuration now,
    /// which follows the system's.
    pub shared: SharedDns,
    /// What the report says: where the first read's configuration came
    /// from, the system's, parsed, or the fallback and why.
    pub source: DnsSource,
}

/// The configuration under `network`, first read now, and followed from
/// then on: in `direct` mode alone. Called once confined, so every read
/// reads what the rules let through. The reader is the system's, unless a
/// test hook gives a fixture's ([`testhooks::dns`]).
pub fn read(network: &NetworkPolicy) -> Option<Dns> {
    if !matches!(network, NetworkPolicy::Direct) {
        return None;
    }
    let shared = match testhooks::dns() {
        Some((reader, timing)) => SharedDns::following(reader, timing, observe),
        None => SharedDns::following(DnsConfig::system, Timing::default(), observe),
    };
    let source = shared.current().source().clone();
    Some(Dns { shared, source })
}

/// Logs what a read changed: a change with the count of servers and the
/// generation, and a read that can't be used with its reason's kind. Never
/// an address.
fn observe(event: &DnsEvent) {
    match event {
        DnsEvent::Changed {
            servers,
            generation,
        } => log::info(
            "dns configuration changed",
            json!({ "servers": servers, "generation": generation }),
        ),
        DnsEvent::Kept(why) => log::info("dns configuration kept", json!({ "reason": why.kind() })),
        _ => {}
    }
}

/// `ipfs.stats`'s `network.dns`: the configuration's `generation` (0 until
/// it changes), and `changed_at_ms`, when it last changed, in milliseconds
/// since the Unix epoch (`null` until it does). `null` in `socks5` and
/// `none` mode, which have none.
pub fn stats(dns: Option<&Dns>) -> Value {
    let Some(dns) = dns else {
        return Value::Null;
    };
    let changed_at_ms = dns
        .shared
        .changed_at()
        .and_then(|at| at.duration_since(UNIX_EPOCH).ok())
        .and_then(|since| u64::try_from(since.as_millis()).ok());
    json!({ "generation": dns.shared.generation(), "changed_at_ms": changed_at_ms })
}

/// Adds what resolves names to `report`, on Unix, where the configuration
/// is `/etc/resolv.conf`: `resolv_conf` once it parsed, or `fallback` with
/// the reason. Nothing in `socks5` mode, nor on Windows, which has no
/// resolv.conf.
pub fn report(report: &mut Report, dns: Option<&Dns>) {
    if !cfg!(unix) {
        return;
    }
    match dns.map(|dns| &dns.source) {
        Some(DnsSource::System) => report.resolution = Some(Resolution::ResolvConf),
        Some(DnsSource::Fallback(why)) => {
            report.resolution = Some(Resolution::Fallback);
            report.reasons.insert(
                "resolution",
                bounded(format!(
                    "{why}; names resolve through the built-in servers (Cloudflare's)"
                )),
            );
        }
        // A configuration a host gives whole: none here.
        _ => {}
    }
}

/// `text`, cut to [`MAX_REASON`] bytes at a character's boundary.
fn bounded(mut text: String) -> String {
    if text.len() > MAX_REASON {
        let mut end = MAX_REASON;
        while !text.is_char_boundary(end) {
            end -= 1;
        }
        text.truncate(end);
    }
    text
}

#[cfg(test)]
mod tests {
    use super::*;

    fn empty() -> Report {
        Report {
            mechanism: "none".into(),
            files: fc_service::confine::Status::None,
            exec: fc_service::confine::Status::None,
            ipc: fc_service::confine::Status::None,
            network: fc_service::confine::Status::None,
            gaps: Vec::new(),
            reasons: Default::default(),
            resolution: None,
            mitigations: Default::default(),
            memory_cap: None,
            walk: None,
        }
    }

    #[test]
    fn socks5_and_none_read_no_configuration() {
        let proxy = NetworkPolicy::parse("socks5:127.0.0.1:9050").unwrap();
        assert!(read(&proxy).is_none());
        assert!(read(&NetworkPolicy::None).is_none());
        let mut report = empty();
        super::report(&mut report, None);
        assert_eq!(report.resolution, None);
        assert!(report.reasons.is_empty());
        assert_eq!(stats(None), Value::Null);
    }

    /// `direct` follows the system's configuration (on Windows, the
    /// adapters' servers): read again, it is unchanged, and the stats say
    /// generation 0, never changed.
    #[test]
    fn direct_follows_the_systems_configuration() {
        let dns = read(&NetworkPolicy::Direct).unwrap();
        assert!(dns.shared.follows());
        assert_eq!(&dns.source, dns.shared.current().source());
        assert_eq!(
            dns.shared.refresh(),
            freedom_ipfs_gateway::net::Refresh::Unchanged
        );
        assert_eq!(
            stats(Some(&dns)),
            json!({ "generation": 0, "changed_at_ms": null })
        );
    }

    /// A change gives the stats its generation and when it happened.
    #[cfg(unix)]
    #[test]
    fn the_stats_give_the_generation_and_the_last_change() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("resolv.conf");
        std::fs::write(&path, "nameserver 192.0.2.53\n").unwrap();
        let read = path.clone();
        let shared = SharedDns::following(
            move || DnsConfig::from_resolv_conf(&read),
            Timing::default(),
            observe,
        );
        let dns = Dns {
            source: shared.current().source().clone(),
            shared,
        };
        std::fs::write(&path, "nameserver 192.0.2.54\n").unwrap();
        let before = std::time::SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_millis();
        assert!(matches!(
            dns.shared.refresh(),
            freedom_ipfs_gateway::net::Refresh::Changed { generation: 1, .. }
        ));
        let stats = stats(Some(&dns));
        assert_eq!(stats["generation"], 1);
        let at = u128::from(stats["changed_at_ms"].as_u64().unwrap());
        assert!(at >= before && at < before + 60_000, "{stats}");
        // The report still names the first read.
        assert_eq!(dns.source, DnsSource::System);
    }

    #[cfg(unix)]
    #[test]
    fn the_report_names_the_configuration_or_the_fallback_and_why() {
        let dir = tempfile::tempdir().unwrap();
        let parsed = dir.path().join("parsed");
        std::fs::write(&parsed, "nameserver 192.0.2.53\n").unwrap();
        let malformed = dir.path().join("malformed");
        std::fs::write(&malformed, "nameserver not-an-address\n").unwrap();
        let missing = dir.path().join("missing");
        let of = |path: &std::path::Path| {
            let config = DnsConfig::from_resolv_conf(path);
            let source = config.source().clone();
            let shared = SharedDns::fixed(config);
            let mut report = empty();
            super::report(&mut report, Some(&Dns { shared, source }));
            report
        };

        let report = of(&parsed);
        assert_eq!(report.resolution, Some(Resolution::ResolvConf));
        assert!(report.reasons.is_empty());

        for (path, cause) in [
            (&malformed, "couldn't be parsed"),
            (&missing, "couldn't be read"),
        ] {
            let report = of(path);
            assert_eq!(report.resolution, Some(Resolution::Fallback), "{path:?}");
            let why = &report.reasons["resolution"];
            assert!(
                why.contains(cause) && why.contains("built-in servers"),
                "{why}"
            );
        }
    }

    #[test]
    fn a_long_reason_is_cut_at_a_character() {
        let text = format!("{}é", "x".repeat(MAX_REASON - 1));
        let cut = bounded(text);
        assert_eq!(cut.len(), MAX_REASON - 1);
        assert_eq!(bounded("short".into()), "short");
    }
}
