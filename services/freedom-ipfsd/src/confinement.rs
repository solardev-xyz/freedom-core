//! The process's confinement policy (design 0010, "What each service
//! needs"). Apart from the rest of the service, so a test confines a process
//! of its own with exactly this policy (`tests/nat64_confined.rs`): it uses
//! fc-service and fc-nat64 alone, with `policy.rs`.

use std::path::{Path, PathBuf};

use fc_service::confine;

use crate::policy::NetworkPolicy;

/// The policy: the data directory read-write (`read_write`; none for the
/// ephemeral process), NAT64 discovery's resolver files read-only beside the
/// system's own ([`resolver_grants`]), TCP to the proxy's port alone in
/// `socks5` mode and no network at all under `none`, keeping `descriptors`
/// (the lock).
///
/// - **`resolver`:** freedom-ipfs-net resolves names with hickory over
///   `/etc/resolv.conf`'s servers, never through the C library's
///   `getaddrinfo` ([`confine::Resolver::ResolvConf`]): nothing of
///   `nsswitch.conf` or glibc's NSS sources is granted, and the report's
///   `resolution` says `resolv_conf`. Under `none` nothing resolves a name
///   and nothing reads a resolver file ([`confine::Resolver::None`]): no
///   resolver file is granted, NAT64's included.
/// - **`interface_index`:** NAT64 discovery looks up a link-local
///   resolver's named zone (`fe80::1%eth0`) through `SIOCGIFINDEX`, the one
///   `ioctl` this adds, in `direct` mode alone: discovery runs only there.
///   Sysfs's `/sys/class/net/<name>` resolves into `/sys/devices`, which no
///   grant should cover.
/// - **`memory_cap`:** 2 GiB ([`confine::MEMORY_CAP`]), for the persistent
///   and the ephemeral process alike (design 0010, "The memory cap").
pub fn policy(
    read_write: Vec<PathBuf>,
    network: &NetworkPolicy,
    descriptors: Vec<i32>,
) -> confine::Policy {
    let (read_only, resolver) = match network {
        NetworkPolicy::None => (Vec::new(), confine::Resolver::None),
        NetworkPolicy::Direct | NetworkPolicy::Socks5 { .. } => {
            (resolver_grants(), confine::Resolver::ResolvConf)
        }
    };
    confine::Policy {
        read_write,
        read_only,
        read_only_dirs: Vec::new(),
        refer: false,
        min_abi: 1,
        network: network.confinement(),
        resolver,
        descriptors,
        interface_index: matches!(network, NetworkPolicy::Direct),
        times: false,
        symlinks: false,
        modes: false,
        memory_cap: Some(confine::MEMORY_CAP),
    }
}

/// The read-only grants for the files discovery reads its resolvers from:
/// on Linux, `/etc/resolv.conf` and systemd-resolved's export, each where it
/// really lives. A file in `/etc` itself is granted alone, any other by its
/// directory, so a replacement there stays readable. One that can't be read
/// after a replacement makes discovery `unknown` (fc-nat64's
/// `Learned::Unreadable`). On macOS, the file `/etc/resolv.conf` names,
/// which Seatbelt matches by path, so a replacement stays readable.
/// Elsewhere, none.
pub fn resolver_grants() -> Vec<PathBuf> {
    let mut grants = Vec::new();
    let files: &[&str] = if cfg!(target_os = "linux") {
        &fc_nat64::resolvers::LINUX_FILES
    } else if cfg!(target_os = "macos") {
        &fc_nat64::resolvers::MACOS_FILES
    } else {
        &[]
    };
    for file in files {
        if let Some(grant) = confine::resolver_grant(Path::new(file))
            && !grants.contains(&grant)
        {
            grants.push(grant);
        }
    }
    grants
}

// Each test imports what it uses: tests/nat64_confined.rs includes this
// file in a test without the harness, where `cfg(test)` holds but no
// `#[test]` function is built.
#[cfg(test)]
mod tests {
    /// Under `none`: no network, no resolver and no resolver file; the
    /// rest as for the other policies.
    #[test]
    fn none_has_no_network_and_reads_no_resolver_file() {
        use super::*;

        let none = policy(vec![PathBuf::from("/data")], &NetworkPolicy::None, vec![3]);
        assert_eq!(none.network, confine::Network::Offline);
        assert_eq!(none.resolver, confine::Resolver::None);
        assert!(none.read_only.is_empty(), "{:?}", none.read_only);
        assert!(!none.interface_index);
        let direct = policy(
            vec![PathBuf::from("/data")],
            &NetworkPolicy::Direct,
            vec![3],
        );
        assert_eq!(direct.network, confine::Network::Direct);
        assert_eq!(direct.resolver, confine::Resolver::ResolvConf);
        assert_eq!(direct.read_only, resolver_grants());
        assert!(direct.interface_index);
        assert_eq!(
            confine::Policy {
                network: direct.network,
                resolver: direct.resolver,
                read_only: direct.read_only.clone(),
                interface_index: direct.interface_index,
                ..none
            },
            direct
        );
    }
}
