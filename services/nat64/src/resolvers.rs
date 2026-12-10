//! The resolvers discovery asks (design 0007, "Network-specific NAT64
//! prefixes", *Which resolvers, per OS*): the ones each interface learned,
//! read where the OS keeps them, not only the effective list, since a
//! manual setting, a VPN's resolver or a local recursive resolver can stand
//! in front of an interface's own. Only an access network's own DNS64
//! synthesizes for it (RFC 8880 §7.1).
//!
//! - **Linux** (and any other Unix but macOS): `/etc/resolv.conf`, and the
//!   servers systemd-resolved exports to `/run/systemd/resolve/resolv.conf`
//!   when it runs. Files only, by choice: resolved's D-Bus API isn't read.
//! - **macOS:** each network service's DNS state in the SystemConfiguration
//!   dynamic store (`State:/Network/Service/<id>/DNS`), and
//!   `/etc/resolv.conf`.
//! - **Windows:** each adapter that is up: its DNS servers
//!   (`GetAdaptersAddresses`), and the servers DHCP gave it
//!   (`DhcpNameServer` under its `Tcpip` parameters), which a manual
//!   setting overrides in the first list. Windows's defaults,
//!   `fec0:0:0:ffff::1` to `::3`, which it lists for an adapter with no DNS
//!   server configured, are asked only when the adapter that lists one is
//!   the one Windows routes it through: a network can route them to its
//!   resolvers (RFC 6586 §3.2). The loopback pseudo-interface lists them
//!   too, and never carries their route.
//!
//! Every resolver is asked on port 53. A link-local IPv6 resolver needs its
//! interface: a zone that names one the OS can't find, or none, leaves it
//! [`Learned::Unaskable`], which discovery counts as a resolver that failed.
//!
//! **Each resolver comes with the adapters that list it** ([`Listed`]), its
//! access networks, where the OS says (#615): a timeout doesn't count while
//! another resolver of each of them answers (see the crate's comment).
//! - **Windows:** the adapter (`GetAdaptersAddresses`' adapter name, a
//!   GUID), for its DNS servers and its `DhcpNameServer` alike.
//! - **macOS:** the network service whose DNS state lists it (its dynamic
//!   store key). A server `/etc/resolv.conf` lists and no service does has
//!   none.
//! - **Linux:** none. Neither file says which link a server is for, and
//!   `/etc/resolv.conf` can hold a VPN's servers beside the access
//!   network's, so each resolver is a group of its own: its timeout counts,
//!   as before. One group for the whole file would let a VPN's answering
//!   resolver excuse the access network's silent DNS64, the one whose
//!   prefix matters (RFC 8880 §7.1).

use std::net::{IpAddr, Ipv6Addr, SocketAddr, SocketAddrV6};

/// DNS's port.
pub const PORT: u16 = 53;

/// A resolver the OS lists.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum Learned {
    /// One to ask, at this address.
    Ask(SocketAddr),
    /// A link-local IPv6 resolver whose interface can't be found (its
    /// address, as listed).
    Unaskable(String),
    /// A file that lists resolvers exists but can't be read: confinement
    /// refuses one that was replaced while the process runs (design 0010).
    /// What it lists is unknown, so discovery counts it as a failure, and
    /// the state can't be known.
    Unreadable,
}

/// An adapter (Windows) or network service (macOS) that lists resolvers:
/// an access network, by an identity the OS gives it.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Adapter(pub String);

/// A resolver the OS lists, with the adapters that list it (#615).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Listed {
    pub resolver: Learned,
    /// Each adapter that lists it, once, in the order found. None where
    /// the OS doesn't say (Linux's files, and on macOS a server only
    /// `/etc/resolv.conf` lists): the resolver is then a group of its own,
    /// and its timeout always counts.
    pub adapters: Vec<Adapter>,
}

impl Listed {
    /// `resolver`, as `adapter` lists it.
    pub fn on(adapter: Adapter, resolver: Learned) -> Listed {
        Listed {
            resolver,
            adapters: vec![adapter],
        }
    }
}

impl From<Learned> for Listed {
    /// A resolver no adapter is known to list.
    fn from(resolver: Learned) -> Listed {
        Listed {
            resolver,
            adapters: Vec::new(),
        }
    }
}

/// The resolvers the OS lists now, each once, in the order found, with
/// the adapters that list them, read as `client` (the name macOS's dynamic
/// store session carries).
pub fn learned(client: &'static str) -> Vec<Listed> {
    dedup(os::learned(client))
}

/// Each resolver once, in the order first found, with every adapter that
/// lists it, each once, in the order found. A listing without an adapter
/// adds none: on macOS, `/etc/resolv.conf` repeats a service's servers.
pub fn dedup(listed: impl IntoIterator<Item = Listed>) -> Vec<Listed> {
    let mut seen: Vec<Listed> = Vec::new();
    for item in listed {
        match seen
            .iter_mut()
            .find(|known| known.resolver == item.resolver)
        {
            Some(known) => {
                for adapter in item.adapters {
                    if !known.adapters.contains(&adapter) {
                        known.adapters.push(adapter);
                    }
                }
            }
            None => seen.push(item),
        }
    }
    seen
}

/// The `nameserver` lines of a resolv.conf, in order: each address and its
/// zone (`fe80::1%eth0`), if it has one. Comments (`#`, `;`) and other
/// lines are skipped, as is an address that doesn't parse.
pub fn resolv_conf(text: &str) -> Vec<(IpAddr, Option<String>)> {
    text.lines()
        .filter_map(|line| {
            let line = line.split(['#', ';']).next().unwrap_or_default();
            let mut words = line.split_whitespace();
            if words.next() != Some("nameserver") {
                return None;
            }
            address(words.next()?)
        })
        .collect()
}

/// An address as a resolver list writes it, with its zone, if any.
pub fn address(text: &str) -> Option<(IpAddr, Option<String>)> {
    let (ip, zone) = match text.split_once('%') {
        Some((ip, zone)) => (ip, Some(zone.to_string())),
        None => (text, None),
    };
    Some((ip.parse().ok()?, zone.filter(|zone| !zone.is_empty())))
}

/// The resolver at `ip`, with `zone` (a number, or an interface's name that
/// `index` finds) when it is link-local IPv6. Elsewhere a zone is ignored.
pub fn learn(ip: IpAddr, zone: Option<&str>, index: impl Fn(&str) -> Option<u32>) -> Learned {
    match ip {
        IpAddr::V6(v6) if is_link_local(v6) => {
            let scope = zone.and_then(|zone| zone.parse::<u32>().ok().or_else(|| index(zone)));
            match scope {
                Some(scope) if scope != 0 => {
                    Learned::Ask(SocketAddr::V6(SocketAddrV6::new(v6, PORT, 0, scope)))
                }
                _ => Learned::Unaskable(match zone {
                    Some(zone) => format!("{v6}%{zone}"),
                    None => v6.to_string(),
                }),
            }
        }
        ip => Learned::Ask(SocketAddr::new(ip, PORT)),
    }
}

/// `fe80::/10`.
fn is_link_local(ip: Ipv6Addr) -> bool {
    ip.segments()[0] & 0xffc0 == 0xfe80
}

/// The servers a Windows `DhcpNameServer` value lists, separated by spaces
/// or commas.
#[cfg(any(windows, test))]
pub fn dhcp_name_servers(value: &str) -> Vec<(IpAddr, Option<String>)> {
    value
        .split([' ', ','])
        .filter(|item| !item.is_empty())
        .filter_map(address)
        .collect()
}

/// The three DNS servers Windows lists for an adapter that has none
/// configured: `fec0:0:0:ffff::1` to `::3`, in the deprecated site-local
/// range (RFC 3879).
///
/// - **A network can serve them:** it can route them to its own resolvers
///   (RFC 6586 §3.2 put its DNS64 there), on its access adapter or through
///   a VPN's specific routes. So one is asked when an adapter that lists it
///   is the one Windows routes it through, and a timeout there is a
///   failure, as for any resolver.
/// - **Skipped when the adapter listing it doesn't carry its route:** the
///   loopback pseudo-interface always, and a VPN's adapter whose routes
///   don't cover it. The address leads to another network, whose own
///   resolvers are asked. On a Windows 11 client, each default listed so
///   timed out, and a resolver that fails keeps discovery from ever being
///   **known** (design 0007).
/// - **Skipped when Windows has no route to it:** nothing can answer there
///   now. Each round reads the lists and the routes again, so a route that
///   appears later is taken.
///
/// Another `fec0::/10` address, or one of these in a Linux or macOS list,
/// is asked as any resolver is.
#[cfg(any(windows, test))]
pub const WINDOWS_PLACEHOLDERS: [Ipv6Addr; 3] = [
    Ipv6Addr::new(0xfec0, 0, 0, 0xffff, 0, 0, 0, 1),
    Ipv6Addr::new(0xfec0, 0, 0, 0xffff, 0, 0, 0, 2),
    Ipv6Addr::new(0xfec0, 0, 0, 0xffff, 0, 0, 0, 3),
];

/// Whether `ip` is one of [`WINDOWS_PLACEHOLDERS`].
#[cfg(any(windows, test))]
pub fn is_windows_placeholder(ip: IpAddr) -> bool {
    matches!(ip, IpAddr::V6(v6) if WINDOWS_PLACEHOLDERS.contains(&v6))
}

/// The resolvers one Windows adapter lists: its DNS servers, then the
/// servers its `DhcpNameServer` value lists, if it has one. A link-local
/// resolver is on the adapter's own interface, `scope` (its IPv6 interface
/// index); a zone in the value is ignored. A placeholder
/// ([`WINDOWS_PLACEHOLDERS`]), from either list, is kept only when
/// `routed_here` says Windows routes it through this adapter
/// ([`routed_through`]). Every other address is kept, as listed.
///
/// A skipped one is never added, so the deduplicated list across adapters
/// still asks it once when the adapter that carries its route lists it too.
#[cfg(any(windows, test))]
pub fn windows_adapter(
    dns_servers: &[IpAddr],
    dhcp_name_server: Option<&str>,
    scope: u32,
    routed_here: impl Fn(Ipv6Addr) -> bool,
) -> Vec<Learned> {
    let index = |_: &str| Some(scope);
    let zone = scope.to_string();
    let dhcp = dhcp_name_server.map(dhcp_name_servers).unwrap_or_default();
    dns_servers
        .iter()
        .copied()
        .chain(dhcp.into_iter().map(|(ip, _)| ip))
        .filter(|ip| match ip {
            IpAddr::V6(v6) if is_windows_placeholder(*ip) => routed_here(*v6),
            _ => true,
        })
        .map(|ip| match ip {
            IpAddr::V6(_) => learn(ip, Some(zone.as_str()), index),
            IpAddr::V4(_) => learn(ip, None, index),
        })
        .collect()
}

/// The source address the OS would send to `ip` (port 53) from, which
/// says the interface it routes `ip` through. `None` when it has no route,
/// or no IPv6. A UDP socket bound to `::` is connected to it: a UDP
/// connect sends nothing, it only makes the stack choose the route and the
/// source address.
#[cfg(any(windows, test))]
pub fn route_source(ip: Ipv6Addr) -> Option<IpAddr> {
    let socket = std::net::UdpSocket::bind((Ipv6Addr::UNSPECIFIED, 0)).ok()?;
    socket.connect((ip, PORT)).ok()?;
    socket.local_addr().ok().map(|local| local.ip())
}

/// Whether the route whose source address is `source`
/// ([`route_source`]) goes through the adapter whose own addresses are
/// `own`: the source is one of them. Scope ids aren't compared. No route
/// goes through none.
#[cfg(any(windows, test))]
pub fn routed_through(source: Option<IpAddr>, own: &[IpAddr]) -> bool {
    source.is_some_and(|source| own.contains(&source))
}

/// The `ServerAddresses` a macOS DNS state lists, from its XML property
/// list: the strings of the array after that key.
#[cfg(any(target_os = "macos", test))]
pub fn server_addresses(plist: &str) -> Vec<(IpAddr, Option<String>)> {
    let Some((_, after)) = plist.split_once("<key>ServerAddresses</key>") else {
        return Vec::new();
    };
    let after = after.trim_start();
    let Some(array) = after
        .strip_prefix("<array>")
        .and_then(|array| array.split_once("</array>"))
        .map(|(array, _)| array)
    else {
        return Vec::new();
    };
    array
        .split("<string>")
        .skip(1)
        .filter_map(|item| item.split_once("</string>").map(|(text, _)| text.trim()))
        .filter_map(address)
        .collect()
}

/// The files Linux lists resolvers in, read in this order: the effective
/// list, and what systemd-resolved exports when it runs. A confined service
/// grants them read-only (design 0010).
pub const LINUX_FILES: [&str; 2] = ["/etc/resolv.conf", "/run/systemd/resolve/resolv.conf"];

/// The file macOS lists resolvers in beside the dynamic store: configd
/// writes it (`/etc/resolv.conf`, a link into `/var/run`). A confined
/// service grants it read-only (design 0010).
pub const MACOS_FILES: [&str; 1] = ["/etc/resolv.conf"];

/// The resolvers `files` list, in order, with `index` naming interfaces. A
/// file that doesn't exist lists none. One that exists but can't be read is
/// [`Learned::Unreadable`], never taken as listing none.
pub fn from_files<P: AsRef<std::path::Path>>(
    files: &[P],
    index: impl Fn(&str) -> Option<u32>,
) -> Vec<Learned> {
    let mut found = Vec::new();
    for file in files {
        match std::fs::read_to_string(file) {
            Ok(text) => found.extend(
                resolv_conf(&text)
                    .into_iter()
                    .map(|(ip, zone)| learn(ip, zone.as_deref(), &index)),
            ),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(_) => found.push(Learned::Unreadable),
        }
    }
    found
}

/// An interface's index, by its name: the kernel's `SIOCGIFINDEX`, on a
/// datagram socket of its own, through rustix's safe call.
///
/// - **Confined:** design 0010 allows freedom-ipfsd this one `ioctl`, and
///   `AF_INET` sockets. Sysfs's `/sys/class/net/<name>/ifindex` isn't read:
///   it resolves into `/sys/devices`, which no grant covers.
/// - **An interface that appears later** is found too: the kernel answers
///   for whatever exists at the call.
///
/// `None` for a name the kernel doesn't know, or if it can't be asked.
#[cfg(target_os = "linux")]
pub fn interface_index(name: &str) -> Option<u32> {
    use rustix::net::{AddressFamily, SocketFlags, SocketType};
    if name.is_empty() {
        return None;
    }
    let socket = rustix::net::socket_with(
        AddressFamily::INET,
        SocketType::DGRAM,
        SocketFlags::CLOEXEC,
        None,
    )
    .ok()?;
    rustix::net::netdevice::name_to_index(&socket, name)
        .ok()
        .filter(|index| *index != 0)
}

#[cfg(not(any(target_os = "macos", windows)))]
mod os {
    use super::{LINUX_FILES, Listed, from_files};

    /// The files' resolvers, none with an adapter: neither file says which
    /// link a server is for.
    pub fn learned(_client: &'static str) -> Vec<Listed> {
        from_files(&LINUX_FILES, index)
            .into_iter()
            .map(Listed::from)
            .collect()
    }

    /// An interface's index, by its name ([`super::interface_index`]).
    #[cfg(target_os = "linux")]
    fn index(name: &str) -> Option<u32> {
        super::interface_index(name)
    }

    /// Elsewhere, none: a named zone is unaskable.
    #[cfg(not(target_os = "linux"))]
    fn index(_name: &str) -> Option<u32> {
        None
    }
}

#[cfg(target_os = "macos")]
mod os {
    use super::{Adapter, Listed, MACOS_FILES, from_files, learn, server_addresses};
    use system_configuration::core_foundation::propertylist::{
        create_data, kCFPropertyListXMLFormat_v1_0,
    };
    use system_configuration::dynamic_store::SCDynamicStoreBuilder;

    /// The network services' DNS state.
    const PATTERN: &str = "State:/Network/Service/[^/]+/DNS";

    /// The network services' resolvers, each with its service, then
    /// `/etc/resolv.conf`'s, with none.
    pub fn learned(client: &'static str) -> Vec<Listed> {
        let interfaces = if_addrs::get_if_addrs().unwrap_or_default();
        let index = |name: &str| {
            interfaces
                .iter()
                .find(|interface| interface.name == name)
                .and_then(|interface| interface.index)
        };
        let mut found = dynamic_store(client, index);
        found.extend(
            from_files(&MACOS_FILES, index)
                .into_iter()
                .map(Listed::from),
        );
        found
    }

    /// The network services' resolvers, from the dynamic store, each with
    /// the service whose DNS state lists it (its key).
    pub fn dynamic_store(client: &'static str, index: impl Fn(&str) -> Option<u32>) -> Vec<Listed> {
        let mut found: Vec<Listed> = Vec::new();
        if let Some(store) = SCDynamicStoreBuilder::new(client).build()
            && let Some(keys) = store.get_keys(PATTERN)
        {
            for key in keys.iter() {
                let Some(state) = store.get(key.clone()) else {
                    continue;
                };
                // The state as XML: reading the dictionary directly needs
                // unsafe code, which this crate forbids.
                let Ok(xml) = create_data(state.as_CFTypeRef(), kCFPropertyListXMLFormat_v1_0)
                else {
                    continue;
                };
                let text = String::from_utf8_lossy(xml.bytes()).into_owned();
                let service = Adapter(key.to_string());
                found.extend(server_addresses(&text).into_iter().map(|(ip, zone)| {
                    Listed::on(service.clone(), learn(ip, zone.as_deref(), &index))
                }));
            }
        }
        found
    }
}

#[cfg(windows)]
mod os {
    use super::{
        Adapter, Listed, WINDOWS_PLACEHOLDERS, route_source, routed_through, windows_adapter,
    };
    use ipconfig::OperStatus;
    use std::net::Ipv6Addr;

    /// Each adapter's resolvers, with the adapter (its name, a GUID).
    pub fn learned(_client: &'static str) -> Vec<Listed> {
        let Ok(adapters) = ipconfig::get_adapters() else {
            return Vec::new();
        };
        // Where Windows routes each placeholder, read once a round, so
        // every adapter is judged by the same routes.
        let sources = WINDOWS_PLACEHOLDERS.map(route_source);
        let mut found = Vec::new();
        for adapter in adapters
            .iter()
            .filter(|adapter| adapter.oper_status() == OperStatus::IfOperStatusUp)
        {
            let routed_here = |placeholder: Ipv6Addr| {
                WINDOWS_PLACEHOLDERS
                    .iter()
                    .zip(sources)
                    .any(|(listed, source)| {
                        *listed == placeholder && routed_through(source, adapter.ip_addresses())
                    })
            };
            let path = format!(
                r"SYSTEM\CurrentControlSet\Services\Tcpip\Parameters\Interfaces\{}",
                adapter.adapter_name()
            );
            let dhcp = windows_registry::LOCAL_MACHINE
                .open(&path)
                .and_then(|key| key.get_string("DhcpNameServer"))
                .ok();
            let listing = Adapter(adapter.adapter_name().to_string());
            found.extend(
                windows_adapter(
                    adapter.dns_servers(),
                    dhcp.as_deref(),
                    adapter.ipv6_if_index(),
                    routed_here,
                )
                .into_iter()
                .map(|resolver| Listed::on(listing.clone(), resolver)),
            );
        }
        found
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(text: &str) -> IpAddr {
        text.parse().unwrap()
    }

    /// The kernel names `lo`, and no interface `nosuch0`.
    #[cfg(target_os = "linux")]
    #[test]
    fn interfaces_are_looked_up_by_the_kernel() {
        assert!(super::interface_index("lo").is_some_and(|index| index > 0));
        assert_eq!(super::interface_index("nosuch0"), None);
        assert_eq!(super::interface_index(""), None);
        assert_eq!(
            super::interface_index("a-name-far-too-long-for-ifnamsiz"),
            None
        );
    }

    /// A missing file lists none; one that exists but can't be read is
    /// unreadable, never none.
    #[test]
    fn files_list_their_resolvers_and_an_unreadable_one_says_so() {
        let dir = std::env::temp_dir().join(format!("fc-nat64-files-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let listed = dir.join("resolv.conf");
        std::fs::write(&listed, "nameserver 192.0.2.53\n").unwrap();
        // A directory can't be read as a file, even by root.
        let unreadable = dir.join("unreadable");
        std::fs::create_dir_all(&unreadable).unwrap();
        let none = |_: &str| None;
        assert_eq!(
            super::from_files(&[&listed, &dir.join("missing")], none),
            vec![Learned::Ask("192.0.2.53:53".parse().unwrap())]
        );
        assert_eq!(
            super::from_files(&[&unreadable, &listed], none),
            vec![
                Learned::Unreadable,
                Learned::Ask("192.0.2.53:53".parse().unwrap())
            ]
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn resolv_conf_lists_its_nameservers_in_order() {
        let text = "\
# Generated by NetworkManager
search lan
nameserver 192.168.1.1
nameserver   2001:db8::53   # trailing comment
; nameserver 10.0.0.1
nameserver fe80::1%eth0
nameserver not-an-address
options edns0
nameserver 9.9.9.9;comment
";
        assert_eq!(
            resolv_conf(text),
            vec![
                (ip("192.168.1.1"), None),
                (ip("2001:db8::53"), None),
                (ip("fe80::1"), Some("eth0".to_string())),
                (ip("9.9.9.9"), None),
            ]
        );
        assert!(resolv_conf("").is_empty());
    }

    #[test]
    fn a_link_local_resolver_needs_its_interface() {
        let index = |name: &str| (name == "eth0").then_some(2);
        assert_eq!(
            learn(ip("fe80::1"), Some("eth0"), index),
            Learned::Ask("[fe80::1%2]:53".parse().unwrap())
        );
        assert_eq!(
            learn(ip("fe80::1"), Some("7"), index),
            Learned::Ask("[fe80::1%7]:53".parse().unwrap())
        );
        assert_eq!(
            learn(ip("fe80::1"), Some("wlan9"), index),
            Learned::Unaskable("fe80::1%wlan9".to_string())
        );
        assert_eq!(
            learn(ip("fe80::1"), None, index),
            Learned::Unaskable("fe80::1".to_string())
        );
        assert_eq!(
            learn(ip("fe80::1"), Some("0"), index),
            Learned::Unaskable("fe80::1%0".to_string())
        );
        // Elsewhere a zone is ignored.
        assert_eq!(
            learn(ip("2001:db8::53"), Some("eth0"), index),
            Learned::Ask("[2001:db8::53]:53".parse().unwrap())
        );
        assert_eq!(
            learn(ip("127.0.0.53"), None, index),
            Learned::Ask("127.0.0.53:53".parse().unwrap())
        );
        // fec0:: isn't link-local.
        assert_eq!(
            learn(ip("febf::1"), None, index),
            Learned::Unaskable("febf::1".to_string())
        );
        assert_eq!(
            learn(ip("fec0::1"), None, index),
            Learned::Ask("[fec0::1]:53".parse().unwrap())
        );
    }

    #[test]
    fn a_resolver_is_listed_once() {
        let a = Learned::Ask("127.0.0.53:53".parse().unwrap());
        let b = Learned::Ask("192.168.1.1:53".parse().unwrap());
        let unlisted = |resolver: &Learned| Listed::from(resolver.clone());
        assert_eq!(
            dedup([unlisted(&a), unlisted(&b), unlisted(&a), unlisted(&b)]),
            vec![unlisted(&a), unlisted(&b)]
        );
    }

    /// Listed once, a resolver keeps every adapter that lists it, each
    /// once, in order; a listing without one, such as macOS's
    /// `/etc/resolv.conf` repeating a service's servers, adds none.
    #[test]
    fn a_resolver_listed_twice_keeps_every_adapter_that_lists_it() {
        let a = Learned::Ask("192.168.1.1:53".parse().unwrap());
        let b = Learned::Ask("[2001:db8::53]:53".parse().unwrap());
        let wifi = || Adapter("wifi".into());
        let vpn = || Adapter("vpn".into());
        assert_eq!(
            dedup([
                Listed::on(wifi(), a.clone()),
                Listed::from(a.clone()),
                Listed::from(b.clone()),
                Listed::on(vpn(), a.clone()),
                Listed::on(wifi(), a.clone()),
                Listed::from(b.clone()),
            ]),
            vec![
                Listed {
                    resolver: a.clone(),
                    adapters: vec![wifi(), vpn()],
                },
                Listed::from(b.clone()),
            ]
        );
        // A resolver first listed without one takes the adapter after.
        assert_eq!(
            dedup([Listed::from(b.clone()), Listed::on(vpn(), b.clone())]),
            vec![Listed::on(vpn(), b)]
        );
    }

    #[test]
    fn dhcp_name_server_values_split_on_spaces_and_commas() {
        assert_eq!(
            dhcp_name_servers("192.168.1.1 192.168.1.2,10.0.0.1 , bogus"),
            vec![
                (ip("192.168.1.1"), None),
                (ip("192.168.1.2"), None),
                (ip("10.0.0.1"), None),
            ]
        );
        assert!(dhcp_name_servers("").is_empty());
    }

    /// Windows's three placeholders, and no other address.
    #[test]
    fn windows_placeholders_are_the_three_fec0_defaults() {
        for placeholder in ["fec0:0:0:ffff::1", "fec0:0:0:ffff::2", "fec0:0:0:ffff::3"] {
            assert!(is_windows_placeholder(ip(placeholder)), "{placeholder}");
        }
        for kept in [
            "fec0:0:0:ffff::",
            "fec0:0:0:ffff::4",
            "fec0:0:0:fffe::1",
            "fec0::1",
            "fd00::53",
            "fe80::1",
            "2001:db8::53",
            "::ffff:192.168.1.1",
            "192.168.1.1",
        ] {
            assert!(!is_windows_placeholder(ip(kept)), "{kept}");
        }
    }

    /// `routed_here` for an adapter whose own addresses are `own`, where
    /// Windows routes a placeholder from the address `source` gives (none:
    /// no route).
    fn routes<'a>(
        source: impl Fn(Ipv6Addr) -> Option<&'a str> + 'a,
        own: &'a [IpAddr],
    ) -> impl Fn(Ipv6Addr) -> bool + 'a {
        move |placeholder| routed_through(source(placeholder).map(ip), own)
    }

    /// A route goes through an adapter when its source address is one of
    /// the adapter's own; no route goes through none.
    #[test]
    fn a_route_goes_through_the_adapter_that_owns_its_source() {
        let wifi = [ip("192.168.1.20"), ip("2001:db8:1::20"), ip("fe80::20")];
        assert!(routed_through(Some(ip("2001:db8:1::20")), &wifi));
        assert!(routed_through(Some(ip("fe80::20")), &wifi));
        assert!(!routed_through(Some(ip("2001:db8:1::21")), &wifi));
        assert!(!routed_through(Some(ip("::1")), &wifi));
        assert!(!routed_through(None, &wifi));
        assert!(!routed_through(Some(ip("2001:db8:1::20")), &[]));
    }

    /// The OS routes `::1` from `::1`.
    #[test]
    fn the_route_to_loopback_is_from_loopback() {
        assert_eq!(route_source(Ipv6Addr::LOCALHOST), Some(ip("::1")));
    }

    /// An adapter's DNS servers come first, then its DHCP servers', each
    /// link-local one on the adapter's interface. A placeholder is kept
    /// only where Windows routes it through the adapter that lists it,
    /// from either list; every other server is kept as listed. The shared
    /// `learn` still asks them.
    #[test]
    fn a_windows_adapter_keeps_a_placeholder_only_where_it_is_routed() {
        let ask = |text: &str| Learned::Ask(text.parse().unwrap());
        let placeholders = [
            ip("fec0:0:0:ffff::1"),
            ip("fec0:0:0:ffff::2"),
            ip("fec0:0:0:ffff::3"),
        ];
        let asked = vec![
            ask("[fec0:0:0:ffff::1]:53"),
            ask("[fec0:0:0:ffff::2]:53"),
            ask("[fec0:0:0:ffff::3]:53"),
        ];
        let wifi = [ip("192.168.1.20"), ip("2001:db8:1::20"), ip("fe80::20")];
        let loopback = [ip("::1"), ip("127.0.0.1")];
        let vpn = [ip("10.64.0.5"), ip("fd7a::5"), ip("fe80::5")];
        let via_wifi = |_| Some("2001:db8:1::20");
        let via_vpn = |_| Some("fd7a::5");
        let nowhere = |_| None;

        // As on the Windows 11 client: the loopback pseudo-interface and a
        // VPN's adapter list them, and the route goes through Wi-Fi.
        assert!(windows_adapter(&placeholders, None, 1, routes(via_wifi, &loopback)).is_empty());
        assert!(
            windows_adapter(&placeholders, Some(""), 1, routes(via_wifi, &loopback)).is_empty()
        );
        assert_eq!(
            windows_adapter(
                &[placeholders[0], ip("10.64.0.1"), placeholders[1]],
                Some("fec0:0:0:ffff::3"),
                9,
                routes(via_wifi, &vpn),
            ),
            vec![ask("10.64.0.1:53")]
        );
        // No route: nothing to ask there.
        assert!(windows_adapter(&placeholders, None, 9, routes(nowhere, &vpn)).is_empty());
        // Routed through the adapter that lists them: an access network's,
        // or a VPN's specific routes.
        assert_eq!(
            windows_adapter(&placeholders, None, 4, routes(via_wifi, &wifi)),
            asked
        );
        assert_eq!(
            windows_adapter(&placeholders, None, 9, routes(via_vpn, &vpn)),
            asked
        );
        // Through its link-local address too.
        assert_eq!(
            windows_adapter(&placeholders, None, 9, routes(|_| Some("fe80::5"), &vpn)),
            asked
        );
        // Each placeholder by its own route.
        let split = |placeholder: Ipv6Addr| {
            (placeholder == Ipv6Addr::new(0xfec0, 0, 0, 0xffff, 0, 0, 0, 2)).then_some("fd7a::5")
        };
        assert_eq!(
            windows_adapter(&placeholders, None, 9, routes(split, &vpn)),
            vec![ask("[fec0:0:0:ffff::2]:53")]
        );

        let mixed = [
            ip("192.168.1.1"),
            ip("fec0:0:0:ffff::1"),
            ip("fd00::53"),
            ip("fe80::1"),
            ip("fec0::1"),
        ];
        let dhcp = Some("fec0:0:0:ffff::2 10.0.0.1,fe80::2%9 fec0:0:0:ffff::4");
        assert_eq!(
            windows_adapter(&mixed, dhcp, 7, routes(via_wifi, &wifi)),
            vec![
                ask("192.168.1.1:53"),
                ask("[fec0:0:0:ffff::1]:53"),
                ask("[fd00::53]:53"),
                ask("[fe80::1%7]:53"),
                ask("[fec0::1]:53"),
                ask("[fec0:0:0:ffff::2]:53"),
                ask("10.0.0.1:53"),
                ask("[fe80::2%7]:53"),
                ask("[fec0:0:0:ffff::4]:53"),
            ]
        );
        // Every other server is kept, whatever the routes say.
        let others = vec![
            ask("192.168.1.1:53"),
            ask("[fd00::53]:53"),
            ask("[fe80::1%7]:53"),
            ask("[fec0::1]:53"),
            ask("10.0.0.1:53"),
            ask("[fe80::2%7]:53"),
            ask("[fec0:0:0:ffff::4]:53"),
        ];
        assert_eq!(
            windows_adapter(&mixed, dhcp, 7, routes(via_vpn, &wifi)),
            others
        );
        assert_eq!(
            windows_adapter(&mixed, dhcp, 7, routes(nowhere, &wifi)),
            others
        );
        // Only placeholders are asked about their route.
        let none_asked = |placeholder: Ipv6Addr| -> bool {
            panic!("asked about {placeholder}");
        };
        assert_eq!(
            windows_adapter(
                &[ip("fec0::1"), ip("fe80::1")],
                Some("10.0.0.1"),
                0,
                none_asked
            ),
            vec![
                ask("[fec0::1]:53"),
                Learned::Unaskable("fe80::1%0".to_string()),
                ask("10.0.0.1:53"),
            ]
        );
        for placeholder in placeholders {
            assert_eq!(
                learn(placeholder, None, |_| None),
                Learned::Ask(SocketAddr::new(placeholder, PORT))
            );
        }
    }

    /// The adapter that carries a placeholder's route keeps it, and one
    /// that doesn't skips it: across adapters, it is asked once, in either
    /// order.
    #[test]
    fn a_placeholder_one_adapter_keeps_and_another_skips_is_asked_once() {
        let placeholders = [
            ip("fec0:0:0:ffff::1"),
            ip("fec0:0:0:ffff::2"),
            ip("fec0:0:0:ffff::3"),
        ];
        let loopback_own = [ip("::1"), ip("127.0.0.1")];
        let access_own = [ip("2001:db8:1::20")];
        let via_access = |_| Some("2001:db8:1::20");
        let loopback = windows_adapter(&placeholders, None, 1, routes(via_access, &loopback_own));
        let access = windows_adapter(
            &[ip("fec0:0:0:ffff::1")],
            None,
            4,
            routes(via_access, &access_own),
        );
        assert!(loopback.is_empty());
        let listed = |resolvers: &[Learned], adapter: &str| -> Vec<Listed> {
            resolvers
                .iter()
                .map(|resolver| Listed::on(Adapter(adapter.into()), resolver.clone()))
                .collect()
        };
        let (loopback, access) = (listed(&loopback, "loopback"), listed(&access, "access"));
        let expected = vec![Listed::on(
            Adapter("access".into()),
            Learned::Ask("[fec0:0:0:ffff::1]:53".parse().unwrap()),
        )];
        assert_eq!(dedup(loopback.iter().chain(&access).cloned()), expected);
        assert_eq!(dedup(access.iter().chain(&loopback).cloned()), expected);
    }

    /// On Windows, the real check: `::1` is routed through the loopback
    /// pseudo-interface, and no placeholder is.
    #[cfg(windows)]
    #[test]
    fn the_loopback_adapter_carries_no_placeholders_route() {
        let adapters = ipconfig::get_adapters().unwrap();
        let loopback = adapters
            .iter()
            .find(|adapter| adapter.if_type() == ipconfig::IfType::SoftwareLoopback)
            .expect("no loopback adapter");
        let own = loopback.ip_addresses();
        assert!(
            routed_through(route_source(Ipv6Addr::LOCALHOST), own),
            "{own:?}"
        );
        for placeholder in WINDOWS_PLACEHOLDERS {
            let source = route_source(placeholder);
            assert!(!routed_through(source, own), "{placeholder}: {source:?}");
        }
    }

    #[test]
    fn a_macos_dns_state_lists_its_server_addresses() {
        let plist = r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>DomainName</key>
	<string>lan</string>
	<key>ServerAddresses</key>
	<array>
		<string>192.168.1.1</string>
		<string>fe80::1%en0</string>
		<string>2001:db8::53</string>
	</array>
	<key>SearchDomains</key>
	<array>
		<string>10.0.0.9</string>
	</array>
</dict>
</plist>
"#;
        assert_eq!(
            server_addresses(plist),
            vec![
                (ip("192.168.1.1"), None),
                (ip("fe80::1"), Some("en0".to_string())),
                (ip("2001:db8::53"), None),
            ]
        );
        assert!(server_addresses("<plist><dict></dict></plist>").is_empty());
        assert!(server_addresses("<key>ServerAddresses</key><string>1.1.1.1</string>").is_empty());
    }

    /// The OS's list reads without failing; what it holds depends on the
    /// host. Where a host is known to have resolvers (CI's runners set
    /// `FC_NAT64_TEST_OS_RESOLVERS`), the list has one, and on macOS the
    /// dynamic store alone does. Each resolver has the adapters the OS
    /// says list it: on Windows always one at least, from the dynamic
    /// store on macOS one, and on Linux none.
    #[test]
    fn the_os_list_reads() {
        let found = learned("fc-nat64-test");
        for listed in &found {
            match &listed.resolver {
                Learned::Ask(addr) => assert_eq!(addr.port(), PORT),
                Learned::Unaskable(text) => assert!(!text.is_empty()),
                // Unconfined, the OS's files are readable.
                Learned::Unreadable => panic!("an OS resolver file can't be read"),
            }
            if cfg!(windows) {
                assert!(!listed.adapters.is_empty(), "{listed:?}");
            }
            if cfg!(not(any(windows, target_os = "macos"))) {
                assert!(listed.adapters.is_empty(), "{listed:?}");
            }
            for adapter in &listed.adapters {
                assert!(!adapter.0.is_empty(), "{listed:?}");
            }
        }
        #[cfg(target_os = "macos")]
        for listed in os::dynamic_store("fc-nat64-test", |_| None) {
            assert_eq!(listed.adapters.len(), 1, "{listed:?}");
            assert!(
                listed.adapters[0].0.starts_with("State:/Network/Service/"),
                "{listed:?}"
            );
        }
        if std::env::var_os("FC_NAT64_TEST_OS_RESOLVERS").is_some() {
            assert!(!found.is_empty(), "the OS lists no resolver");
            #[cfg(target_os = "macos")]
            {
                let services = os::dynamic_store("fc-nat64-test", |_| None);
                assert!(
                    !services.is_empty(),
                    "the dynamic store lists none: {found:?}"
                );
            }
        }
    }
}
