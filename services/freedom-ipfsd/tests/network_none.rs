//! `--network none` through the binary (design 0007, "Modes", `none`): a
//! process that opens no connection and resolves no name, for
//! freedom-browser's cache-only node (#1476), which serves saved pages from
//! the profile's store while IPFS is off.
//!
//! - **What it reports:** `ipfs.hello`'s `network` is `{ "mode": "none" }`,
//!   and `ipfs.stats`' `{ "mode": "none", "nat64": null, "dns": null }`.
//!   NAT64 discovery never runs: the test's resolver gets no datagram.
//! - **`ipfs.start`** takes offline routing alone: every other mode is
//!   refused, as `socks5` refuses all but delegated and offline.
//! - **Remembered providers:** offline routing still tries the providers
//!   the store remembers for a block it doesn't hold. The store remembers,
//!   for a missing block, an HTTP provider, a Bitswap peer over TCP and
//!   QUIC, all at one loopback canary, and an HTTP provider by name. The
//!   canary's host and port are a delegated router's, so a configured
//!   target, which the address policy exempts: only the network's
//!   capability stands between the instance and the canary. A SOCKS5 proxy
//!   listens too, ready to relay to the canary, as a proxy at the address a
//!   `socks5` policy names would. Under `none` the canary gets no connection
//!   and no datagram, the proxy no connection, and the DNS server a `direct`
//!   process would ask no query; and the request is a miss at once, as only
//!   the service's own refusal makes it (with macOS's sandbox alone denying
//!   the sockets, it waits until its deadline). The controls, each on a
//!   store of its own seeded alike: under `socks5` the proxy relays the
//!   instance to the canary (freedom-browser #1476's review: a deny policy
//!   by an address nobody should listen on holds only while nobody does);
//!   under `direct` the canary gets TCP and QUIC, and the name is looked
//!   up.
//!
//! Every server here is on loopback. On Windows no OS rule denies the
//! network (design 0010), so there the canary's silence is the service's
//! own doing; on Linux and macOS confinement denies every socket as well
//! (`tests/confinement.rs` checks the report).

#![cfg(feature = "testhooks")]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use std::net::{SocketAddr, TcpListener, UdpSocket};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use common::*;
use freedom_ipfs_net::socks::fixture::{Destination, SocksFixture};
use hickory_proto::op::{Message, MessageType, ResponseCode};
use serde_json::{Value, json};

/// A Bitswap peer's ID; the canary never completes a handshake as it.
const PEER: &str = "12D3KooWAC7ALVECw2xQHccT3hSUcQU7pJ3hvwV77w1kEevC5kKG";
/// An HTTP provider's name, which only the test's DNS server knows of.
const PROVIDER_NAME: &str = "provider.network-none.example";
/// A block nobody has.
const ABSENT: &str = "bafkreigh2akiscaildcqabsyg3dfr6chu3fgpregiymsck7e7aqa4s52zy";

/// Upstream's SOCKS5 test proxy, on a runtime of the test's own.
struct Proxy {
    fixture: SocksFixture,
    _runtime: tokio::runtime::Runtime,
}

impl Proxy {
    fn start() -> Proxy {
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .unwrap();
        let fixture = runtime.block_on(SocksFixture::start());
        Proxy {
            fixture,
            _runtime: runtime,
        }
    }

    /// `--network` for this proxy.
    fn arg(&self) -> String {
        socks5(self.fixture.addr())
    }

    fn connects(&self) -> Vec<Destination> {
        self.fixture
            .requests()
            .into_iter()
            .filter(|request| request.is_connect())
            .map(|request| request.destination)
            .collect()
    }
}

/// A loopback TCP listener that counts its connections and drops each at
/// once, so a dial fails fast, and a UDP socket on the same port that
/// counts its datagrams.
struct Canary {
    addr: SocketAddr,
    accepted: Arc<AtomicUsize>,
    datagrams: Arc<AtomicUsize>,
}

impl Canary {
    fn start() -> Canary {
        let (listener, udp) = tcp_and_udp_on_one_port();
        let addr = listener.local_addr().unwrap();
        let accepted = Arc::new(AtomicUsize::new(0));
        let counted = accepted.clone();
        std::thread::spawn(move || {
            for _ in listener.incoming() {
                counted.fetch_add(1, Ordering::SeqCst);
            }
        });
        let datagrams = Arc::new(AtomicUsize::new(0));
        count_datagrams(udp, &datagrams);
        Canary {
            addr,
            accepted,
            datagrams,
        }
    }

    /// The connections and datagrams it got.
    fn seen(&self) -> (usize, usize) {
        (
            self.accepted.load(Ordering::SeqCst),
            self.datagrams.load(Ordering::SeqCst),
        )
    }
}

/// A loopback TCP listener and a UDP socket on the same port. A port the
/// OS picked for TCP can be refused for UDP (Windows excludes port ranges
/// per protocol, and another process may hold it), so a few are tried.
fn tcp_and_udp_on_one_port() -> (TcpListener, UdpSocket) {
    let mut last = None;
    for _ in 0..32 {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        match UdpSocket::bind(listener.local_addr().unwrap()) {
            Ok(udp) => return (listener, udp),
            Err(error) => last = Some(error),
        }
    }
    panic!("no loopback port was free over both TCP and UDP: {last:?}");
}

fn count_datagrams(socket: UdpSocket, count: &Arc<AtomicUsize>) {
    let counted = count.clone();
    std::thread::spawn(move || {
        let mut buffer = [0u8; 2048];
        loop {
            // Windows reports an ICMP error from an earlier send on the
            // next receive: not the end of the socket.
            if socket.recv_from(&mut buffer).is_ok() {
                counted.fetch_add(1, Ordering::SeqCst);
            }
        }
    });
}

/// A DNS server on a loopback UDP port: it answers every question with
/// NXDOMAIN, and records each question's name.
struct Dns {
    addr: SocketAddr,
    names: Arc<Mutex<Vec<String>>>,
}

impl Dns {
    fn start() -> Dns {
        let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
        let addr = socket.local_addr().unwrap();
        let names = Arc::new(Mutex::new(Vec::new()));
        let recorded = names.clone();
        std::thread::spawn(move || {
            let mut buffer = [0u8; 2048];
            loop {
                let Ok((read, from)) = socket.recv_from(&mut buffer) else {
                    continue;
                };
                let Ok(query) = Message::from_vec(&buffer[..read]) else {
                    continue;
                };
                let mut reply = Message::new(
                    query.metadata.id,
                    MessageType::Response,
                    query.metadata.op_code,
                );
                reply.metadata.response_code = ResponseCode::NXDomain;
                for question in &query.queries {
                    let name = question.name().to_ascii();
                    recorded
                        .lock()
                        .unwrap()
                        .push(name.trim_end_matches('.').to_ascii_lowercase());
                    reply.add_query(question.clone());
                }
                let _ = socket.send_to(&reply.to_vec().unwrap(), from);
            }
        });
        Dns { addr, names }
    }

    fn names(&self) -> Vec<String> {
        self.names.lock().unwrap().clone()
    }
}

/// A UDP socket on loopback that counts what reaches it: a NAT64
/// discovery resolver that never answers.
struct Silent {
    addr: SocketAddr,
    datagrams: Arc<AtomicUsize>,
}

impl Silent {
    fn start() -> Silent {
        let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
        let addr = socket.local_addr().unwrap();
        let datagrams = Arc::new(AtomicUsize::new(0));
        count_datagrams(socket, &datagrams);
        Silent { addr, datagrams }
    }

    fn datagrams(&self) -> usize {
        self.datagrams.load(Ordering::SeqCst)
    }
}

fn wait_for(timeout: Duration, done: impl Fn() -> bool) -> bool {
    let deadline = Instant::now() + timeout;
    while !done() {
        if Instant::now() >= deadline {
            return false;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    true
}

/// A persistent store for `dirs` that remembers, for [`ABSENT`], an HTTP
/// provider and a Bitswap peer (TCP and QUIC) at `canary`, and an HTTP
/// provider at [`PROVIDER_NAME`] on the canary's port; and a DNS servers
/// file naming `dns`, in the data directory, where a confined process may
/// read it (`FREEDOM_IPFSD_TEST_DNS_SERVERS`). Returns that file's path.
fn seed(dirs: &Dirs, canary: &Canary, dns: &Dns) -> String {
    std::fs::create_dir_all(&dirs.data).unwrap();
    let store =
        freedom_ipfs_store::SqliteBlockStore::open(dirs.data.join("freedom-ipfs.sqlite3"), 1 << 30)
            .unwrap();
    let port = canary.addr.port();
    let records = [
        freedom_ipfs_store::CachedProviderRecord {
            id: None,
            addrs: vec![format!("/ip4/127.0.0.1/tcp/{port}/http")],
        },
        freedom_ipfs_store::CachedProviderRecord {
            id: Some(PEER.to_string()),
            addrs: vec![
                format!("/ip4/127.0.0.1/tcp/{port}"),
                format!("/ip4/127.0.0.1/udp/{port}/quic-v1"),
            ],
        },
        freedom_ipfs_store::CachedProviderRecord {
            id: None,
            addrs: vec![format!("/dns4/{PROVIDER_NAME}/tcp/{port}/http")],
        },
    ];
    store
        .put_provider_records(
            &ABSENT.parse().unwrap(),
            &records,
            Duration::from_secs(3600),
        )
        .unwrap();
    assert!(store.close(Duration::from_secs(2)));
    let servers = dirs.data.join("dns-servers");
    std::fs::write(&servers, format!("{}\n", dns.addr)).unwrap();
    servers.to_str().unwrap().to_string()
}

/// The persistent instance: offline routing, as the cache-only node asks
/// for it, with the canary's host and port a delegated router's, so a
/// configured target.
fn instance(canary: &Canary) -> Value {
    let mut params = disk("p-1");
    params["routing"]["delegated_routers"] = json!([format!("http://{}/routing/v1", canary.addr)]);
    params
}

/// A GET for [`ABSENT`] within `headers_ms`: its reply.
fn get_absent(ipfsd: &mut Ipfsd, headers_ms: u64) -> Value {
    let mut params = get("p-1", &format!("/ipfs/{ABSENT}"));
    params["headers_ms"] = json!(headers_ms);
    let id = ipfsd.request("ipfs.request", params);
    ipfsd.reply(id)
}

/// Whether `reply` is a miss's head: upstream's 502 or 504.
fn is_miss(reply: &Value) -> bool {
    matches!(reply["result"]["status"].as_u64(), Some(502 | 504))
}

#[test]
fn hello_and_stats_report_none_and_discovery_never_runs() {
    let resolver = Silent::start();
    let dirs = Dirs::new();
    let resolvers = resolver.addr.to_string();
    let mut ipfsd = Ipfsd::persistent_on(
        &dirs,
        "none",
        &[("FREEDOM_IPFSD_TEST_NAT64_RESOLVERS", &resolvers)],
    );
    let hello = ipfsd.hello();
    assert_eq!(
        hello["result"]["network"],
        json!({ "mode": "none" }),
        "{hello}"
    );
    // No DNS configuration is read: nothing resolves names.
    assert!(
        hello["result"]["confinement"].get("resolution").is_none(),
        "{hello}"
    );
    assert_eq!(ipfsd.start(disk("p-1"))["result"]["instance"], "p-1");
    // A miss: nothing remembered, nothing asked.
    let reply = get_absent(&mut ipfsd, 5000);
    assert!(is_miss(&reply), "{reply}");
    let stats = ipfsd.call("ipfs.stats", json!({ "instance": "p-1" }));
    assert_eq!(
        stats["result"]["network"],
        json!({ "mode": "none", "nat64": null, "dns": null }),
        "{stats}"
    );
    // A `direct` instance would have asked it at its start.
    std::thread::sleep(Duration::from_millis(500));
    assert_eq!(resolver.datagrams(), 0, "NAT64 discovery ran");
    ipfsd.shutdown();
    assert_eq!(ipfsd.exit_code(EXIT_TIMEOUT), Some(0));
}

#[test]
fn start_takes_offline_routing_alone() {
    let mut ipfsd = Ipfsd::ephemeral_on("none", &[]);
    ipfsd.hello();
    for (n, mode) in ["auto", "delegated", "light_dht"].into_iter().enumerate() {
        let mut params = memory(&format!("e-{n}"));
        params["routing"]["mode"] = json!(mode);
        let reply = ipfsd.start(params);
        assert_eq!(
            reply["error"]["code"], "invalid_argument",
            "{mode}: {reply}"
        );
        assert_eq!(
            reply["error"]["message"], "network mode none takes routing mode offline",
            "{mode}: {reply}"
        );
    }
    // What the cache-only node sends (#1476): offline, no router, and a DoH
    // endpoint that names nothing.
    let mut params = memory("e-9");
    params["routing"]["delegated_routers"] = json!([]);
    params["routing"]["doh_endpoint"] = json!("https://cache-only.invalid/dns-query");
    assert_eq!(ipfsd.start(params)["result"]["instance"], "e-9");
    ipfsd.close_stdin();
    assert_eq!(ipfsd.exit_code(EXIT_TIMEOUT), Some(0));
}

/// Under `none` an offline instance dials none of the providers its store
/// remembers, though each is a configured target the address policy lets
/// through, and a SOCKS5 proxy listens ready to relay; it looks up no name.
/// The controls show each would be reached otherwise.
#[test]
fn an_offline_instance_dials_no_remembered_provider_and_no_proxy() {
    let canary = Canary::start();
    let dns = Dns::start();
    let proxy = Proxy::start();
    proxy
        .fixture
        .forward(Destination::Ip(canary.addr), canary.addr);

    // `none`, with a DNS configuration a `direct` process would ask.
    let dirs = Dirs::new();
    let servers = seed(&dirs, &canary, &dns);
    let mut ipfsd = Ipfsd::persistent_on(
        &dirs,
        "none",
        &[("FREEDOM_IPFSD_TEST_DNS_SERVERS", &servers)],
    );
    ipfsd.hello();
    assert_eq!(ipfsd.start(instance(&canary))["result"]["instance"], "p-1");
    let reply = get_absent(&mut ipfsd, 5000);
    // Anything still on its way gets time to land.
    std::thread::sleep(Duration::from_millis(500));
    assert_eq!(canary.seen(), (0, 0), "the canary was reached");
    assert_eq!(proxy.fixture.connections(), 0, "the proxy was reached");
    assert_eq!(dns.names(), Vec::<String>::new(), "a name was looked up");
    // Every attempt was refused at once: a miss, not a wait.
    assert!(is_miss(&reply), "{reply}");
    ipfsd.shutdown();
    assert_eq!(ipfsd.exit_code(EXIT_TIMEOUT), Some(0));
    assert_eq!(canary.seen(), (0, 0), "the canary was reached");

    // The control under `socks5`, the proxy's: it relays the instance's
    // dials of the remembered providers to the canary.
    let dirs = Dirs::new();
    seed(&dirs, &canary, &dns);
    let mut ipfsd = Ipfsd::persistent_on(&dirs, &proxy.arg(), &[]);
    ipfsd.hello();
    assert_eq!(ipfsd.start(instance(&canary))["result"]["instance"], "p-1");
    get_absent(&mut ipfsd, 5000);
    assert!(
        wait_for(Duration::from_secs(5), || canary.seen().0 > 0),
        "the control: the proxy relayed nothing to the canary"
    );
    let connects = proxy.connects();
    assert!(
        connects.contains(&Destination::Ip(canary.addr)),
        "{connects:?}"
    );
    ipfsd.shutdown();
    assert_eq!(ipfsd.exit_code(EXIT_TIMEOUT), Some(0));

    // The control under `direct`: the canary gets TCP and QUIC, and the
    // provider's name is looked up.
    let (relayed, proxied) = (canary.seen().0, proxy.fixture.connections());
    let dirs = Dirs::new();
    let servers = seed(&dirs, &canary, &dns);
    let mut ipfsd = Ipfsd::persistent(&dirs, &[("FREEDOM_IPFSD_TEST_DNS_SERVERS", &servers)]);
    ipfsd.hello();
    assert_eq!(ipfsd.start(instance(&canary))["result"]["instance"], "p-1");
    get_absent(&mut ipfsd, 5000);
    assert!(
        wait_for(Duration::from_secs(5), || {
            let (tcp, udp) = canary.seen();
            tcp > relayed && udp > 0 && dns.names().iter().any(|name| name == PROVIDER_NAME)
        }),
        "the control: canary {:?}, names {:?}",
        canary.seen(),
        dns.names()
    );
    assert_eq!(
        proxy.fixture.connections(),
        proxied,
        "direct used the proxy"
    );
    ipfsd.shutdown();
    assert_eq!(ipfsd.exit_code(EXIT_TIMEOUT), Some(0));
}
