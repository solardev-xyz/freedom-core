//! The process's DNS configuration follows the system's while it runs
//! (freedom-core #616; design 0010, "Name resolution through glibc";
//! freedom-ipfs #93), through the binary, confined, on every OS.
//!
//! The configuration is a fixture's (`FREEDOM_IPFSD_TEST_DNS_SERVERS`): a
//! file of `address:port` lines in the data directory, which the process
//! reads at the start and at every read after, as it reads the system's,
//! so it runs on Windows too. Two fixture DNS servers answer the delegated
//! router's name; only they do.
//! - **A change:** the file is replaced while an instance runs, and the
//!   next lookup of the router's name asks the new server. The log says the
//!   configuration changed, with the count of servers and no address, and
//!   `ipfs.stats` gives its generation and when it changed. Then the file
//!   is removed: the configuration is kept, and the log names the reason's
//!   kind alone.
//! - **A lookup that reaches no server:** the configuration names a server
//!   that never answers; the file changes, and nothing reads it (the
//!   interval is an hour) until the router's lookup times out. That reads
//!   it again at once, and the next lookup asks the new server.
//! - **A lookup its caller drops** (freedom-core #629): the same, with the
//!   resolver's default timeouts (5 s a try, two more tries), so the
//!   delegated routing request's 10 s ends the router's lookup long before
//!   the resolver would fail it. Its servers silent all that time, the
//!   dropped lookup reads the configuration again all the same, and the
//!   next lookup asks the new server.
//!
//! tests/dns.rs follows a fixture resolv.conf replaced the same way (Unix).

#![cfg(feature = "testhooks")]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use std::io::{Read, Write};
use std::net::{Ipv4Addr, SocketAddr, TcpListener, UdpSocket};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use common::*;
use hickory_proto::op::{Message, MessageType, ResponseCode};
use hickory_proto::rr::rdata::A;
use hickory_proto::rr::{Record, RecordData, RecordType};
use serde_json::{Value, json};

const ROUTER: &str = "router.dns-refresh.example";
const PEER_NAME: &str = "peer.dns-refresh.example";
/// A peer ID; the canary never completes a handshake as it.
const PEER: &str = "12D3KooWAC7ALVECw2xQHccT3hSUcQU7pJ3hvwV77w1kEevC5kKG";
/// Blocks nobody has, one per request: each one's providers are looked up
/// at the router afresh.
const FIRST: &str = "/ipfs/bafkreibthszn2jjyttr656jcvkc23ugdwmgv2rhguszkkgjompuiicbwxm";
const SECOND: &str = "/ipfs/bafkreibtzx5xeqxzrajnxalgdaufg3dxfzw5spykvlrfs5ovnowomodsde";
const THIRD: &str = "/ipfs/bafkreigobjathcj2dxt7dew5h3ldxzdq6jsfdc6gf3ygeoxuhvaiq3e64u";

/// A DNS server on a loopback UDP port: `A` records for [`ROUTER`] and
/// [`PEER_NAME`] (127.0.0.1), NXDOMAIN for any other name; or, silent, it
/// answers nothing. It records every query's name.
struct Dns {
    addr: SocketAddr,
    queries: Arc<Mutex<Vec<String>>>,
}

impl Dns {
    fn start(answers: bool) -> Dns {
        let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
        let addr = socket.local_addr().unwrap();
        let queries = Arc::new(Mutex::new(Vec::new()));
        let recorded = queries.clone();
        std::thread::spawn(move || {
            let mut buffer = [0u8; 2048];
            loop {
                // Windows reports an ICMP error from an earlier send on the
                // next receive: not the end of the server.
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
                reply.metadata.recursion_desired = true;
                reply.metadata.recursion_available = true;
                for question in &query.queries {
                    let name = question.name().to_ascii();
                    let name = name.trim_end_matches('.').to_ascii_lowercase();
                    recorded.lock().unwrap().push(name.clone());
                    reply.add_query(question.clone());
                    if name != ROUTER && name != PEER_NAME {
                        reply.metadata.response_code = ResponseCode::NXDomain;
                    } else if question.query_type() == RecordType::A {
                        reply.add_answer(Record::from_rdata(
                            question.name().clone(),
                            5,
                            A(Ipv4Addr::LOCALHOST).into_rdata(),
                        ));
                    }
                }
                if answers {
                    let _ = socket.send_to(&reply.to_vec().unwrap(), from);
                }
            }
        });
        Dns { addr, queries }
    }

    fn asked(&self, name: &str) -> bool {
        self.queries
            .lock()
            .unwrap()
            .iter()
            .any(|asked| asked == name)
    }
}

/// A delegated router: it answers every request with one Bitswap provider,
/// [`PEER`] at `/dns4/<PEER_NAME>/tcp/<a closed port>/ws`, and counts its
/// connections.
struct Router {
    addr: SocketAddr,
    accepted: Arc<AtomicUsize>,
}

impl Router {
    fn start() -> Router {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let accepted = Arc::new(AtomicUsize::new(0));
        let counted = accepted.clone();
        let body = json!({ "Providers": [{
            "Schema": "peer",
            "ID": PEER,
            "Addrs": [format!("/dns4/{PEER_NAME}/tcp/9/ws")],
            "Protocols": ["transport-bitswap"],
        }] })
        .to_string();
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                counted.fetch_add(1, Ordering::SeqCst);
                let Ok(mut stream) = stream else { continue };
                let body = body.clone();
                std::thread::spawn(move || {
                    let mut request = Vec::new();
                    let mut chunk = [0u8; 4096];
                    while !request.windows(4).any(|window| window == b"\r\n\r\n") {
                        match stream.read(&mut chunk) {
                            Ok(0) | Err(_) => return,
                            Ok(n) => request.extend_from_slice(&chunk[..n]),
                        }
                    }
                    let _ = stream.write_all(
                        format!(
                            "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
                            body.len()
                        )
                        .as_bytes(),
                    );
                });
            }
        });
        Router { addr, accepted }
    }

    fn accepted(&self) -> usize {
        self.accepted.load(Ordering::SeqCst)
    }
}

fn wait_for(timeout: Duration, done: impl Fn() -> bool) -> bool {
    let deadline = Instant::now() + timeout;
    while !done() {
        if Instant::now() >= deadline {
            return false;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    true
}

/// Writes the servers file naming `servers`, replacing any by a rename, as
/// a system's manager replaces its resolver list.
fn name_servers(path: &Path, servers: &[SocketAddr]) {
    let next = path.with_extension("next");
    let text: String = servers.iter().map(|addr| format!("{addr}\n")).collect();
    std::fs::write(&next, text).unwrap();
    std::fs::rename(&next, path).unwrap();
}

/// The persistent process, its DNS configuration the servers file in its
/// data directory (naming `servers` at the start), read again `reread_ms`
/// after the last read.
fn spawn(dirs: &Dirs, servers: &[SocketAddr], reread_ms: &str) -> (Ipfsd, PathBuf) {
    spawn_with(dirs, servers, reread_ms, &[])
}

/// [`spawn`], with the test hooks in `more` too.
fn spawn_with(
    dirs: &Dirs,
    servers: &[SocketAddr],
    reread_ms: &str,
    more: &[(&str, &str)],
) -> (Ipfsd, PathBuf) {
    std::fs::create_dir_all(&dirs.data).unwrap();
    let path = dirs.data.join("dns-servers");
    name_servers(&path, servers);
    let file = path.to_str().unwrap().to_string();
    let mut env = vec![
        ("FREEDOM_IPFSD_TEST_DNS_SERVERS", file.as_str()),
        ("FREEDOM_IPFSD_TEST_DNS_REREAD_MS", reread_ms),
    ];
    env.extend_from_slice(more);
    let ipfsd = Ipfsd::persistent(dirs, &env);
    (ipfsd, path)
}

/// An instance whose delegated router is `router`, by name.
fn instance(id: &str, router: &Router) -> Value {
    let mut params = disk(id);
    params["routing"]["mode"] = json!("delegated");
    params["routing"]["delegated_routers"] =
        json!([format!("http://{ROUTER}:{}/routing/v1", router.addr.port())]);
    params
}

fn request(id: &str, path: &str) -> Value {
    let mut params = get(id, path);
    params["headers_ms"] = json!(10_000);
    params
}

/// `ipfs.stats`'s `network.dns`.
fn dns_stats(ipfsd: &mut Ipfsd, instance: &str) -> Value {
    let reply = ipfsd.call("ipfs.stats", json!({ "instance": instance }));
    reply["result"]["network"]["dns"].clone()
}

/// The log lines with message `msg`.
fn lines<'a>(stderr: &'a str, msg: &str) -> Vec<&'a str> {
    let msg = format!("\"msg\":\"{msg}\"");
    stderr.lines().filter(|line| line.contains(&msg)).collect()
}

#[test]
fn a_changed_configuration_reaches_the_next_lookup() {
    let first = Dns::start(true);
    let second = Dns::start(true);
    let router = Router::start();
    let dirs = Dirs::new();
    // Every lookup reads the configuration first.
    let (mut ipfsd, servers) = spawn(&dirs, &[first.addr], "0");
    ipfsd.hello();
    let started = ipfsd.start(instance("p-1", &router));
    assert_eq!(started["result"]["instance"], "p-1", "{started}");
    assert_eq!(
        dns_stats(&mut ipfsd, "p-1"),
        json!({ "generation": 0, "changed_at_ms": null })
    );

    let id = ipfsd.request("ipfs.request", request("p-1", FIRST));
    assert!(
        wait_for(Duration::from_secs(10), || first.asked(ROUTER)
            && router.accepted() > 0),
        "the router wasn't reached through the first server"
    );
    ipfsd.cancel(id);

    // The system's configuration changes under the running instance.
    let before = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis();
    name_servers(&servers, &[second.addr]);
    let id = ipfsd.request("ipfs.request", request("p-1", SECOND));
    assert!(
        wait_for(Duration::from_secs(10), || second.asked(ROUTER)),
        "the next lookup didn't ask the new server"
    );
    ipfsd.logged("dns configuration changed");
    let stats = dns_stats(&mut ipfsd, "p-1");
    assert_eq!(stats["generation"], 1, "{stats}");
    let at = u128::from(stats["changed_at_ms"].as_u64().unwrap_or(0));
    assert!(at >= before, "{stats}");
    ipfsd.cancel(id);

    // The list is gone: a read with no server, kept.
    std::fs::remove_file(&servers).unwrap();
    let id = ipfsd.request("ipfs.request", request("p-1", THIRD));
    ipfsd.logged("dns configuration kept");
    assert_eq!(dns_stats(&mut ipfsd, "p-1")["generation"], 1);
    ipfsd.cancel(id);
    ipfsd.shutdown();
    assert_eq!(ipfsd.exit_code(EXIT_TIMEOUT), Some(0));

    // One change, logged with the count of servers and no address.
    let stderr = ipfsd.stderr();
    let changed = lines(&stderr, "dns configuration changed");
    assert_eq!(changed.len(), 1, "{changed:?}");
    assert!(
        changed[0].contains("\"servers\":1") && changed[0].contains("\"generation\":1"),
        "{}",
        changed[0]
    );
    for port in [first.addr.port(), second.addr.port()] {
        assert!(!changed[0].contains(&port.to_string()), "{}", changed[0]);
    }
    assert!(!changed[0].contains("127.0.0.1"), "{}", changed[0]);
    let kept = lines(&stderr, "dns configuration kept");
    assert_eq!(kept.len(), 1, "logged once: {kept:?}");
    assert!(
        kept[0].contains("\"reason\":\"unparseable\""),
        "{}",
        kept[0]
    );
}

#[test]
fn a_lookup_that_reaches_no_server_reads_the_configuration_again() {
    let silent = Dns::start(false);
    let answering = Dns::start(true);
    let router = Router::start();
    let dirs = Dirs::new();
    // Nothing reads the configuration on a timer within the test.
    let (mut ipfsd, servers) = spawn(&dirs, &[silent.addr], "3600000");
    ipfsd.hello();
    let started = ipfsd.start(instance("p-1", &router));
    assert_eq!(started["result"]["instance"], "p-1", "{started}");

    // The system's configuration changes; nothing has read it yet.
    name_servers(&servers, &[answering.addr]);
    let id = ipfsd.request("ipfs.request", request("p-1", FIRST));
    assert!(
        wait_for(Duration::from_secs(10), || silent.asked(ROUTER)),
        "the router's name wasn't asked of the silent server"
    );
    // Its lookup times out (1 s, the hook's), which reads the
    // configuration again at once.
    ipfsd.logged("dns configuration changed");
    ipfsd.cancel(id);
    let id = ipfsd.request("ipfs.request", request("p-1", SECOND));
    assert!(
        wait_for(Duration::from_secs(10), || answering.asked(ROUTER)
            && router.accepted() > 0),
        "the next lookup didn't reach the router through the new server"
    );
    assert_eq!(dns_stats(&mut ipfsd, "p-1")["generation"], 1);
    ipfsd.cancel(id);
    ipfsd.shutdown();
    assert_eq!(ipfsd.exit_code(EXIT_TIMEOUT), Some(0));
}

/// freedom-core #629: with the resolver's default timeouts, the router's
/// lookup through a silent server outlives the delegated routing request,
/// whose 10 s ends it while the resolver would go on for about 30 s (A and
/// AAAA, three tries of 5 s each). The request is given 20 s, so the
/// routing request's own timeout is what drops the lookup. Silent for far
/// more than 3 s, the dropped lookup reads the configuration again, and
/// the next lookup asks the new server.
#[test]
fn a_lookup_dropped_after_its_servers_stayed_silent_reads_the_configuration_again() {
    let silent = Dns::start(false);
    let answering = Dns::start(true);
    let router = Router::start();
    let dirs = Dirs::new();
    let (mut ipfsd, servers) = spawn_with(
        &dirs,
        &[silent.addr],
        "3600000",
        &[("FREEDOM_IPFSD_TEST_DNS_DEFAULT_TIMEOUTS", "1")],
    );
    ipfsd.hello();
    let started = ipfsd.start(instance("p-1", &router));
    assert_eq!(started["result"]["instance"], "p-1", "{started}");

    // The system's configuration changes; nothing has read it yet.
    name_servers(&servers, &[answering.addr]);
    let begun = Instant::now();
    let mut params = request("p-1", FIRST);
    params["headers_ms"] = json!(20_000);
    let id = ipfsd.request("ipfs.request", params);
    assert!(
        wait_for(Duration::from_secs(10), || silent.asked(ROUTER)),
        "the router's name wasn't asked of the silent server"
    );
    // Past the silence the lookup is still under way, and nothing has
    // read the configuration.
    std::thread::sleep(Duration::from_secs(5).saturating_sub(begun.elapsed()));
    assert_eq!(dns_stats(&mut ipfsd, "p-1")["generation"], 0);
    let reply = ipfsd.reply(id);
    let status = reply["result"]["status"].as_u64().unwrap_or(0);
    assert!(matches!(status, 502 | 504), "{reply}");
    // The routing request dropped the lookup at 10 s, well before the
    // resolver would have failed it: that read the configuration.
    ipfsd.logged("dns configuration changed");
    let read_at = begun.elapsed();
    assert!(
        read_at >= Duration::from_secs(9) && read_at < Duration::from_secs(20),
        "read at {read_at:?}"
    );
    assert!(
        !answering.asked(ROUTER),
        "the dropped lookup asked the new server"
    );
    ipfsd.cancel(id);

    let id = ipfsd.request("ipfs.request", request("p-1", SECOND));
    assert!(
        wait_for(Duration::from_secs(10), || answering.asked(ROUTER)
            && router.accepted() > 0),
        "the next lookup didn't reach the router through the new server"
    );
    assert_eq!(dns_stats(&mut ipfsd, "p-1")["generation"], 1);
    ipfsd.cancel(id);
    ipfsd.shutdown();
    assert_eq!(ipfsd.exit_code(EXIT_TIMEOUT), Some(0));
}
