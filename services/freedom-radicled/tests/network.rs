//! The node's network through the real binary (design 0008, "Network
//! policy", "Modes", "The address policy" and "Tests first": "Network"):
//! a local peer, a SOCKS5 fixture with `RESOLVE`, onion names, `config.json`
//! routes that change nothing, and untrusted addresses the policy refuses.
//!
//! Everything here is on loopback: the peers are libradicle nodes in this
//! test process behind the hermetic gate, the proxy and the canaries are
//! listeners of its own, and the service's own gate is held to loopback by
//! the test hooks.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use std::io::{self, Read, Write};
use std::net::{Ipv4Addr, Shutdown, SocketAddr, TcpListener, TcpStream};
use std::path::Path;
use std::str::FromStr as _;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use common::fixture::{self, OTHER_SEED};
use common::*;
use radicle::node::address::Store as _;
use radicle::prelude::RepoId;
use radicle::storage::git::reconcile::quarantine;
use serde_json::json;

/// An onion v3 name: no route reaches it here.
const ONION: &str = "xmrhfasfg5suueegrnc4gsgyi2tyclcy5oz7f5drnrodmdtob6t2ioyd.onion";

/// Waits up to `within` for `done`.
fn eventually(within: Duration, mut done: impl FnMut() -> bool) -> bool {
    let until = Instant::now() + within;
    while !done() {
        if Instant::now() >= until {
            return false;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    true
}

/// A loopback port nothing listens on, a moment ago.
fn free_port() -> u16 {
    TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

/// The node ID of `byte`'s key, repeated, as its seed.
fn nid(byte: u8) -> String {
    fixture::nid_of(&[byte; 32])
}

/// A listener that only notes whether anything connected to it.
struct Canary(TcpListener);

impl Canary {
    fn new() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        Self(listener)
    }

    fn addr(&self) -> SocketAddr {
        self.0.local_addr().unwrap()
    }

    fn touched(&self) -> bool {
        match self.0.accept() {
            Ok(_) => true,
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => false,
            Err(e) => panic!("{e}"),
        }
    }
}

/// A Radicle peer on loopback, as `OTHER_SEED`'s identity, in this process,
/// behind the hermetic gate: it takes connections and dials no one.
struct Peer {
    node: Option<libradicle::Embedded>,
    addr: SocketAddr,
    home: tempfile::TempDir,
}

impl Peer {
    fn new() -> Self {
        Self::with_seeds(&[])
    }

    /// A peer whose `config.json` names `seeds` as its preferred seeds:
    /// libradicle's clone then asks one it is connected to even when no
    /// inventory names it.
    fn with_seeds(seeds: &[String]) -> Self {
        let home = tempfile::tempdir().unwrap();
        configure(home.path(), json!({ "alias": "peer" }));
        preferred(home.path(), seeds);
        Self::start(home)
    }

    /// A peer that holds and seeds a repository of its own, `name`, made in
    /// its home before it starts.
    fn serving(name: &str) -> (Self, RepoId) {
        Self::serving_with_seeds(name, &[])
    }

    /// [`Peer::serving`], with [`Peer::with_seeds`]' preferred seeds.
    fn serving_with_seeds(name: &str, seeds: &[String]) -> (Self, RepoId) {
        let home = tempfile::tempdir().unwrap();
        configure(home.path(), json!({ "alias": "peer" }));
        preferred(home.path(), seeds);
        let rid = fixture::repository(home.path(), &OTHER_SEED, name);
        (Self::start(home), rid)
    }

    /// Starts the peer on its home, listening on loopback.
    fn start(home: tempfile::TempDir) -> Self {
        let addr = SocketAddr::from((Ipv4Addr::LOCALHOST, free_port()));
        let mut seed = OTHER_SEED;
        let node = libradicle::Embedded::start_with_key(
            libradicle::Options {
                home: home.path().to_path_buf(),
                alias: "peer".into(),
                listen: vec![addr],
                control_socket: false,
                routing: Some(libradicle::Routing {
                    proxy: None,
                    onion: radicle::node::config::AddressConfig::Drop,
                    gate: common::hermetic::gate(),
                }),
                seeding_policy: None,
                inventory: None,
                isolated: false,
                repositories: None,
            },
            libradicle::HostKey::from_bytes(&mut seed).unwrap(),
        )
        .unwrap();
        Self {
            node: Some(node),
            addr,
            home,
        }
    }

    fn nid(&self) -> String {
        fixture::nid_of(&OTHER_SEED)
    }

    fn home(&self) -> &Path {
        self.home.path()
    }

    fn connected(&self) -> usize {
        self.node.as_ref().unwrap().connected_peers().unwrap()
    }

    /// How many nodes the peer's routing table says seed `rid`: those whose
    /// inventory, as they announced it, holds it.
    fn seeders(&mut self, rid: RepoId) -> usize {
        self.node.as_mut().unwrap().seeders(rid).unwrap()
    }

    /// Seeds `rid` and fetches it from a node that seeds it, or from a
    /// connected preferred seed.
    fn clone_repo(&mut self, rid: RepoId) -> Result<(), libradicle::Error> {
        self.node
            .as_mut()
            .unwrap()
            .clone_repo(rid, Duration::from_secs(30))
    }
}

impl Drop for Peer {
    fn drop(&mut self) {
        if let Some(node) = self.node.take() {
            let _ = node.shutdown();
        }
    }
}

/// Sets `home`'s `config.json` preferred seeds to `seeds`.
fn preferred(home: &Path, seeds: &[String]) {
    let config = home.join("config.json");
    let mut fields: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&config).unwrap()).unwrap();
    fields["preferredSeeds"] = json!(seeds);
    std::fs::write(&config, fields.to_string()).unwrap();
}

/// `config.json`'s routes, conflicting with the service's: a global proxy
/// and an onion proxy, each a canary. Neither may see a connection: the
/// service sets every routing field in memory.
fn conflicting_routes(proxy: &Canary, onion: &Canary) -> serde_json::Value {
    json!({
        "proxy": proxy.addr().to_string(),
        "onion": { "mode": "proxy", "address": onion.addr().to_string() },
    })
}

#[test]
fn direct_mode_dials_a_configured_local_peer_and_config_json_routes_change_nothing() {
    let peer = Peer::new();
    let (proxy, onion) = (Canary::new(), Canary::new());
    let dirs = Dirs::new();
    let mut node = conflicting_routes(&proxy, &onion);
    node["connect"] = json!([
        format!("{}@{}", peer.nid(), peer.addr),
        format!("{}@{ONION}:8776", nid(4)),
    ]);
    configure(&dirs.home, node);

    let mut radicled = Radicled::serve(&dirs, &[]);
    assert!(radicled.start()["result"].is_object());
    // The configured loopback peer is exempt from the address policy, by
    // its exact address, and the node reaches it directly.
    assert!(
        eventually(Duration::from_secs(30), || peer.connected() > 0),
        "the node never reached its configured peer"
    );
    // A moment more for the onion peer's dial, which `direct` mode drops.
    std::thread::sleep(Duration::from_secs(2));
    assert!(!proxy.touched(), "config.json's proxy was used");
    assert!(!onion.touched(), "config.json's onion route was used");
    radicled.shutdown();
    assert_eq!(radicled.exit_code(EXIT_TIMEOUT), Some(0));
}

/// What the SOCKS5 fixture was asked.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Asked {
    /// `CONNECT` (1) or `RESOLVE` (0xF0).
    command: u8,
    /// The host: an IP literal, or a name for an address of type 3.
    host: String,
    by_name: bool,
    port: u16,
    /// The RFC 1929 username.
    user: String,
}

/// A SOCKS5 proxy on loopback with Tor's `RESOLVE`, as Arti answers it:
/// `peer.test` resolves to loopback, any other name fails. A `CONNECT` to
/// an IP literal is relayed to it; one to a name is refused. Every request
/// is recorded, and only username/password authentication is taken.
struct Socks {
    addr: SocketAddr,
    asked: Arc<Mutex<Vec<Asked>>>,
}

impl Socks {
    fn new() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let asked = Arc::new(Mutex::new(Vec::new()));
        let record = asked.clone();
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(stream) = stream else { return };
                let record = record.clone();
                std::thread::spawn(move || {
                    let _ = serve(stream, &record);
                });
            }
        });
        Self { addr, asked }
    }

    fn asked(&self) -> Vec<Asked> {
        self.asked.lock().unwrap().clone()
    }
}

fn byte(stream: &mut TcpStream) -> io::Result<u8> {
    let mut b = [0u8; 1];
    stream.read_exact(&mut b)?;
    Ok(b[0])
}

fn bytes(stream: &mut TcpStream, n: usize) -> io::Result<Vec<u8>> {
    let mut b = vec![0u8; n];
    stream.read_exact(&mut b)?;
    Ok(b)
}

fn serve(mut stream: TcpStream, record: &Mutex<Vec<Asked>>) -> io::Result<()> {
    assert_eq!(byte(&mut stream)?, 5);
    let n = byte(&mut stream)? as usize;
    let methods = bytes(&mut stream, n)?;
    if !methods.contains(&2) {
        return stream.write_all(&[5, 0xFF]);
    }
    stream.write_all(&[5, 2])?;
    assert_eq!(byte(&mut stream)?, 1);
    let n = byte(&mut stream)? as usize;
    let user = String::from_utf8(bytes(&mut stream, n)?).unwrap();
    let n = byte(&mut stream)? as usize;
    let _password = bytes(&mut stream, n)?;
    stream.write_all(&[1, 0])?;
    let head = bytes(&mut stream, 4)?;
    let (command, atyp) = (head[1], head[3]);
    let (host, by_name) = match atyp {
        1 => (
            Ipv4Addr::from(<[u8; 4]>::try_from(bytes(&mut stream, 4)?).unwrap()).to_string(),
            false,
        ),
        3 => {
            let n = byte(&mut stream)? as usize;
            (String::from_utf8(bytes(&mut stream, n)?).unwrap(), true)
        }
        4 => (
            std::net::Ipv6Addr::from(<[u8; 16]>::try_from(bytes(&mut stream, 16)?).unwrap())
                .to_string(),
            false,
        ),
        _ => return Ok(()),
    };
    let port = u16::from_be_bytes(<[u8; 2]>::try_from(bytes(&mut stream, 2)?).unwrap());
    record.lock().unwrap().push(Asked {
        command,
        host: host.clone(),
        by_name,
        port,
        user,
    });
    let refused = [5, 4, 0, 1, 0, 0, 0, 0, 0, 0];
    match (command, by_name) {
        (0xF0, true) if host == "peer.test" => stream.write_all(&[5, 0, 0, 1, 127, 0, 0, 1, 0, 0]),
        (1, false) => {
            let Ok(upstream) = TcpStream::connect((host.as_str(), port)) else {
                return stream.write_all(&refused);
            };
            stream.write_all(&[5, 0, 0, 1, 127, 0, 0, 1, 0, 0])?;
            let (mut a, mut b) = (stream.try_clone()?, upstream.try_clone()?);
            let (mut c, mut d) = (upstream, stream);
            std::thread::spawn(move || io::copy(&mut a, &mut b));
            io::copy(&mut c, &mut d).map(drop)
        }
        _ => stream.write_all(&refused),
    }
}

/// `socks5` mode (0008, "Modes"): names resolve through the proxy's
/// `RESOLVE`, and the dial is a `CONNECT` to the checked address; a name
/// that doesn't resolve fails its dial, and no `CONNECT` carries it. Only
/// onion names go to the proxy as names. Every request is authenticated.
#[test]
fn socks5_mode_resolves_through_the_proxy_and_connects_to_checked_addresses() {
    let peer = Peer::new();
    let socks = Socks::new();
    let (proxy, onion) = (Canary::new(), Canary::new());
    let dirs = Dirs::new();
    let mut node = conflicting_routes(&proxy, &onion);
    node["connect"] = json!([
        format!("{}@peer.test:{}", peer.nid(), peer.addr.port()),
        format!("{}@nowhere.test:8776", nid(5)),
        format!("{}@{ONION}:8776", nid(4)),
    ]);
    configure(&dirs.home, node);

    let mut radicled = Radicled::serve_on(&dirs, &format!("socks5:{}", socks.addr), &[]);
    assert!(radicled.start()["result"].is_object());
    assert!(
        eventually(Duration::from_secs(30), || peer.connected() > 0),
        "the node never reached its peer through the proxy: {:?}",
        socks.asked()
    );
    assert!(
        eventually(Duration::from_secs(30), || {
            let asked = socks.asked();
            asked.iter().any(|a| a.host == "nowhere.test") && asked.iter().any(|a| a.host == ONION)
        }),
        "{:?}",
        socks.asked()
    );
    let asked = socks.asked();
    let resolved = |name: &str| asked.iter().any(|a| a.command == 0xF0 && a.host == name);
    assert!(
        resolved("peer.test") && resolved("nowhere.test"),
        "{asked:?}"
    );
    assert!(
        asked.iter().any(|a| a.command == 1
            && !a.by_name
            && a.host == "127.0.0.1"
            && a.port == peer.addr.port()),
        "no CONNECT to the checked address: {asked:?}"
    );
    // A name goes to the proxy only to be resolved, or as an onion name.
    for a in asked.iter().filter(|a| a.command == 1 && a.by_name) {
        assert_eq!(a.host, ONION, "a CONNECT carried a name: {asked:?}");
    }
    // Every request was authenticated: the gate's lookups and each peer's
    // streams with credentials of their own.
    assert!(asked.iter().all(|a| !a.user.is_empty()), "{asked:?}");
    assert!(
        !proxy.touched() && !onion.touched(),
        "config.json's routes were used"
    );
    radicled.shutdown();
    assert_eq!(radicled.exit_code(EXIT_TIMEOUT), Some(0));
}

/// Puts each of `addrs` in `home`'s address book, each a peer of its own
/// learned from another peer: untrusted targets (0008, "The address
/// policy").
fn learned(home: &Path, addrs: &[SocketAddr]) {
    std::fs::create_dir_all(home.join("node")).unwrap();
    let mut book = radicle::profile::Home::new(home.to_path_buf())
        .unwrap()
        .addresses(Default::default())
        .unwrap();
    for (i, addr) in addrs.iter().enumerate() {
        let id: radicle::prelude::NodeId = nid(100 + i as u8).parse().unwrap();
        book.insert(
            &id,
            radicle::node::PROTOCOL_VERSION,
            radicle::node::Features::SEED,
            &radicle::node::Alias::new("learned"),
            0,
            &radicle::node::UserAgent::from_str("/test/").unwrap(),
            radicle::profile::env::local_time().into(),
            [radicle::node::KnownAddress::new(
                radicle::node::Address::from(*addr),
                radicle::node::address::Source::Peer,
            )],
        )
        .unwrap();
    }
}

/// Addresses learned from peers that the policy refuses are never dialled:
/// loopback, private, and the IPv6 forms that embed them (0007's embedded
/// IPv4 cases). A node with a gate that admits loopback dials the same
/// address book at once, so the absence isn't for want of trying.
#[test]
fn untrusted_addresses_the_policy_refuses_are_never_dialled() {
    let canary = Canary::new();
    let port = canary.addr().port();
    let refused: Vec<SocketAddr> = [
        format!("127.0.0.1:{port}"),
        format!("[::ffff:127.0.0.1]:{port}"),
        format!("[64:ff9b::7f00:1]:{port}"),
        format!("[2002:7f00:1::1]:{port}"),
        format!("10.0.0.1:{port}"),
        format!("[::ffff:192.168.1.2]:{port}"),
    ]
    .iter()
    .map(|a| a.parse().unwrap())
    .collect();

    // The control: libradicle's node, whose hermetic gate admits loopback,
    // dials the loopback entry as it starts.
    let control = Canary::new();
    let home = tempfile::tempdir().unwrap();
    configure(home.path(), json!({ "peers": { "type": "dynamic" } }));
    learned(home.path(), &[control.addr()]);
    fixture::with_node_dialing(home.path(), &OTHER_SEED, || {
        assert!(
            eventually(Duration::from_secs(30), || control.touched()),
            "the control node never dialled its address book"
        );
    });

    let dirs = Dirs::new();
    configure(&dirs.home, json!({ "peers": { "type": "dynamic" } }));
    learned(&dirs.home, &refused);
    let mut radicled = Radicled::serve(&dirs, &[]);
    assert!(radicled.start()["result"].is_object());
    std::thread::sleep(Duration::from_secs(5));
    assert!(
        !canary.touched(),
        "an untrusted loopback address was dialled"
    );
    radicled.shutdown();
    assert_eq!(radicled.exit_code(EXIT_TIMEOUT), Some(0));
}

/// A repository the quarantine record holds for a namespace stays closed on
/// the running node: `rad.start` hands the node the repository gate it
/// closed (0008, "The repository gate"). Its inventory, as the peer learns
/// it, leaves the repository out, and a fetch of it from the node is
/// refused, while an open repository beside it is announced and served.
#[test]
fn a_quarantined_repository_is_neither_announced_nor_served() {
    let mut peer = Peer::with_seeds(&[format!("{NID}@127.0.0.1:{}", free_port())]);
    let dirs = Dirs::new();
    configure(
        &dirs.home,
        json!({ "connect": [format!("{}@{}", peer.nid(), peer.addr)] }),
    );
    // Made by a third identity, seeded by the node: imported, each is
    // seeded explicitly.
    let creator = [9; 32];
    let open = fixture::repository(&dirs.home, &creator, "open");
    let closed = fixture::repository(&dirs.home, &creator, "closed");
    fixture::quarantine(&dirs.home, closed, quarantine::Kind::Namespace);

    let mut radicled = Radicled::serve(&dirs, &[]);
    assert!(radicled.start()["result"].is_object());
    // The node's inventory has reached the peer: the open repository is in
    // it, the quarantined one isn't.
    assert!(
        eventually(Duration::from_secs(30), || peer.seeders(open) > 0),
        "the peer never learned the node's inventory"
    );
    assert_eq!(
        peer.seeders(closed),
        0,
        "the quarantined repository was announced"
    );
    // The node serves the open repository, and refuses the quarantined one:
    // the peer asks it, its connected preferred seed, all the same.
    peer.clone_repo(open).unwrap();
    match peer.clone_repo(closed) {
        Err(libradicle::Error::FetchFailed(rid, _)) => assert_eq!(rid, closed),
        other => panic!("the quarantined repository's fetch: {other:?}"),
    }
    radicled.shutdown();
    assert_eq!(radicled.exit_code(EXIT_TIMEOUT), Some(0));
}

/// 0008, "Methods": `rad.connect_seeds` dials the seed book through the
/// node, whose dials go through the service's gate, and answers today's
/// report: the text libradicle's `json::seed_report` writes for it, byte
/// for byte, as main reads it from the add-on (vectors/radicle-network.json
/// pins the shapes). On the test network the book is the two preferred
/// seeds: a loopback peer, and a port nothing listens on, whose failure the
/// report names.
#[test]
fn connect_seeds_answers_libradicles_report_of_its_dials() {
    let peer = Peer::new();
    let refused = SocketAddr::from((Ipv4Addr::LOCALHOST, free_port()));
    let dirs = Dirs::new();
    configure(&dirs.home, json!({}));
    preferred(
        &dirs.home,
        &[
            format!("{}@{}", peer.nid(), peer.addr),
            format!("{}@{refused}", nid(5)),
        ],
    );
    let mut radicled = Radicled::serve(&dirs, &[]);
    assert!(radicled.start()["result"].is_object());
    let sent = Instant::now();
    let reply = radicled.call("rad.connect_seeds", json!({ "timeout_ms": 10_000 }));
    let report = &reply["result"];
    assert!(sent.elapsed() < Duration::from_secs(10 + 30), "{reply}");
    let number = |key: &str| usize::try_from(report[key].as_u64().unwrap()).unwrap();
    let rebuilt = libradicle::SeedConnectReport {
        attempted: number("attempted"),
        connected: number("connected"),
        target: number("target"),
        target_reached: report["targetReached"].as_bool().unwrap(),
        elapsed: Duration::from_millis(report["elapsedMs"].as_u64().unwrap()),
        failures: report["failures"]
            .as_array()
            .unwrap()
            .iter()
            .map(|f| libradicle::SeedConnectFailure {
                nid: f["nid"].as_str().unwrap().into(),
                addr: f["addr"].as_str().unwrap().into(),
                reason: f["reason"].as_str().unwrap().into(),
            })
            .collect(),
    };
    let text = libradicle::json::to_string(|w| libradicle::json::seed_report(w, &rebuilt));
    assert_eq!(serde_json::to_string(report).unwrap(), text);
    // The peer is reached, the closed port isn't: 1 of the 2 the book's
    // size makes the target. The node may have reached the peer itself.
    assert_eq!((number("connected"), number("target")), (1, 2), "{reply}");
    assert_eq!(report["targetReached"], false);
    assert!((1..=2).contains(&number("attempted")), "{reply}");
    let failures = report["failures"].as_array().unwrap();
    assert_eq!(failures.len(), 1, "{reply}");
    assert_eq!(failures[0]["nid"], nid(5));
    assert_eq!(failures[0]["addr"], refused.to_string());
    assert!(eventually(Duration::from_secs(30), || peer.connected() > 0));
    radicled.shutdown();
    assert_eq!(radicled.exit_code(EXIT_TIMEOUT), Some(0));
}

/// 0008, "Methods" and "Progress": `rad.clone` of a repository a loopback
/// peer seeds: libradicle's own clone, its progress as `rad.progress`
/// events, the terminal `done` last, then `{ ok }`; the
/// repository is then read from storage. Proven, the clone leaves no
/// marker after a clean stop.
#[test]
fn a_clone_from_a_loopback_peer_is_ok_and_its_repository_is_read() {
    let (peer, rid) = Peer::serving("shared");
    let at = format!("{}@{}", peer.nid(), peer.addr);
    let dirs = Dirs::new();
    configure(&dirs.home, json!({ "connect": [at.clone()] }));
    preferred(&dirs.home, &[at]);
    let mut radicled = Radicled::serve(&dirs, &[]);
    assert!(radicled.start()["result"].is_object());
    assert!(
        eventually(Duration::from_secs(30), || peer.connected() > 0),
        "the node never reached its peer"
    );
    let id = radicled.request(
        "rad.clone",
        json!({ "rid": rid.to_string(), "timeout_ms": 30_000, "progress": true }),
    );
    let (events, reply) = radicled.progress(id);
    assert_eq!(reply["result"], json!({ "ok": true }), "{reply}");
    let phases: Vec<String> = events
        .iter()
        .map(|m| {
            let event: serde_json::Value =
                serde_json::from_str(m["data"]["event"].as_str().unwrap()).unwrap();
            event["phase"].as_str().unwrap().to_owned()
        })
        .collect();
    // libradicle's `resolving` and `connecting` may fold into the latest
    // before the writer takes them.
    assert_eq!(
        phases.last().map(String::as_str),
        Some("done"),
        "{phases:?}"
    );
    assert!(phases.iter().any(|p| p == "fetching"), "{phases:?}");
    let info: serde_json::Value = serde_json::from_slice(
        &radicled
            .read("repo_info", json!({ "rid": rid.to_string() }))
            .unwrap(),
    )
    .unwrap();
    assert_eq!(info["rid"], rid.to_string());
    assert_eq!(info["name"], "shared");
    radicled.shutdown();
    assert_eq!(radicled.exit_code(EXIT_TIMEOUT), Some(0));
    let log = radicled.stderr();
    assert!(log.contains("the dirty marker is cleared"), "{log}");
}

/// Whether a relay holds what it reads.
#[derive(Default)]
struct Paused {
    paused: Mutex<bool>,
    changed: Condvar,
}

impl Paused {
    fn set(&self, paused: bool) {
        *self.paused.lock().unwrap() = paused;
        self.changed.notify_all();
    }

    /// Waits while paused.
    fn wait(&self) {
        let _going = self
            .changed
            .wait_while(self.paused.lock().unwrap(), |paused| *paused)
            .unwrap();
    }
}

/// A relay on loopback to `target` that can pause, as libradicle's
/// tests/clone_queue.rs has it: paused, it holds what it reads, so a fetch
/// under way stalls with its session still up.
struct Relay {
    addr: SocketAddr,
    paused: Arc<Paused>,
    stop: Arc<AtomicBool>,
    open: Arc<Mutex<Vec<TcpStream>>>,
    thread: Option<JoinHandle<()>>,
}

impl Relay {
    fn start(target: SocketAddr) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let paused = Arc::new(Paused::default());
        let stop = Arc::new(AtomicBool::new(false));
        let open = Arc::new(Mutex::new(Vec::new()));
        let thread = {
            let (paused, stop, open) = (paused.clone(), stop.clone(), open.clone());
            std::thread::spawn(move || {
                for stream in listener.incoming() {
                    if stop.load(Ordering::SeqCst) {
                        break;
                    }
                    let Ok(inbound) = stream else { continue };
                    let Ok(outbound) = TcpStream::connect(target) else {
                        let _ = inbound.shutdown(Shutdown::Both);
                        continue;
                    };
                    let mut streams = open.lock().unwrap();
                    streams.push(inbound.try_clone().unwrap());
                    streams.push(outbound.try_clone().unwrap());
                    drop(streams);
                    pipe(
                        inbound.try_clone().unwrap(),
                        outbound.try_clone().unwrap(),
                        paused.clone(),
                    );
                    pipe(outbound, inbound, paused.clone());
                }
            })
        };
        Relay {
            addr,
            paused,
            stop,
            open,
            thread: Some(thread),
        }
    }

    /// Holds what it reads from here on, each connection still open.
    fn pause(&self) {
        self.paused.set(true);
    }

    /// Passes what it holds, and goes on.
    fn go_on(&self) {
        self.paused.set(false);
    }
}

impl Drop for Relay {
    fn drop(&mut self) {
        self.go_on();
        self.stop.store(true, Ordering::SeqCst);
        for stream in self.open.lock().unwrap().drain(..) {
            let _ = stream.shutdown(Shutdown::Both);
        }
        // Wakes the accept.
        let _ = TcpStream::connect(self.addr);
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

/// Copies `from` to `to` on a thread of its own, holding what it reads
/// while `paused`, and closes both at the end of either.
fn pipe(mut from: TcpStream, mut to: TcpStream, paused: Arc<Paused>) {
    std::thread::spawn(move || {
        let mut buffer = vec![0; 64 * 1024];
        let _ = (|| -> io::Result<()> {
            loop {
                let read = from.read(&mut buffer)?;
                if read == 0 {
                    return Ok(());
                }
                paused.wait();
                to.write_all(&buffer[..read])?;
            }
        })();
        let _ = to.shutdown(Shutdown::Both);
        let _ = from.shutdown(Shutdown::Both);
    });
}

/// `rad.stats`'s count of the node's peers: null while unknown.
fn peers(radicled: &mut Radicled) -> serde_json::Value {
    let reply = radicled.call("rad.stats", json!({}));
    assert!(reply["result"].is_object(), "{reply}");
    reply["result"]["connected_peers"].clone()
}

/// libradicle #50, through a real stalled fetch: a loopback peer seeds a
/// repository, and the node reaches it through a relay that pauses.
/// - **Cancel within a slice:** the clone's fetch stalls in heartwood's
///   worker; main's cancel answers `{ cancelled }` within libradicle's
///   50 ms slice and scheduling, not once the fetch ends.
/// - **The watch still counts the peers:** the fetch goes on in heartwood,
///   past the clone that let go of it, listed overdue as a clone's until
///   heartwood's own timeout (the clone's 60 s budget). It says nothing of
///   the reactor, which answers the watch's look meanwhile: the peer stays
///   counted, not unknown.
///
/// What the stop then proves, the tests below pin, each with the fetch at
/// a known point: here it resumes just before the stop.
#[test]
fn a_clone_let_go_of_its_stalled_fetch_leaves_the_peers_counted() {
    let (peer, rid) = Peer::serving("stalled");
    let relay = Relay::start(peer.addr);
    let at = format!("{}@{}", peer.nid(), relay.addr);
    let dirs = Dirs::new();
    configure(&dirs.home, json!({ "connect": [at.clone()] }));
    preferred(&dirs.home, &[at]);
    let mut radicled = Radicled::serve(&dirs, &[]);
    assert!(radicled.start()["result"].is_object());
    assert!(
        eventually(Duration::from_secs(30), || peer.connected() > 0),
        "the node never reached its peer"
    );
    assert!(
        eventually(Duration::from_secs(30), || peers(&mut radicled) == 1),
        "the watch never counted the peer"
    );
    relay.pause();
    let id = radicled.request(
        "rad.clone",
        json!({ "rid": rid.to_string(), "timeout_ms": 60_000, "progress": true }),
    );
    assert!(radicled.phase_within(id, "fetching", READ_TIMEOUT));
    // The fetch is sent just after its event, and stalls at the relay.
    std::thread::sleep(Duration::from_secs(1));
    let cancelled = Instant::now();
    radicled.cancel(id);
    let (events, reply) = radicled.progress(id);
    assert_eq!(reply["result"], json!({ "cancelled": true }), "{reply}");
    assert!(
        cancelled.elapsed() < Duration::from_secs(5),
        "{:?}",
        cancelled.elapsed()
    );
    let last: serde_json::Value =
        serde_json::from_str(events.last().unwrap()["data"]["event"].as_str().unwrap()).unwrap();
    assert_eq!(last["phase"], "cancelled", "{events:?}");
    // Two of the watch's looks, then each look since: the peer counted.
    std::thread::sleep(Duration::from_millis(2500));
    for _ in 0..4 {
        assert_eq!(peers(&mut radicled), 1);
        std::thread::sleep(Duration::from_millis(500));
    }
    relay.go_on();
    radicled.shutdown();
    assert!(radicled.exit_code(EXIT_TIMEOUT).is_some());
}

/// The line a clone that let go of a step logs.
const LET_GO: &str = "the clone let go of a step, which goes on in heartwood; its repository is repaired at the next start";

/// The line a clean stop logs as it records the repositories of clones
/// cut off.
const RECORDED: &str = "the node stopped cleanly; the repositories of clones cut off are recorded for the next start to repair";

/// A home whose node reaches a loopback peer, which seeds `stalled` with
/// an issue, through a relay that pauses, and holds a repository of its
/// own, `mine`, with its issue cached: one no clone touches.
struct CutOff {
    peer: Peer,
    relay: Relay,
    rid: RepoId,
    mine: RepoId,
    dirs: Dirs,
}

impl CutOff {
    fn new() -> Self {
        let (peer, rid) = Peer::serving("stalled");
        let relay = Relay::start(peer.addr);
        let at = format!("{}@{}", peer.nid(), relay.addr);
        let dirs = Dirs::new();
        configure(&dirs.home, json!({ "connect": [at.clone()] }));
        preferred(&dirs.home, &[at]);
        let mine = fixture::repository(&dirs.home, &SEED, "mine");
        assert_eq!(fixture::issues(&dirs.home, mine).len(), 1);
        Self {
            peer,
            relay,
            rid,
            mine,
            dirs,
        }
    }

    /// Starts the service, and clones `stalled` with the relay paused:
    /// main's cancel cuts the clone off while heartwood's fetch stalls
    /// mid-transfer, and the clone answers `{ cancelled }`.
    fn cut_off(&self) -> Radicled {
        let mut radicled = Radicled::serve(&self.dirs, &[]);
        assert!(radicled.start()["result"].is_object());
        assert!(
            eventually(Duration::from_secs(30), || self.peer.connected() > 0),
            "the node never reached its peer"
        );
        self.relay.pause();
        let id = radicled.request(
            "rad.clone",
            json!({ "rid": self.rid.to_string(), "timeout_ms": 60_000, "progress": true }),
        );
        assert!(radicled.phase_within(id, "fetching", READ_TIMEOUT));
        // The fetch is sent just after its event, and stalls at the relay.
        std::thread::sleep(Duration::from_secs(1));
        radicled.cancel(id);
        let (_, reply) = radicled.progress(id);
        assert_eq!(reply["result"], json!({ "cancelled": true }), "{reply}");
        radicled
    }

    /// `rad.shutdown`: the stop is clean. The cut-off clone's repository is
    /// recorded for the next start, then the marker is cleared.
    fn stop_clean(&self, mut radicled: Radicled) {
        radicled.shutdown();
        assert_eq!(radicled.exit_code(EXIT_TIMEOUT), Some(0));
        let log = radicled.stderr();
        assert!(log.contains(LET_GO), "{log}");
        assert!(log.contains(RECORDED), "{log}");
        assert!(log.contains("the dirty marker is cleared"), "{log}");
        assert!(!log.contains("the dirty marker stays"), "{log}");
        assert_eq!(fixture::marked(&self.dirs.home), None);
        assert_eq!(
            fixture::recorded(&self.dirs.home),
            Some(vec![self.rid.to_string()])
        );
    }

    /// The next start, with no peer to reach: a clean start's run, then the
    /// repair of the recorded repository alone, `caches` of them rebuilt;
    /// `mine` isn't reconciled, and the record goes. The node then runs.
    fn restart(self, caches: u64) -> (Radicled, Dirs) {
        let Self {
            peer, relay, dirs, ..
        } = self;
        drop(relay);
        drop(peer);
        let mut radicled = Radicled::serve(&dirs, &[]);
        let (_, reconciled) = radicled.reconciled();
        let result = &reconciled["result"];
        assert_eq!(result["was_dirty"], false, "{reconciled}");
        assert_eq!(result["repaired"]["caches"], caches, "{reconciled}");
        assert_eq!(result["repaired"]["clones"], 0, "{reconciled}");
        assert_eq!(result["quarantined"]["count"], 0, "{reconciled}");
        assert_eq!(fixture::recorded(&dirs.home), None);
        let started = radicled.call("rad.start", json!({ "alias": "started" }));
        assert!(started["result"].is_object(), "{started}");
        (radicled, dirs)
    }
}

/// 0008, "Reconciliation": "a clone cut off". Cut off while heartwood's
/// fetch stalls mid-transfer, then stopped with the fetch still stalled:
/// the reactor's end ends the fetch, before it applied a ref, and its
/// temporary clone is removed. The stop is clean: it records the
/// repository and clears the marker. Storage holds neither the repository
/// nor a temporary clone, so the next start skips it, rebuilds no cache,
/// and the repository isn't there.
#[test]
fn a_clone_cut_off_mid_fetch_is_recorded_and_the_next_start_skips_it() {
    let home = CutOff::new();
    let radicled = home.cut_off();
    home.stop_clean(radicled);
    let rid = home.rid;
    assert!(!fixture::storage_of(&home.dirs.home, rid).exists());
    let id = rid.to_string();
    let id = id.strip_prefix("rad:").unwrap().to_owned();
    let left: Vec<String> = std::fs::read_dir(home.dirs.home.join("storage"))
        .unwrap()
        .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
        .filter(|name| name.starts_with(&id))
        .collect();
    assert!(left.is_empty(), "{left:?}");
    let mine = home.mine;
    let (mut radicled, dirs) = home.restart(0);
    assert_eq!(fixture::issues(&dirs.home, mine).len(), 1);
    let reply = radicled.read("repo_info", json!({ "rid": rid.to_string() }));
    assert!(reply.is_err(), "{reply:?}");
    radicled.shutdown();
    assert_eq!(radicled.exit_code(EXIT_TIMEOUT), Some(0));
    let log = radicled.stderr();
    assert!(log.contains(r#""skipped":1"#), "{log}");
}

/// 0008, "Reconciliation": "a clone cut off". Cut off while heartwood's
/// fetch stalls, then the relay goes on and the fetch lands in heartwood,
/// past the clone that let go of it. The stop is clean and records the
/// repository. heartwood installs a first clone before its COB cache rows,
/// one at a time, so a fetch ended there leaves the repository with none:
/// here its rows are deleted, as that leaves them, and `mine`'s too, which
/// shows what the next start reconciles. It repairs the recorded
/// repository alone: its issue is back in the cache, `mine`'s rows stay
/// gone, and the repository reads.
#[test]
fn a_clone_cut_off_whose_fetch_lands_has_its_repository_repaired_alone() {
    let home = CutOff::new();
    let mut radicled = home.cut_off();
    home.relay.go_on();
    let (rid, mine) = (home.rid, home.mine);
    let args = json!({ "rid": rid.to_string() });
    assert!(
        eventually(Duration::from_secs(30), || radicled
            .read("repo_info", args.clone())
            .is_ok()),
        "heartwood's fetch never landed"
    );
    home.stop_clean(radicled);
    assert_eq!(fixture::issues(&home.dirs.home, rid).len(), 1);
    fixture::forget_cache(&home.dirs.home, rid);
    fixture::forget_cache(&home.dirs.home, mine);
    let (mut radicled, dirs) = home.restart(1);
    assert_eq!(fixture::issues(&dirs.home, rid).len(), 1);
    assert!(fixture::issues(&dirs.home, mine).is_empty());
    let info: serde_json::Value =
        serde_json::from_slice(&radicled.read("repo_info", args.clone()).unwrap()).unwrap();
    assert_eq!(info["name"], "stalled");
    // The fixture's issue, as the peer opened it.
    let issues = String::from_utf8(radicled.read("issues", args).unwrap()).unwrap();
    assert!(issues.contains("First"), "{issues}");
    radicled.shutdown();
    assert_eq!(radicled.exit_code(EXIT_TIMEOUT), Some(0));
    let log = radicled.stderr();
    assert!(log.contains(&format!(r#""rids":["{rid}"]"#)), "{log}");
}

/// The announcements `nid`'s node made that `home`'s node has stored, as
/// heartwood keeps them in its database, of `kind` (`inventory` or `refs`):
/// each one's repository (its URN, empty for an inventory) and its signed
/// message in the wire format. Each kind keeps only a node's latest per
/// repository.
fn stored(home: &Path, nid: &str, kind: &str) -> Vec<(String, Vec<u8>)> {
    let mut db = sqlite::open(home.join("node").join("node.db")).unwrap();
    db.set_busy_timeout(5_000).unwrap();
    let mut stmt = db
        .prepare("SELECT repo, message FROM announcements WHERE node = ?1 AND type = ?2")
        .unwrap();
    stmt.bind((1, nid)).unwrap();
    stmt.bind((2, kind)).unwrap();
    let mut rows = Vec::new();
    while stmt.next().unwrap() == sqlite::State::Row {
        rows.push((
            stmt.read::<String, _>(0).unwrap(),
            stmt.read::<Vec<u8>, _>(1).unwrap(),
        ));
    }
    rows
}

/// `nid`'s inventory as `home`'s node last stored it, in the wire format:
/// heartwood keeps one per node, its latest.
fn inventory(home: &Path, nid: &str) -> Vec<u8> {
    stored(home, nid, "inventory").remove(0).1
}

/// Whether a message in the wire format names `rid`: its 20 bytes, as the
/// wire writes a repository ID.
fn names(message: &[u8], rid: RepoId) -> bool {
    let id: &[u8] = (*rid).as_ref();
    message.windows(id.len()).any(|window| window == id)
}

/// Whether `home`'s routing table has `nid` seeding `rid`: the routes a
/// node's inventory gives, and a refs announcement's.
fn routes(home: &Path, rid: RepoId, nid: &str) -> bool {
    let nid: radicle::prelude::NodeId = nid.parse().unwrap();
    use radicle::node::routing::Store as _;
    radicle::profile::Home::new(home.to_path_buf())
        .unwrap()
        .routing(Default::default())
        .unwrap()
        .get(&rid)
        .unwrap()
        .contains(&nid)
}

/// What a peer learned of the repositories the node seeds (0008, "Seeding
/// and serving"), the node started with `rad.start`'s `params`.
#[derive(Debug)]
struct Learned {
    /// `rad.start`'s reply.
    started: serde_json::Value,
    /// Whether the node's first inventory, as the peer stored it, named
    /// `mine`, the repository it seeded before it started, and whether the
    /// peer, having handled it, routed `mine` to the node.
    first: (bool, bool),
    /// The same at the end, for `mine` and `theirs`, the repository the
    /// node then cloned from the peer: whether the node's last inventory
    /// named each, and whether the peer routed each to the node.
    listed: (bool, bool),
    routed: (bool, bool),
    /// Whether a refs announcement of the node's naming `theirs`, the refs
    /// it fetched, reached the peer.
    fetched: bool,
    /// The peer's clone of `mine` from the node, which it asks by its RID:
    /// its preferred seed, connected.
    served: Result<(), String>,
    /// Whether the refs announcement of the node's own write, an issue on
    /// `mine`, reached the peer.
    own: bool,
}

/// The node, seeding `mine`, a repository a third identity made, connects
/// to a peer that seeds `theirs`, and is started with `params`. Once the
/// peer has the node's first inventory, the node clones `theirs` from the
/// peer, the peer clones `mine` from the node, and the node writes an issue
/// on `mine`. The node's announcements reach the peer in order, so once the
/// last, the issue's refs, has, every earlier one has too.
fn peer_learns(params: serde_json::Value) -> Learned {
    let (mut peer, theirs) =
        Peer::serving_with_seeds("theirs", &[format!("{NID}@127.0.0.1:{}", free_port())]);
    let at = format!("{}@{}", peer.nid(), peer.addr);
    let dirs = Dirs::new();
    configure(&dirs.home, json!({ "connect": [at.clone()] }));
    preferred(&dirs.home, &[at]);
    let mine = fixture::repository(&dirs.home, &[9; 32], "mine");

    let mut radicled = Radicled::serve(&dirs, &[]);
    let started = radicled.start_with(params);
    assert!(started["result"].is_object(), "{started}");
    assert!(
        eventually(Duration::from_secs(30), || !stored(
            peer.home(),
            NID,
            "inventory"
        )
        .is_empty()),
        "the peer never stored the node's inventory"
    );
    // The peer's reactor handled the inventory before it answers this: its
    // routing table is as the inventory left it.
    peer.connected();
    let first = (
        names(&inventory(peer.home(), NID), mine),
        routes(peer.home(), mine, NID),
    );

    let cloned = radicled.call(
        "rad.clone",
        json!({ "rid": theirs.to_string(), "timeout_ms": 30_000 }),
    );
    assert_eq!(cloned["result"], json!({ "ok": true }), "{cloned}");
    let served = peer.clone_repo(mine).map_err(|e| e.to_string());
    // The node has the peer's inventory with `mine` in it, so the peer's
    // subscription takes `mine`'s refs.
    if served.is_ok() {
        assert!(
            eventually(Duration::from_secs(30), || routes(
                &dirs.home,
                mine,
                &peer.nid()
            )),
            "the node never learned that the peer seeds mine"
        );
    }
    let wrote = radicled.call(
        "rad.write",
        json!({ "op": "create_issue", "args": {
            "rid": mine.to_string(), "title": "Seen", "description": "Its body.", "labels": [],
        } }),
    );
    assert!(wrote["result"]["id"].is_string(), "{wrote}");
    let refs = |rid: RepoId| {
        stored(peer.home(), NID, "refs")
            .iter()
            .any(|(repo, _)| *repo == rid.urn())
    };
    let own = eventually(Duration::from_secs(30), || refs(mine));
    peer.connected();
    let learned = Learned {
        started: started["result"].clone(),
        first,
        listed: (
            names(&inventory(peer.home(), NID), mine),
            names(&inventory(peer.home(), NID), theirs),
        ),
        routed: (
            routes(peer.home(), mine, NID),
            routes(peer.home(), theirs, NID),
        ),
        fetched: refs(theirs),
        served,
        own,
    };
    radicled.shutdown();
    assert_eq!(radicled.exit_code(EXIT_TIMEOUT), Some(0));
    learned
}

/// "Don't announce what I seed" (0008, "Seeding and serving"): under
/// `inventory: "none"` no repository the node seeds reaches the peer, in
/// its inventory, its routes or the refs the node fetched, while the node
/// still serves one the peer asks for by its RID, and the refs of its own
/// write still go, naming the repository written to.
#[test]
fn under_inventory_none_no_seeded_repository_reaches_a_peer_but_fetches_and_own_writes_do() {
    let learned = peer_learns(json!({ "alias": "x", "inventory": "none" }));
    assert_eq!(learned.started["inventory"], "none", "{learned:?}");
    assert_eq!(learned.first, (false, false), "{learned:?}");
    assert_eq!(learned.listed, (false, false), "{learned:?}");
    assert!(!learned.routed.1, "{learned:?}");
    assert!(!learned.fetched, "{learned:?}");
    assert_eq!(learned.served, Ok(()), "{learned:?}");
    assert!(learned.own, "{learned:?}");
    // The own write's refs announcement names `mine`, and gives the peer
    // the route: the one announcement that does.
    assert!(learned.routed.0, "{learned:?}");
}

/// The default, with `inventory` absent or `"announce"`, is Radicle's, as
/// before: the node's inventory names what it seeds, the peer routes to it,
/// and the refs it fetches are announced.
#[test]
fn by_default_and_under_announce_the_inventory_names_what_the_node_seeds() {
    for params in [
        json!({ "alias": "x" }),
        json!({ "alias": "x", "inventory": "announce" }),
    ] {
        let learned = peer_learns(params.clone());
        assert_eq!(
            learned.started["inventory"], "announce",
            "{params}: {learned:?}"
        );
        assert_eq!(learned.first, (true, true), "{params}: {learned:?}");
        assert_eq!(learned.listed, (true, true), "{params}: {learned:?}");
        assert_eq!(learned.routed, (true, true), "{params}: {learned:?}");
        assert!(learned.fetched, "{params}: {learned:?}");
        assert_eq!(learned.served, Ok(()), "{params}: {learned:?}");
        assert!(learned.own, "{params}: {learned:?}");
    }
}

/// The setting turned on (0008, "Seeding and serving"; the user's U1): the
/// node's next inventory is empty and signed, so the peer drops the route
/// the node's earlier inventory gave it.
#[test]
fn turning_inventory_none_on_makes_a_peer_drop_the_routes_the_node_announced() {
    let peer = Peer::new();
    let dirs = Dirs::new();
    configure(
        &dirs.home,
        json!({ "connect": [format!("{}@{}", peer.nid(), peer.addr)] }),
    );
    let mine = fixture::repository(&dirs.home, &[9; 32], "mine");

    let mut radicled = Radicled::serve(&dirs, &[]);
    assert_eq!(
        radicled.start_with(json!({ "alias": "x" }))["result"]["inventory"],
        "announce"
    );
    assert!(
        eventually(Duration::from_secs(30), || routes(peer.home(), mine, NID)),
        "the peer never routed the node's repository"
    );
    radicled.shutdown();
    assert_eq!(radicled.exit_code(EXIT_TIMEOUT), Some(0));

    let mut radicled = Radicled::serve(&dirs, &[]);
    assert_eq!(
        radicled.start_with(json!({ "alias": "x", "inventory": "none" }))["result"]["inventory"],
        "none"
    );
    assert!(
        eventually(Duration::from_secs(30), || !routes(peer.home(), mine, NID)),
        "the peer kept the route the node announced before"
    );
    assert!(!names(&inventory(peer.home(), NID), mine));
    radicled.shutdown();
    assert_eq!(radicled.exit_code(EXIT_TIMEOUT), Some(0));
}
