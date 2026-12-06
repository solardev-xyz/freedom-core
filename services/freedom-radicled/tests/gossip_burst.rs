//! freedom-core #612 through the real binary: a stop sent while the node
//! reads its peer's first gossip is clean. The burst is delayed past
//! `rad.connect_seeds`' reply, and the stop goes out once its first seed is
//! in hand, so it meets the reactor mid-turn.
//!
//! A fresh home asks each peer for a day of backlog, and receives hundreds
//! of seeds' node announcements in its first seconds online. Before
//! heartwood #36 its reactor read a stop only once it had handled every
//! event of its turn, and computed each announcement's proof of work on
//! receipt (about 70 ms each, in release): turns of up to 14 s, so the
//! service's 3 s stop missed its bound, the dirty marker stayed, and the
//! next start rebuilt every cache. heartwood #36 (libradicle #51) stops
//! computing that work, and has a stop preempt the reactor: it is read
//! between events, frames, outbox items and commands.
//!
//! **The burst:** a loopback peer, in this process behind the hermetic
//! gate, replays [`SEEDS`] seeds' node announcements from its gossip store
//! as the node subscribes. A debug build hashes with trivial parameters,
//! so each seed is made slow at the node's gate instead
//! (`FREEDOM_RADICLED_TEST_SLOW_GATE`, src/testhooks.rs): [`DELAY`] for its
//! address, which heartwood asks the gate of, on the reactor's thread, as
//! it takes it into its address book, as libradicle #51's test does. So
//! this covers heartwood #36's preemption; the work no longer computed is
//! heartwood's own test's, and the release row in RELEASING.md's step 5a.
//!
//! **The order:** the peer is reached through a relay whose answers come
//! [`LATENCY`] late, so the burst always follows `rad.connect_seeds`'
//! reply. Without it, a burst that came first would hold the reactor, and
//! the connect's own look at the sessions, behind it: the reply would come
//! once it was over, and the stop would meet no burst.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use std::io::{Read, Write};
use std::net::{Ipv4Addr, Shutdown, SocketAddr, TcpListener, TcpStream};
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, mpsc};
use std::thread::JoinHandle;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use common::fixture::{self, OTHER_SEED};
use common::*;
use serde_json::json;

/// The seeds whose node announcements the peer replays.
const SEEDS: u16 = 100;
/// How long the node's gate takes over each of them: 5 s for the burst,
/// past the stop's 3 s.
const DELAY: Duration = Duration::from_millis(50);
/// The first of the seeds' ports, on loopback, one each: below every OS's
/// ephemeral range, so no listener of another test is among them.
const FIRST_PORT: u16 = 20_001;
/// How late the relay passes on what the peer sends.
const LATENCY: Duration = Duration::from_millis(500);
/// The slow gate's line, one for each seed the node takes.
const SLOW: &str = "test hook: the gate takes its time";

/// A loopback port nothing listens on, a moment ago.
fn free_port() -> u16 {
    TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

/// Writes [`SEEDS`] seeds' node announcements, each with its address on
/// loopback at its own port, into the gossip store of the node on `home`,
/// as if it had received them a second ago: within the day of backlog a
/// fresh node asks for.
fn store_seeds(home: &Path) {
    use radicle_protocol::service::gossip::Store as _;
    use radicle_protocol::service::message::{Message, NodeAnnouncement};

    std::fs::create_dir_all(home.join("node")).unwrap();
    let home = radicle::profile::Home::new(home.to_path_buf()).unwrap();
    let mut db = home.database_mut(Default::default()).unwrap();
    let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap();
    let timestamp =
        radicle::node::Timestamp::try_from(u64::try_from(now.as_millis()).unwrap() - 1_000)
            .unwrap();
    for i in 0..SEEDS {
        let signer = radicle::crypto::SigningKey::from_seed(radicle::crypto::Seed::new(
            [100 + u8::try_from(i).unwrap(); 32],
        ));
        let addresses: Vec<radicle::node::Address> =
            vec![SocketAddr::from((Ipv4Addr::LOCALHOST, FIRST_PORT + i)).into()];
        let announcement = NodeAnnouncement {
            version: radicle::node::PROTOCOL_VERSION,
            features: radicle::node::Features::SEED,
            timestamp,
            alias: radicle::node::Alias::new(format!("seed{i}")),
            addresses: addresses.try_into().unwrap(),
            nonce: 0,
            agent: radicle::node::UserAgent::default(),
        }
        .solve(0)
        .unwrap();
        let Message::Announcement(announcement) = Message::node(announcement, &signer) else {
            unreachable!("a node announcement");
        };
        assert!(
            db.announced(&announcement.node, &announcement)
                .unwrap()
                .is_some()
        );
    }
}

/// A Radicle peer on loopback, as `OTHER_SEED`'s identity, in this process,
/// behind the hermetic gate: it relays others' announcements, holds the
/// seeds' in its gossip store, and dials no one.
struct Peer {
    node: Option<libradicle::Embedded>,
    addr: SocketAddr,
    _home: tempfile::TempDir,
}

impl Peer {
    fn start() -> Self {
        let home = tempfile::tempdir().unwrap();
        configure(home.path(), json!({ "alias": "peer", "relay": "always" }));
        store_seeds(home.path());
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
            _home: home,
        }
    }
}

impl Drop for Peer {
    fn drop(&mut self) {
        if let Some(node) = self.node.take() {
            let _ = node.shutdown();
        }
    }
}

/// A relay on loopback to `target` whose answers come late: what the
/// target sends is held `latency` from its read, then passed on with all
/// that came behind it, in one write. What it is sent passes at once.
struct LateRelay {
    addr: SocketAddr,
    stop: Arc<AtomicBool>,
    open: Arc<Mutex<Vec<TcpStream>>>,
    thread: Option<JoinHandle<()>>,
}

impl LateRelay {
    fn start(target: SocketAddr, latency: Duration) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let open = Arc::new(Mutex::new(Vec::new()));
        let thread = {
            let (stop, open) = (stop.clone(), open.clone());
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
                    copy(
                        inbound.try_clone().unwrap(),
                        outbound.try_clone().unwrap(),
                        Duration::ZERO,
                    );
                    copy(outbound, inbound, latency);
                }
            })
        };
        Self {
            addr,
            stop,
            open,
            thread: Some(thread),
        }
    }
}

impl Drop for LateRelay {
    fn drop(&mut self) {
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

/// Copies `from` to `to` on threads of their own: each read is written
/// `latency` after it was read, with every read behind it that has come by
/// then. Both close at the end of either.
fn copy(mut from: TcpStream, mut to: TcpStream, latency: Duration) {
    let (send, receive) = mpsc::channel::<(Instant, Vec<u8>)>();
    std::thread::spawn(move || {
        let mut buffer = vec![0; 64 * 1024];
        while let Ok(read) = from.read(&mut buffer) {
            if read == 0
                || send
                    .send((Instant::now(), buffer[..read].to_vec()))
                    .is_err()
            {
                break;
            }
        }
        let _ = from.shutdown(Shutdown::Both);
    });
    std::thread::spawn(move || {
        while let Ok((read, mut bytes)) = receive.recv() {
            std::thread::sleep((read + latency).saturating_duration_since(Instant::now()));
            while let Ok((_, more)) = receive.try_recv() {
                bytes.extend(more);
            }
            if to.write_all(&bytes).is_err() {
                break;
            }
        }
        let _ = to.shutdown(Shutdown::Both);
    });
}

/// Sets `home`'s `config.json` preferred seeds, the test network's seed
/// book, to `seeds`.
fn preferred(home: &Path, seeds: &[String]) {
    let config = home.join("config.json");
    let mut fields: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&config).unwrap()).unwrap();
    fields["preferredSeeds"] = json!(seeds);
    std::fs::write(&config, fields.to_string()).unwrap();
}

/// #612: `rad.connect_seeds` reaches the peer, whose burst of [`SEEDS`]
/// seeds' announcements follows the reply. `rad.shutdown`, sent as soon as
/// the node takes the burst's first seed, ends the process with exit 0, the
/// node stopped cleanly within the stop's 3 s and the dirty marker
/// cleared, with few of the burst's seeds handled. At the previous pin
/// (heartwood b52de82d) the reactor went on with the burst, about 5 s: the
/// stop missed its bound, the marker stayed, and the 5 s exit ended the
/// process with 70.
#[test]
fn a_stop_with_a_gossip_burst_in_hand_is_clean() {
    let peer = Peer::start();
    let relay = LateRelay::start(peer.addr, LATENCY);
    let dirs = Dirs::new();
    configure(&dirs.home, json!({}));
    preferred(
        &dirs.home,
        &[format!("{}@{}", fixture::nid_of(&OTHER_SEED), relay.addr)],
    );
    let slow = format!(
        "{}@{FIRST_PORT}-{}",
        DELAY.as_millis(),
        FIRST_PORT + SEEDS - 1
    );
    let mut radicled = Radicled::serve(&dirs, &[("FREEDOM_RADICLED_TEST_SLOW_GATE", &slow)]);
    assert!(radicled.start()["result"].is_object());
    assert!(fixture::marked(&dirs.home).is_some(), "no dirty marker");

    let reply = radicled.call("rad.connect_seeds", json!({ "timeout_ms": 10_000 }));
    assert_eq!(reply["result"]["connected"], 1, "{reply}");
    assert_eq!(
        radicled.logged(SLOW),
        0,
        "the burst came before the connect's reply"
    );
    assert!(
        radicled.logs(SLOW, Duration::from_secs(30)),
        "the node never took the burst's first seed"
    );
    let asked = Instant::now();
    radicled.shutdown();
    let (code, log) = radicled.exit_and_stderr(EXIT_TIMEOUT);
    let took = asked.elapsed();

    assert_eq!(code, Some(0), "after {took:?}: {log}");
    assert!(
        log.contains("the node stopped cleanly; the dirty marker is cleared"),
        "after {took:?}: {log}"
    );
    assert_eq!(fixture::marked(&dirs.home), None);
    // The seed in hand, and those of the second the stop may wait for the
    // watch's look at the peers (`LOOK_WITHIN`), with as much again for a
    // slow runner: 2 s of seeds at most. Locally, 1. At the previous pin the
    // node had handled 51 when the stop gave up at 3 s.
    let handled = log.matches(SLOW).count();
    let most = usize::try_from(Duration::from_secs(2).as_millis() / DELAY.as_millis()).unwrap();
    assert!(
        handled <= most,
        "the stop waited for the burst: {handled} seeds after {took:?}"
    );
}
