//! A read's kept charge beside the pool's other waits (PR #559's round 2):
//! `readData` keeps its leaves' charge from its stream's end until its
//! answer, and a leaf whose streamed bytes fail their check is fetched
//! again as its own chunk before it can answer. That chunk must never
//! wait for room only the read's own answer, or another such read's, can
//! give back (memory.rs, "why no wait is a cycle").

use super::*;
use fc_swarm_provider::machine::stream_charge;

const FRAME: usize = 64 * 1024;

/// A file's chunks, as the node serves them: each one's wire bytes by its
/// address in hex.
struct File {
    reference: String,
    data: Vec<u8>,
    chunks: BTreeMap<String, Vec<u8>>,
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// A content-addressed chunk of `span` over `payload`, kept in `chunks`:
/// its address.
fn put(chunks: &mut BTreeMap<String, Vec<u8>>, span: u64, payload: &[u8]) -> [u8; 32] {
    let span = span.to_le_bytes();
    let address = fc_swarm::verify::address_of(&span, payload).unwrap();
    let mut wire = span.to_vec();
    wire.extend_from_slice(payload);
    chunks.insert(hex(&address), wire);
    address
}

/// A file of `n` bytes (more than 128 chunks, at most 128 × 128) as Bee
/// builds it, the root over level-1 chunks of 128 leaves each, but for its
/// first two leaves, whose own chunks have a span of 8,192 bytes. Their
/// streamed bytes fail their check under their logical length, 4,096, and
/// their own chunks pass it: Ant serves the first `L` bytes of a leaf's
/// payload, whatever its own span (0009, "Leaves"). So `readData` reads
/// the file whole, after two leaves' own chunks.
fn file(n: usize) -> File {
    let data: Vec<u8> = (0..n).map(|i| (i % 251) as u8).collect();
    let mut chunks = BTreeMap::new();
    let leaves: Vec<([u8; 32], u64)> = data
        .chunks(4096)
        .enumerate()
        .map(|(i, leaf)| {
            let span = if i < 2 { 8192 } else { leaf.len() as u64 };
            (put(&mut chunks, span, leaf), leaf.len() as u64)
        })
        .collect();
    let level1: Vec<[u8; 32]> = leaves
        .chunks(128)
        .map(|group| {
            let payload: Vec<u8> = group.iter().flat_map(|(address, _)| *address).collect();
            let span = group.iter().map(|(_, length)| length).sum();
            put(&mut chunks, span, &payload)
        })
        .collect();
    assert!(level1.len() > 1 && level1.len() <= 128);
    let payload: Vec<u8> = level1.iter().flatten().copied().collect();
    let root = put(&mut chunks, n as u64, &payload);
    File {
        reference: hex(&root),
        data,
        chunks,
    }
}

/// A connected site's page: each has its own read budget, 5 MiB a minute.
fn site(k: u64) -> PageContext {
    let origin = format!("https://site{k}.example");
    PageContext {
        origin: origin.clone(),
        top_origin: origin,
        frame: 1,
        navigation: 1,
        agent: Some(false),
        transport_key: None,
    }
}

/// An engine whose stores and grants have moved, with `sites` connected.
fn engine_for(sites: std::ops::RangeInclusive<u64>) -> Engine {
    let mut store = SwarmStore::new();
    for k in sites {
        let _ = store.connect(&site(k).origin, 1);
    }
    let mut shared = Shared::new(Arc::new(Mutex::new(store)), Bindings::default());
    shared.stores_moved = true;
    shared.grants_writer = Some(Box::new(MemoryWriter));
    Engine::new(Bounds::default(), shared, true)
}

/// An answer's start, for a failure's message: a page's error is a
/// result too, `{ error_typed }`.
fn head(text: &str) -> &str {
    text.get(..240).unwrap_or(text)
}

fn read_data(reference: &str) -> Result<Params, &'static str> {
    params(
        "swarm_readData",
        Value::object([("reference", Value::str(reference))]),
        None,
    )
}

/// Main, the node and the hashing pool. Main answers each of the core's
/// requests at once, in order, a stream's bytes with its head; the pool's
/// results come back, and each answer is written, only once nothing else
/// can move (with `idle_work`): the order that lets reads keep their
/// charges side by side.
struct Script<'a> {
    file: &'a File,
    /// A `swarm.publish` list's part number and its bytes.
    list: Option<(u32, &'a [u8])>,
    next: usize,
    /// `swarm.body` streams: (body, call, bytes taken, answered).
    bodies: Vec<(u64, u64, usize, bool)>,
    written: Vec<u64>,
    /// Each leaf's own chunk asked: (request, address).
    leaf_chunks: Vec<(u64, String)>,
    /// The requests answered when the list's part was asked.
    list_read: Option<Vec<u64>>,
}

impl<'a> Script<'a> {
    fn new(file: &'a File, list: Option<(u32, &'a [u8])>) -> Self {
        Script {
            file,
            list,
            next: 0,
            bodies: Vec::new(),
            written: Vec::new(),
            leaf_chunks: Vec::new(),
            list_read: None,
        }
    }

    /// Runs until nothing moves; with `idle_work`, the pool's results and
    /// the writes go once main has nothing left to answer.
    fn run(&mut self, engine: &mut Engine, io: &mut Fake, idle_work: bool) {
        loop {
            if self.main(engine, io) {
                continue;
            }
            if !idle_work {
                return;
            }
            if !io.hashes.is_empty() {
                for (id, ask, job) in std::mem::take(&mut io.hashes) {
                    engine.hashed(io, 0, id, ask, job.run()).unwrap();
                }
                continue;
            }
            let unwritten: Vec<u64> = io
                .answers
                .iter()
                .map(|(id, _)| *id)
                .filter(|id| !self.written.contains(id))
                .collect();
            if unwritten.is_empty() {
                return;
            }
            for id in unwritten {
                engine.written(io, 0, id).unwrap();
                self.written.push(id);
            }
        }
    }

    /// One step of main's: true if it answered something.
    fn main(&mut self, engine: &mut Engine, io: &mut Fake) -> bool {
        if let Some((core, method, params, _)) = io.sent.get(self.next).cloned() {
            self.next += 1;
            let id = params["for"].as_u64().unwrap();
            match (method, params["form"].as_str()) {
                ("shell.swarm_ready", _) => {
                    engine.response(io, 0, core, Ok(ok_ready())).unwrap();
                }
                ("shell.swarm_api", Some("chunk")) => {
                    let path = params["path"].as_str().unwrap();
                    let address = path.strip_prefix("/chunks/").unwrap();
                    if params["tree"]["depth"] == 2 {
                        self.leaf_chunks.push((id, address.to_owned()));
                    }
                    let wire = &self.file.chunks[address];
                    engine.response(io, 0, core, Ok(&whole(200, wire))).unwrap();
                }
                ("shell.swarm_api", Some("bytes")) => {
                    let head = r#"{"status":206,"status_text":"Partial Content","headers":[]}"#;
                    engine.response(io, 0, core, Ok(head)).unwrap();
                    for frame in self.file.data.chunks(FRAME) {
                        engine.stream_data(io, 0, core, frame.to_vec()).unwrap();
                    }
                    engine.stream_end(io, 0, core, None).unwrap();
                }
                ("shell.swarm_part", _) => {
                    let bytes: &[u8] = match self.list {
                        Some((part, list)) if params["part"] == part => {
                            self.list_read = Some(io.answers.iter().map(|(a, _)| *a).collect());
                            list
                        }
                        _ => &[],
                    };
                    let head = format!(r#"{{"bytes":{}}}"#, bytes.len());
                    engine.response(io, 0, core, Ok(&head)).unwrap();
                    for frame in bytes.chunks(FRAME) {
                        engine.stream_data(io, 0, core, frame.to_vec()).unwrap();
                    }
                    engine.stream_end(io, 0, core, None).unwrap();
                }
                ("shell.swarm_api", Some("stamps")) => engine
                    .response(io, 0, core, Ok(&whole_json(200, USABLE_STAMPS.as_bytes())))
                    .unwrap(),
                ("shell.swarm_api", Some("bzz_tar")) => {
                    let body = 900 + core;
                    let ask = format!(r#"{{"for":{core}}}"#);
                    engine.body_request(io, 0, body, Some(&ask)).unwrap();
                    self.bodies.push((body, core, 0, false));
                }
                other => panic!("{other:?}"),
            }
            return true;
        }
        let node_reply = serde_json::json!({
            "status": 201, "status_text": "Created", "headers": [["swarm-tag", "41"]],
            "body_base64": fc_swarm_provider::value::encode_base64(
                format!(r#"{{"reference":"{}"}}"#, "b2".repeat(32)).as_bytes(),
            ),
        })
        .to_string();
        for (body, call, taken, answered) in &mut self.bodies {
            if *answered {
                continue;
            }
            let out: usize = io
                .bodies
                .iter()
                .filter(|(b, _)| b == body)
                .map(|(_, out)| match out {
                    BodyOut::Data(bytes) => bytes.len(),
                    _ => 0,
                })
                .sum();
            if io.bodies.contains(&(*body, BodyOut::End)) {
                engine.response(io, 0, *call, Ok(&node_reply)).unwrap();
                *answered = true;
                return true;
            }
            if out > *taken {
                engine.body_credit(io, 0, *body, out - *taken).unwrap();
                *taken = out;
                return true;
            }
        }
        false
    }

    /// Runs on; if anything is still unanswered, past every request's
    /// deadline and D13's memory wait, as the old scheme ended them.
    fn finish(&mut self, engine: &mut Engine, io: &mut Fake, requests: usize) {
        self.run(engine, io, true);
        if io.answers.len() < requests {
            engine.tick(io, 600_000).unwrap();
            self.run(engine, io, true);
        }
    }
}

/// Codex's round-2 interleaving: three 5 MiB `readData`s keep their
/// charges, a list at the bound then takes the lists' budget and waits at
/// the head of the pool's queue, and each read's failed leaf needs its own
/// chunk. Under round 1's scheme the reads weren't holders, so each leaf's
/// chunk (512 KiB, which fitted) queued behind the list, which could fit
/// only once the reads answered: the list ended `busy` at D13's memory
/// wait. Now a leaf's own chunk is in the room its read's charge keeps,
/// so it waits for nothing: the reads answer, the list fits, and it
/// publishes. Everything answers, with no `busy`.
#[test]
fn reads_that_keep_their_charges_answer_beside_a_waiting_list() {
    use fc_swarm_provider::machine::shell::list::{LIST_MAX_BYTES, list_charge};
    let file = file(5 << 20);
    let entries = 256u32;
    let list = list_at_the_bound(entries);
    let mut engine = engine_for(1..=3);
    let mut io = Fake::default();
    let mut script = Script::new(&file, Some((entries, &list)));
    for id in 1..=3 {
        engine
            .request(&mut io, 0, id, read_data(&file.reference), Some(site(id)))
            .unwrap();
    }
    // The three streams end, and their leaves wait for the hashing pool:
    // each read keeps its charge.
    script.run(&mut engine, &mut io, false);
    assert_eq!(io.hashes.len(), 3, "the three reads keep their charges");
    let params = format!(
        r#"{{"kind":"collection","list":{{"bytes":{},"part":{entries}}},"pin":true,"deferred":true}}"#,
        list.len()
    );
    engine
        .shell(&mut io, 0, 10, ShellMethod::Publish, Some(&params))
        .unwrap();
    script.run(&mut engine, &mut io, false);
    // The list's charge doesn't fit beside what the reads keep: it waits,
    // its part not yet asked.
    assert!(
        engine.memory_used() + list_charge(LIST_MAX_BYTES) > memory::POOL,
        "{}",
        engine.memory_used()
    );
    assert!(
        !io.sent.iter().any(|s| s.1 == "shell.swarm_part"),
        "the list waits"
    );
    // The leaves' check, each read's first leaf fetched as its own chunk,
    // and everything on from there.
    script.finish(&mut engine, &mut io, 4);
    let text = result_of(io.answer_of(10));
    assert!(text.contains(&"b2".repeat(32)), "{text}");
    let data = fc_swarm_provider::value::encode_base64(&file.data);
    for id in 1..=3 {
        let text = result_of(io.answer_of(id));
        assert!(text.contains(&data), "{id}: {}", head(&text));
    }
    let mut leaf_chunks: Vec<u64> = script.leaf_chunks.iter().map(|(id, _)| *id).collect();
    leaf_chunks.sort_unstable();
    assert_eq!(
        leaf_chunks,
        [1, 1, 2, 2, 3, 3],
        "two leaves' own chunks each"
    );
    // The reads answered while the list waited: its part was asked after.
    let mut answered = script.list_read.clone().expect("the list read");
    answered.sort_unstable();
    assert_eq!(answered, [1, 2, 3], "answered before the list was read");
    assert_eq!((engine.memory_used(), engine.requests()), (0, 0));
}

/// Four reads sized so that, each charged as a streamed read, all four fit
/// the pool with less than a `chunk` call's charge left: Codex's second
/// case, which needs no list. Each keeps its charge until its answer, and
/// each needs a leaf's own chunk before it can answer, so under the old
/// charges all four waited for that room until their deadlines and ended
/// `busy`. Now a read's charge holds the room for its leaf's own chunk:
/// a read that doesn't fit waits for the others to answer, and every read
/// answers the file.
#[test]
fn four_reads_that_keep_their_charges_all_answer() {
    let n = 4_530_000;
    let read = REQUEST_CHARGE + stream_charge(n);
    assert!(4 * read <= memory::POOL, "{read}");
    assert!(
        memory::POOL - 4 * read < whole_charge(Form::Chunk),
        "{read}"
    );
    let file = file(n);
    let mut engine = engine_for(1..=4);
    let mut io = Fake::default();
    let mut script = Script::new(&file, None);
    for id in 1..=4 {
        engine
            .request(&mut io, 0, id, read_data(&file.reference), Some(site(id)))
            .unwrap();
    }
    script.finish(&mut engine, &mut io, 4);
    let data = fc_swarm_provider::value::encode_base64(&file.data);
    for id in 1..=4 {
        let text = result_of(io.answer_of(id));
        assert!(text.contains(&data), "{id}: {}", head(&text));
    }
    assert_eq!(script.leaf_chunks.len(), 8, "two leaves' own chunks each");
    assert_eq!((engine.memory_used(), engine.requests()), (0, 0));
}
