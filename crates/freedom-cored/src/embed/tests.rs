//! The frames' way in and out. The engine itself: `tests/embed.rs`.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::sync::mpsc;

use super::*;

/// Every call, in order.
#[derive(Default)]
struct Seen(Mutex<Vec<(u8, Vec<u8>)>>);

impl App for Seen {
    fn frame(&self, kind: u8, payload: &[u8]) {
        self.0.lock().unwrap().push((kind, payload.to_vec()));
    }
    fn log(&self, _line: &str) {}
    fn ended(&self, _end: End) {}
}

fn output(app: &Arc<Seen>) -> Output {
    Output {
        calls: Arc::new(Calls::new(Arc::clone(app) as Arc<dyn App>)),
        frame: Zeroizing::new(Vec::new()),
    }
}

const SHORT: Duration = Duration::from_millis(50);
const LONG: Duration = Duration::from_secs(20);

fn wire(kind: u8, payload: &[u8]) -> Vec<u8> {
    let mut bytes = header(kind, payload.len()).unwrap().to_vec();
    bytes.extend_from_slice(payload);
    bytes
}

#[test]
fn the_app_gets_whole_frames_however_they_are_written() {
    let frames = [
        (0x01, b"{}".to_vec()),
        (0x13, Vec::new()),
        (0x02, vec![7; 70_000]),
        (0x01, vec![b'x'; MAX_PAYLOAD]),
    ];
    let bytes: Vec<u8> = frames.iter().flat_map(|(k, p)| wire(*k, p)).collect();
    for piece in [1, 3, 4, 5, 6, 8192, bytes.len()] {
        let app = Arc::new(Seen::default());
        let mut output = output(&app);
        for chunk in bytes.chunks(piece) {
            output.write_all(chunk).unwrap();
        }
        assert_eq!(*app.0.lock().unwrap(), frames, "in pieces of {piece}");
        assert!(output.frame.is_empty());
    }
}

#[test]
fn a_frame_in_hand_is_never_moved_by_growing() {
    let app = Arc::new(Seen::default());
    let mut output = output(&app);
    let bytes = wire(0x01, &[b'x'; 5000]);
    output.write_all(&bytes[..5]).unwrap();
    output.write_all(&bytes[5..6]).unwrap();
    let at = output.frame.as_ptr();
    for byte in &bytes[6..bytes.len() - 1] {
        output.write_all(&[*byte]).unwrap();
    }
    assert_eq!(output.frame.as_ptr(), at);
}

#[test]
fn no_call_begins_once_the_engine_is_over() {
    let app = Arc::new(Seen::default());
    let mut output = output(&app);
    output.write_all(&wire(0x01, b"{}")).unwrap();
    output.calls.finish();
    let error = output.write_all(&wire(0x01, b"{}")).unwrap_err();
    assert_eq!(error.kind(), ErrorKind::BrokenPipe);
    assert_eq!(app.0.lock().unwrap().len(), 1);
}

/// An app whose calls each wait to be let go.
struct Slow {
    said: Mutex<mpsc::Sender<&'static str>>,
    go: Mutex<mpsc::Receiver<()>>,
}

impl App for Slow {
    fn frame(&self, _kind: u8, _payload: &[u8]) {
        self.said.lock().unwrap().send("frame").unwrap();
        self.go.lock().unwrap().recv().unwrap();
        self.said.lock().unwrap().send("frame done").unwrap();
    }
    fn log(&self, _line: &str) {
        self.said.lock().unwrap().send("line").unwrap();
    }
    fn ended(&self, _end: End) {
        self.said.lock().unwrap().send("ended").unwrap();
        // An app may do anything here but take the engine with it.
        panic!("the app's own");
    }
}

/// `ended` waits for a call that began in time, however late it returns, and
/// no other call begins meanwhile.
#[test]
fn the_end_is_the_last_call() {
    let (said, heard) = mpsc::channel();
    let (go, wait) = mpsc::channel();
    let calls = Arc::new(Calls::new(Arc::new(Slow {
        said: Mutex::new(said),
        go: Mutex::new(wait),
    })));
    let frame = std::thread::spawn({
        let calls = Arc::clone(&calls);
        move || calls.call(|app| app.frame(1, b""))
    });
    assert_eq!(heard.recv_timeout(LONG), Ok("frame"));
    let end = std::thread::spawn({
        let calls = Arc::clone(&calls);
        move || {
            calls.finish();
            calls.ended(End::Closed);
        }
    });
    while !calls.state().over {
        std::thread::yield_now();
    }
    assert!(!calls.call(|app| app.log("late")));
    assert!(heard.recv_timeout(SHORT).is_err());
    go.send(()).unwrap();
    assert_eq!(heard.recv_timeout(LONG), Ok("frame done"));
    assert_eq!(heard.recv_timeout(LONG), Ok("ended"));
    assert!(frame.join().unwrap());
    end.join().unwrap();
    assert!(heard.try_recv().is_err());
}

/// A call that panicked is over as well: the end doesn't wait for it.
#[test]
fn a_call_that_panics_has_returned() {
    let calls = Calls::new(Arc::new(Seen::default()));
    let died = catch_unwind(AssertUnwindSafe(|| calls.call(|_| panic!("the app's own"))));
    assert!(died.is_err());
    assert!(!CALLING.get());
    calls.finish();
}

/// Frames sent to an engine that couldn't start are wiped as it ends, not
/// when the app lets go of its handle.
#[test]
fn what_an_ended_engine_never_read_is_gone() {
    let root = tempfile::tempdir().unwrap();
    let root = root.path().canonicalize().unwrap();
    std::fs::write(root.join("identity"), b"a file").unwrap();
    let options = serve::Options {
        data_dir: root.join("identity"),
        lock_dir: root.join("locks"),
        hello_timeout: HELLO,
        started: Instant::now(),
        grant_root: root.join("userData"),
        user_data_dir: None,
        node_roots: nodes::NodeRootArgs::default(),
    };
    let inlet = Arc::new(Inlet::default());
    inlet.send(0x01, b"a secret").unwrap();
    let calls = Arc::new(Calls::new(Arc::new(Seen::default())));
    let nodes = Arc::default();
    let end = run(&options, Stores::none(), &inlet, &calls, nodes);
    assert_eq!(end, End::Storage);
    let queue = inlet.queue();
    assert!(queue.closed && queue.frames.is_empty() && queue.bytes == 0);
}

/// The end wipes and closes in one step: of the senders beside it, none
/// leaves a frame behind.
#[test]
fn no_frame_slips_in_at_the_end() {
    for _ in 0..200 {
        let inlet = Inlet::default();
        inlet.send(0x01, &vec![0; MAX_PAYLOAD]).unwrap();
        std::thread::scope(|scope| {
            for _ in 0..4 {
                scope.spawn(|| while inlet.send(0x01, b"{}").is_ok() {});
            }
            inlet.end();
        });
        let queue = inlet.queue();
        assert!(queue.frames.is_empty() && queue.bytes == 0);
    }
}

fn input(inlet: &Arc<Inlet>) -> Input {
    Input {
        inlet: Arc::clone(inlet),
        read: 0,
    }
}

#[test]
fn what_was_sent_is_read_in_order_and_then_the_end() {
    let inlet = Arc::new(Inlet::default());
    inlet.send(0x01, b"one").unwrap();
    inlet.send(0x13, b"").unwrap();
    inlet.send(0x01, b"two").unwrap();
    inlet.close();
    let expected = [wire(0x01, b"one"), wire(0x13, b""), wire(0x01, b"two")].concat();
    let mut read = Vec::new();
    let mut input = input(&inlet);
    let mut buffer = [0; 2];
    loop {
        let count = input.read(&mut buffer).unwrap();
        if count == 0 {
            break;
        }
        read.extend_from_slice(&buffer[..count]);
    }
    assert_eq!(read, expected);
    assert_eq!(inlet.queue().bytes, 0);
    assert_eq!(inlet.send(0x01, b"late"), Err(SendError::Ended));
}

#[test]
fn a_payload_no_frame_holds_is_refused() {
    let inlet = Inlet::default();
    let long = vec![0; MAX_PAYLOAD + 1];
    assert_eq!(inlet.send(0x01, &long), Err(SendError::Size));
    assert_eq!(inlet.send(0x01, &long[1..]), Ok(()));
}

#[test]
fn a_full_queue_waits_for_the_reader_or_the_end() {
    let inlet = Arc::new(Inlet::default());
    // Past the bound by one frame, never by two.
    inlet.send(0x01, &vec![0; MAX_PAYLOAD - 100]).unwrap();
    inlet.send(0x01, &vec![0; MAX_PAYLOAD]).unwrap();
    assert!(inlet.queue().bytes < QUEUED + MAX_PAYLOAD + HEADER);

    let send = |inlet: &Arc<Inlet>| {
        let inlet = Arc::clone(inlet);
        let (done, sent) = mpsc::channel();
        std::thread::spawn(move || done.send(inlet.send(0x01, b"{}")));
        sent
    };

    // Room again once the reader has read a frame to its end.
    let sent = send(&inlet);
    assert!(sent.recv_timeout(SHORT).is_err());
    let mut input = input(&inlet);
    let mut first = vec![0; MAX_PAYLOAD - 100 + HEADER];
    input.read_exact(&mut first[1..]).unwrap();
    assert!(sent.recv_timeout(SHORT).is_err());
    input.read_exact(&mut first[..1]).unwrap();
    // The second frame alone is still at the bound.
    assert!(sent.recv_timeout(SHORT).is_err());
    let mut second = vec![0; MAX_PAYLOAD + HEADER];
    input.read_exact(&mut second).unwrap();
    assert_eq!(sent.recv_timeout(LONG).unwrap(), Ok(()));

    // Or the end, which nothing waits past.
    inlet.send(0x01, &vec![0; MAX_PAYLOAD]).unwrap();
    let sent = send(&inlet);
    assert!(sent.recv_timeout(SHORT).is_err());
    inlet.close();
    assert_eq!(sent.recv_timeout(LONG).unwrap(), Err(SendError::Ended));
}
