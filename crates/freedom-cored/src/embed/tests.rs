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
        app: Arc::clone(app) as Arc<dyn App>,
        over: Arc::default(),
        frame: Zeroizing::new(Vec::new()),
    }
}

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
    output.over.store(true, Ordering::Release);
    let error = output.write_all(&wire(0x01, b"{}")).unwrap_err();
    assert_eq!(error.kind(), ErrorKind::BrokenPipe);
    assert_eq!(app.0.lock().unwrap().len(), 1);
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
    let short = Duration::from_millis(50);
    let long = Duration::from_secs(20);

    // Room again once the reader has read a frame to its end.
    let sent = send(&inlet);
    assert!(sent.recv_timeout(short).is_err());
    let mut input = input(&inlet);
    let mut first = vec![0; MAX_PAYLOAD - 100 + HEADER];
    input.read_exact(&mut first[1..]).unwrap();
    assert!(sent.recv_timeout(short).is_err());
    input.read_exact(&mut first[..1]).unwrap();
    // The second frame alone is still at the bound.
    assert!(sent.recv_timeout(short).is_err());
    let mut second = vec![0; MAX_PAYLOAD + HEADER];
    input.read_exact(&mut second).unwrap();
    assert_eq!(sent.recv_timeout(long).unwrap(), Ok(()));

    // Or the end, which nothing waits past.
    inlet.send(0x01, &vec![0; MAX_PAYLOAD]).unwrap();
    let sent = send(&inlet);
    assert!(sent.recv_timeout(short).is_err());
    inlet.close();
    assert_eq!(sent.recv_timeout(long).unwrap(), Err(SendError::Ended));
}
