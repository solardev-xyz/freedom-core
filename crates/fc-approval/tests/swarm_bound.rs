//! The Swarm permission file's bound (design 0015, Budgets): a change that
//! takes access away past the bound as the reference writes the file is
//! written compact; while takings away leave it past that bound, a change
//! that doesn't grow the file compact is written compact too, room kept for
//! every rule still on to be turned off; growth is refused.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use fc_approval::stores::{MAX_FILE_BYTES, Refused, SwarmFlag, SwarmStore};
use serde_json::json;

const A: &str = "bzz://aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const B: &str = "bzz://bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
const PAD: &str = "bzz://e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0";

/// A and B connected, their publish rule on; a padding site making the
/// file `MAX_FILE_BYTES - margin` bytes as the reference writes it.
fn at_bound(margin: usize) -> SwarmStore {
    let entry = |site: &str| {
        json!({
            "origin": site,
            "connectedAt": 1_767_225_600_123_u64,
            "lastUsed": 1_767_225_600_123_u64,
            "autoApprove": { "publish": true, "feeds": false, "signing": false, "messaging": false, "storage": false },
        })
    };
    let with_pad = |pad: usize| {
        let doc = json!({ A: entry(A), B: entry(B), PAD: { "pad": "x".repeat(pad) } });
        SwarmStore::load(doc.to_string().as_bytes()).unwrap()
    };
    let empty = with_pad(0).text().unwrap().len();
    let store = with_pad(MAX_FILE_BYTES - margin - empty);
    assert_eq!(store.text().unwrap().len(), MAX_FILE_BYTES - margin);
    store
}

fn compact(text: &str) -> bool {
    !text.contains('\n')
}

#[test]
fn a_rule_off_past_the_bound_is_written_compact() {
    let mut store = at_bound(0);
    let before = store.clone();
    let _ = store.set_flag(A, SwarmFlag::Publish, false);
    let text = store.text_after(&before, true).unwrap();
    assert!(compact(&text) && text.len() < MAX_FILE_BYTES);
    assert!(
        !SwarmStore::load(text.as_bytes())
            .unwrap()
            .flag(A, SwarmFlag::Publish)
    );
    // A second, B's: compact too.
    let before = store.clone();
    let _ = store.set_flag(B, SwarmFlag::Publish, false);
    let both = store.text_after(&before, true).unwrap();
    assert!(compact(&both));
    // A new site grows the file: refused.
    let before = store.clone();
    let mut grown = store.clone();
    let _ = grown.connect(
        "bzz://cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc",
        1,
    );
    assert_eq!(grown.text_after(&before, false), Err(Refused::TooLarge));
    // A's rule given back, a byte less (two past as the reference writes
    // it, then one): compact, room kept for both rules' take-backs.
    let _ = store.set_flag(A, SwarmFlag::Publish, true);
    let back = store.text_after(&before, false).unwrap();
    assert!(compact(&back));
    // B's too: the reference's text fits again, at the bound exactly.
    let before = store.clone();
    let _ = store.set_flag(B, SwarmFlag::Publish, true);
    let pretty = store.text_after(&before, false).unwrap();
    assert!(!compact(&pretty));
    assert_eq!(pretty.len(), MAX_FILE_BYTES);
}
