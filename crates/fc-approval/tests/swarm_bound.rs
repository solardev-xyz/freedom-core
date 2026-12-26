//! The Swarm permission file's bound (design 0015, Budgets): a change that
//! takes access away past the bound is written all the same, into the room
//! the file keeps for every site's narrowings; a file that loads has that
//! room; growth past the bound is refused.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use fc_approval::stores::{Effect, MAX_FILE_BYTES, Refused, SwarmFlag, SwarmStore};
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

/// A rule off past the bound: written, a byte more, and the file loads;
/// a second too; a new site, a widening, is refused; so is a rule given
/// back while the file stands past the bound (#704's text_within, where
/// #701 wrote such a change compact); once the offs are made, the file
/// loads with room for them all.
#[test]
fn a_rule_off_past_the_bound_is_written() {
    let mut store = at_bound(0);
    let _ = store.set_flag(A, SwarmFlag::Publish, false);
    let text = store.text_after(Effect::Narrowing).unwrap();
    assert_eq!(text.len(), MAX_FILE_BYTES + 1);
    assert!(
        !SwarmStore::load(text.as_bytes())
            .unwrap()
            .flag(A, SwarmFlag::Publish)
    );
    // A second, B's: written too.
    let _ = store.set_flag(B, SwarmFlag::Publish, false);
    let both = store.text_after(Effect::Narrowing).unwrap();
    assert_eq!(both.len(), MAX_FILE_BYTES + 2);
    assert!(SwarmStore::load(both.as_bytes()).is_ok());
    // A new site grows the file: refused.
    let mut grown = store.clone();
    let _ = grown.connect(
        "bzz://cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc",
        1,
    );
    assert_eq!(grown.text_after(Effect::Widening), Err(Refused::TooLarge));
    // A's rule given back while the file stands past the bound: refused.
    let mut back = store.clone();
    let _ = back.set_flag(A, SwarmFlag::Publish, true);
    assert_eq!(back.text_after(Effect::Widening), Err(Refused::TooLarge));
}

/// A file another writer packed compact, a byte below the bound, A's and
/// B's rules on. It loads, as its text as the core writes it, with the room
/// every narrowing can take, fits the held bound; both offs are written
/// (#701 refused the second, past the bound compact).
#[test]
fn a_file_packed_tighter_takes_both_offs() {
    let entry = |site: &str| {
        json!({
            "origin": site,
            "connectedAt": 1_767_225_600_123_u64,
            "lastUsed": 1_767_225_600_123_u64,
            "autoApprove": { "publish": true, "feeds": false, "signing": false, "messaging": false, "storage": false },
        })
    };
    let with_pad = |pad: usize| {
        json!({ A: entry(A), B: entry(B), PAD: { "pad": "x".repeat(pad) } }).to_string()
    };
    let empty = with_pad(0).len();
    let packed = with_pad(MAX_FILE_BYTES - 1 - empty);
    assert_eq!(packed.len(), MAX_FILE_BYTES - 1);
    let mut store = SwarmStore::load(packed.as_bytes()).unwrap();
    let _ = store.set_flag(A, SwarmFlag::Publish, false);
    let first = store.text_after(Effect::Narrowing).unwrap();
    let _ = store.set_flag(B, SwarmFlag::Publish, false);
    let second = store.text_after(Effect::Narrowing).unwrap();
    assert!(second.len() > first.len());
    let written = SwarmStore::load(second.as_bytes()).unwrap();
    assert!(!written.flag(A, SwarmFlag::Publish));
    assert!(!written.flag(B, SwarmFlag::Publish));
}
