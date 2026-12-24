//! A page's permission key against vectors/origin-keys.json: main's
//! `getPermissionKey` (`key`), and the page's own by design 0011's rules
//! (`page`).

#![allow(clippy::unwrap_used)]

use fc_swarm_provider::stores::origin::permission_key;
use freedom_cored::embed::page_key;

fn cases() -> Vec<serde_json::Value> {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../vectors/origin-keys.json"
    );
    let vectors: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    vectors["cases"].as_array().unwrap().clone()
}

#[test]
fn keys_are_the_vectors() {
    let cases = cases();
    assert!(cases.len() > 60);
    for case in cases {
        let url = case["url"].as_str().unwrap();
        assert_eq!(
            permission_key(url).as_deref(),
            case["key"].as_str(),
            "{case}"
        );
        assert_eq!(page_key(url).as_deref(), case["page"].as_str(), "{case}");
    }
}

/// A key is a page's address too, unless it is a name alone, and then its
/// own key: a grant looked up by it finds itself.
#[test]
fn a_key_is_its_own() {
    for case in cases() {
        let Some(key) = case["page"].as_str() else {
            continue;
        };
        let page = if key.contains("://") {
            key.to_owned()
        } else {
            format!("ens://{key}")
        };
        assert_eq!(page_key(&page).as_deref(), Some(key), "{case}");
    }
}
