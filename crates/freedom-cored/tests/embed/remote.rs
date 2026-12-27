//! A paired desktop asks this phone (design 0023): the real engine in this
//! process, with the test playing the app, the desktop and the chain's node.

use super::page_sends::{SITE, Web, call, grant, page_of, ruled, world};
use super::sends::{SECOND, decoded, hash_of, sender_of};
use super::*;

const KEY: &str = "openlv://remote";
/// The wallet's first account, the active one.
const FIRST: &str = "0x9858EfFD232B4033E47d90003D41EC34EcaEda94";
/// Nobody's here.
const STRANGER: &str = "0x9999999999999999999999999999999999999999";
/// "hello".
const HELLO: &str = "0x68656c6c6f";
const NO_WALLET: &str = r#"{"error":{"code":-32602,"message":"This phone has no wallet with the address the request names"}}"#;
const DISCONNECTED: &str = r#"{"error":{"code":4900,"message":"Disconnected"}}"#;
const BUSY: &str =
    r#"{"error":{"code":-32002,"message":"Another wallet request is already pending"}}"#;
const REJECTED: &str = r#"{"error":{"code":4001,"message":"User rejected the request"}}"#;

/// A phone with a desktop paired.
struct Phone {
    web: Web,
    session: u64,
}

impl Phone {
    fn new(root: &Path, grants: &Value) -> Phone {
        let mut phone = Phone {
            web: Web::new(root, grants),
            session: 0,
        };
        phone.opens();
        phone
    }

    fn opens(&mut self) {
        let opened = self.web.payer.call("remote.open", json!({}));
        self.session = opened["result"]["session"].as_u64().unwrap();
    }

    fn closes(&mut self) {
        let closed = json!({ "session": self.session });
        let closed = self.web.payer.call("remote.close", closed);
        assert_eq!(closed["result"], json!({}), "{closed}");
    }

    fn asks_in(&mut self, session: u64, method: &str, params: &Value) -> u64 {
        // What a site has chosen is of no interest here.
        let mut world = world();
        world["chain"] = json!(8453);
        let request = json!({ "method": method, "params": params, "world": world });
        let params = json!({ "session": session, "request": request });
        self.web
            .payer
            .shell
            .begin("chrome", "remote.request", params)
    }

    fn asks(&mut self, method: &str, params: &Value) -> u64 {
        self.asks_in(self.session, method, params)
    }

    /// The desktop's answer to `method`, which asks nobody.
    fn hears(&mut self, method: &str, params: &Value) -> String {
        let id = self.asks(method, params);
        self.web.hears(id)
    }

    fn signs(&mut self, address: &str) -> u64 {
        self.asks("personal_sign", &json!([HELLO, address]))
    }

    /// The next prompt, which must be of `kind` and the session's own.
    fn prompt(&mut self, kind: &str) -> Value {
        let prompt = self.web.asked("approval.request");
        let params = &prompt["params"];
        assert_eq!(params["kind"], kind, "{prompt}");
        assert_eq!(params["page"], self.page(), "{prompt}");
        prompt
    }

    fn page(&self) -> Value {
        json!({ "origin": KEY, "top_origin": KEY, "frame": 0, "navigation": self.session })
    }

    fn looks(&mut self, live: bool) {
        let look = self.web.asked("approval.recheck");
        assert_eq!(look["params"]["page"], self.page(), "{look}");
        let answer = json!({ "live": live, "agent": false });
        self.web.payer.reply(&look, &answer);
    }
}

/// `address` as a message's signer.
fn signer(answer: &str) -> String {
    signer_of(answer, &fc_evm::eip191_digest(b"hello"))
}

fn signer_of(answer: &str, digest: &[u8; 32]) -> String {
    let answer: Value = serde_json::from_str(answer).unwrap();
    let signature = answer["result"]
        .as_str()
        .unwrap_or_else(|| panic!("{answer}"));
    let signature = fc_evm::parse_bytes(signature, "signature").unwrap();
    let signature: [u8; 65] = signature.try_into().unwrap();
    fc_evm::checksum_address(&fc_evm::recover_address(digest, &signature).unwrap())
}

fn from(account: &str, value: u64) -> Value {
    let mut tx = call(value);
    tx["from"] = json!(account);
    json!([tx])
}

/// Typed data, as text; `chain` is its domain's.
fn note(chain: Option<&str>) -> Value {
    let (field, chain) = match chain {
        Some(chain) => (
            r#",{"name":"chainId","type":"uint256"}"#,
            format!(r#","chainId":{chain}"#),
        ),
        None => ("", String::new()),
    };
    json!(format!(
        r#"{{"types":{{"EIP712Domain":[{{"name":"name","type":"string"}}{field}],"Note":[{{"name":"text","type":"string"}}]}},"domain":{{"name":"Desk"{chain}}},"primaryType":"Note","message":{{"text":"hi"}}}}"#
    ))
}

/// A job of a desktop: a session of its own, and one signature, by the wallet
/// it names. The user is asked, and nothing of it stays.
#[test]
fn a_desktop_has_a_message_signed() {
    let _alone = alone();
    let (root, ..) = dirs();
    let grants = json!({ SITE: grant(SITE, 0, 100) });
    let mut phone = Phone::new(root.path(), &grants);
    for account in [SECOND, FIRST, &SECOND.to_lowercase()] {
        phone.opens();
        let id = phone.signs(account);
        let prompt = phone.prompt("eth.sign");
        let shown = &prompt["params"]["view"]["account"]["address"];
        assert_eq!(
            shown.as_str().unwrap().to_lowercase(),
            account.to_lowercase()
        );
        assert_eq!(
            prompt["params"]["choices"],
            json!({ "alwaysAllow": [false] })
        );
        phone.web.yes(&prompt, &json!({}));
        let signed = phone.web.hears(id);
        assert_eq!(signer(&signed).to_lowercase(), account.to_lowercase());
        // The desktop is told no wallet for it.
        assert_eq!(phone.hears("eth_accounts", &json!([])), r#"{"result":[]}"#);
    }
    let id = phone.asks("eth_signTypedData_v4", &json!([SECOND, note(None)]));
    let prompt = phone.prompt("eth.sign");
    assert_eq!(prompt["params"]["view"]["account"]["address"], SECOND);
    phone.web.no(&prompt);
    assert_eq!(phone.web.hears(id), REJECTED);
    assert_eq!(phone.web.grants(), grants);
    assert!(!phone.web.payer.events.contains(&"approval.changed".into()));
    phone.web.ends();
}

/// What the user was shown is what the wallet it names signs.
#[test]
fn a_desktop_has_typed_data_signed() {
    let _alone = alone();
    let (root, ..) = dirs();
    let mut phone = Phone::new(root.path(), &json!({}));
    for (account, chain) in [(SECOND, None), (FIRST, Some("1")), (SECOND, Some("8453"))] {
        phone.opens();
        let id = phone.asks("eth_signTypedData_v4", &json!([account, note(chain)]));
        let prompt = phone.prompt("eth.sign");
        let view = &prompt["params"]["view"];
        assert_eq!(view["account"]["address"], account);
        let shown = view["typedData"]["hash"].as_str().unwrap();
        let shown = fc_evm::parse_bytes(shown, "hash").unwrap();
        phone.web.yes(&prompt, &json!({}));
        let signed = phone.web.hears(id);
        assert_eq!(signer_of(&signed, &shown.try_into().unwrap()), account);
    }
    phone.web.ends();
}

/// A desktop names a network before a payment only. So typed data is shown
/// under the network it names itself, unless the session has one.
#[test]
fn typed_data_comes_with_its_network() {
    let _alone = alone();
    let (root, ..) = dirs();
    let mut phone = Phone::new(root.path(), &json!({}));
    let shown = |phone: &mut Phone, typed: &Value| {
        let id = phone.asks("eth_signTypedData_v4", &json!([FIRST, typed]));
        let prompt = phone.prompt("eth.sign");
        phone.web.no(&prompt);
        assert_eq!(phone.web.hears(id), REJECTED);
        let view = &prompt["params"]["view"];
        json!([
            view["chain"]["id"],
            view["chain"]["name"],
            view["typedData"]["warnings"]
        ])
    };
    let object: Value = serde_json::from_str(note(Some("1")).as_str().unwrap()).unwrap();
    let differs = json!([100, "Gnosis", ["chain-mismatch"]]);
    for (typed, expected) in [
        (note(Some("1")), json!([1, "Ethereum", []])),
        (note(Some("\"0x1\"")), json!([1, "Ethereum", []])),
        (object, json!([1, "Ethereum", []])),
        (note(Some("8453")), json!([8453, null, []])),
        (
            note(Some("9007199254740991")),
            json!([9_007_199_254_740_991_u64, null, []]),
        ),
        // A prompt can't show these exactly.
        (note(Some("\"9007199254740993\"")), differs.clone()),
        (note(Some("\"0x20000000000001\"")), differs.clone()),
        (note(Some("0")), differs.clone()),
        (note(None), json!([100, "Gnosis", ["chain-absent"]])),
    ] {
        assert_eq!(shown(&mut phone, &typed), expected, "{typed}");
    }
    assert_eq!(
        phone.hears("eth_chainId", &json!([])),
        r#"{"result":"0x64"}"#
    );
    let switch = json!([{ "chainId": "0x64" }]);
    phone.hears("wallet_switchEthereumChain", &switch);
    assert_eq!(shown(&mut phone, &note(Some("1"))), differs);
    phone.web.ends();
}

/// The user picks the wallet a desktop is shown, and the session alone
/// remembers it.
#[test]
fn a_desktop_is_shown_a_wallet() {
    let _alone = alone();
    let (root, ..) = dirs();
    let mut phone = Phone::new(root.path(), &json!({}));
    let connected = json!({ "result": [SECOND] }).to_string();
    for _ in 0..2 {
        phone.opens();
        assert_eq!(phone.hears("eth_accounts", &json!([])), r#"{"result":[]}"#);
        let id = phone.asks("eth_requestAccounts", &json!([]));
        let prompt = phone.prompt("eth.connect");
        assert_eq!(
            prompt["params"]["choices"],
            json!({ "walletIndex": [0, 1] })
        );
        phone.web.yes(&prompt, &json!({ "walletIndex": 1 }));
        assert_eq!(phone.web.hears(id), connected);
        assert_eq!(phone.hears("eth_accounts", &json!([])), connected);
        // Asked again, the user isn't.
        let id = phone.asks("eth_requestAccounts", &json!([]));
        phone.looks(true);
        assert_eq!(phone.web.hears(id), connected);
    }
    // What names another wallet is signed by that one.
    let id = phone.signs(FIRST);
    let prompt = phone.prompt("eth.sign");
    assert_eq!(prompt["params"]["view"]["account"]["address"], FIRST);
    phone.web.yes(&prompt, &json!({}));
    assert_eq!(signer(&phone.web.hears(id)), FIRST);
    assert_eq!(phone.hears("eth_accounts", &json!([])), connected);
    // A payment that names no wallet is the connected one's.
    let id = phone.asks("eth_sendTransaction", &json!([call(5)]));
    let prompt = phone.prompt("eth.send");
    assert_eq!(prompt["params"]["view"]["account"]["address"], SECOND);
    phone.web.no(&prompt);
    assert_eq!(phone.web.hears(id), REJECTED);
    // Before the wallet is hidden, which would let go of a site's connection.
    assert!(
        phone
            .web
            .grants()
            .as_object()
            .is_none_or(|sites| sites.is_empty())
    );
    // The wallet hidden, the desktop has none.
    let hidden = json!({ "index": 1, "hidden": true });
    let hidden = phone.web.payer.call("accounts.set_hidden", hidden);
    assert!(hidden["result"].is_object(), "{hidden}");
    assert_eq!(phone.hears("eth_accounts", &json!([])), r#"{"result":[]}"#);
    assert_eq!(
        phone.hears("personal_sign", &json!([HELLO, SECOND])),
        NO_WALLET
    );
    phone.web.ends();
}

/// A payment goes the way of a page's, on the network the session chose, and
/// is in the history as a desktop's. A rule in the files answers none.
#[test]
fn a_desktop_has_a_payment_made() {
    let _alone = alone();
    let (root, ..) = dirs();
    let grants = json!({ KEY: ruled(grant(KEY, 1, 100)) });
    let mut phone = Phone::new(root.path(), &grants);
    assert_eq!(
        phone.hears("eth_chainId", &json!([])),
        r#"{"result":"0x64"}"#
    );
    let mut tx = from(SECOND, 0);
    tx[0]["chainId"] = json!("0x1");
    let other = "The transaction is for another network than chain 100, the one in use. Switch networks first.";
    let refused = json!({ "error": { "code": -32602, "message": other } }).to_string();
    assert_eq!(phone.hears("eth_sendTransaction", &tx), refused);
    let switch = |chain: &str| json!([{ "chainId": chain }]);
    let unknown = r#"{"error":{"code":4902,"message":"Unrecognized chain ID"}}"#;
    assert_eq!(
        phone.hears("wallet_switchEthereumChain", &switch("0xa")),
        unknown
    );
    let switched = phone.hears("wallet_switchEthereumChain", &switch("0x1"));
    assert_eq!(switched, r#"{"result":null}"#);
    assert_eq!(
        phone.hears("eth_chainId", &json!([])),
        r#"{"result":"0x1"}"#
    );
    assert_eq!(phone.hears("net_version", &json!([])), r#"{"result":"1"}"#);

    let id = phone.asks("eth_sendTransaction", &tx);
    let prompt = phone.prompt("eth.send");
    let view = &prompt["params"]["view"];
    assert_eq!(
        (&view["account"]["address"], &view["chain"]["id"]),
        (&json!(SECOND), &json!(1))
    );
    assert_eq!(prompt["params"]["choices"]["alwaysAllow"], json!([false]));
    phone.web.yes(&prompt, &json!({}));
    phone.looks(true);
    let hash = phone.web.paid(id);
    let sent = phone.web.sent();
    assert_eq!(sent.len(), 1);
    assert_eq!(hash_of(&sent[0]), hash);
    let paid = decoded(&sent[0]);
    assert_eq!(sender_of(&paid), SECOND);
    assert_eq!(paid.chain_id().to_decimal(), "1");
    let history = phone.web.payer.history();
    assert_eq!((history.len(), &history[0]["origin"]), (1, &json!(KEY)));
    let held = phone.web.payer.held_payments();
    assert_eq!((held.len(), &held[0]["origin"]), (1, &json!(KEY)));
    // The next session begins where the app is.
    phone.opens();
    assert_eq!(
        phone.hears("eth_chainId", &json!([])),
        r#"{"result":"0x64"}"#
    );
    // What the files say is as it was, and a page can't have it.
    assert_eq!(phone.web.grants(), grants);
    let page = json!({ "method": "eth_accounts", "params": [], "world": world() });
    let id = phone.web.requests(&page_of(KEY), &page);
    assert_eq!(code(&phone.web.payer.answer(id)), "invalid_argument");
    phone.web.ends();
}

/// A session that ends takes its question with it: nothing is signed by an
/// answer that comes later, nor by one meant for the session before.
#[test]
fn a_question_ends_with_its_session() {
    let _alone = alone();
    let (root, ..) = dirs();
    let mut phone = Phone::new(root.path(), &json!({}));
    for again in [false, true, false] {
        let id = phone.signs(SECOND);
        let prompt = phone.prompt("eth.sign");
        let before = phone.session;
        if again {
            phone.opens();
            assert_eq!(phone.session, before + 1);
        } else {
            phone.closes();
            let id = phone.signs(SECOND);
            assert_eq!(phone.web.hears(id), DISCONNECTED);
        }
        assert_eq!(code(&phone.web.payer.answer(id)), "cancelled");
        phone.web.yes(&prompt, &json!({}));
        phone.web.asks_nothing();
        // Closing one that has ended changes nothing for the next.
        phone.opens();
        let now = std::mem::replace(&mut phone.session, before);
        phone.closes();
        phone.session = now;
        assert_eq!(phone.hears("eth_accounts", &json!([])), r#"{"result":[]}"#);
        let id = phone.asks_in(before, "eth_chainId", &json!([]));
        assert_eq!(phone.web.hears(id), DISCONNECTED);
    }
    // Between the yes and the signature.
    let id = phone.asks("eth_sendTransaction", &from(FIRST, 7));
    let prompt = phone.prompt("eth.send");
    phone.web.yes(&prompt, &json!({}));
    let look = phone.web.asked("approval.recheck");
    phone.closes();
    assert_eq!(code(&phone.web.payer.answer(id)), "cancelled");
    let live = json!({ "live": true, "agent": false });
    phone.web.payer.reply(&look, &live);
    phone.web.asks_nothing();
    phone.web.sent_nothing();
    // The connection gone, and the app says so.
    phone.opens();
    let id = phone.asks("eth_sendTransaction", &from(FIRST, 7));
    let prompt = phone.prompt("eth.send");
    phone.web.yes(&prompt, &json!({}));
    phone.looks(false);
    let gone =
        r#"{"error":{"code":4100,"message":"This page has no address to connect from yet"}}"#;
    assert_eq!(phone.web.hears(id), gone);
    phone.web.sent_nothing();
    phone.web.ends();
}

/// A payment that is on its way when its session ends goes on, and the
/// session's next question waited for it.
#[test]
fn a_payment_on_its_way_outlives_its_session() {
    let _alone = alone();
    let (root, ..) = dirs();
    let mut phone = Phone::new(root.path(), &json!({}));
    phone.web.payer.holds("eth_sendRawTransaction");
    let id = phone.asks("eth_sendTransaction", &from(FIRST, 7));
    let prompt = phone.prompt("eth.send");
    assert_eq!(phone.hears("personal_sign", &json!([HELLO, FIRST])), BUSY);
    let switch = json!([{ "chainId": "0x1" }]);
    assert_eq!(phone.hears("wallet_switchEthereumChain", &switch), BUSY);
    assert_eq!(phone.hears("eth_requestAccounts", &json!([])), BUSY);
    // It is told what asks nobody.
    assert_eq!(
        phone.hears("eth_chainId", &json!([])),
        r#"{"result":"0x64"}"#
    );
    phone.web.yes(&prompt, &json!({}));
    phone.looks(true);
    phone.web.payer.holding(1);
    assert_eq!(phone.hears("personal_sign", &json!([HELLO, FIRST])), BUSY);
    phone.closes();
    phone.web.payer.lets_go();
    let hash = phone.web.paid(id);
    let history = phone.web.payer.history();
    assert_eq!((history.len(), &history[0]["txHash"]), (1, &json!(hash)));
    phone.web.ends();
}

/// A desktop's wallet goes by its address: another wallet that comes to have
/// its number isn't it, while a question is open or after.
#[test]
fn another_wallet_is_not_the_connected_one() {
    let _alone = alone();
    let (root, ..) = dirs();
    let mut phone = Phone::new(root.path(), &json!({}));
    let id = phone.asks("eth_requestAccounts", &json!([]));
    let prompt = phone.prompt("eth.connect");
    phone.web.yes(&prompt, &json!({ "walletIndex": 0 }));
    let connected = json!({ "result": [FIRST] }).to_string();
    assert_eq!(phone.web.hears(id), connected);
    let id = phone.asks("eth_sendTransaction", &json!([call(5)]));
    let prompt = phone.prompt("eth.send");

    let payer = &mut phone.web.payer;
    let fingerprint = payer.shell.status()["fingerprint"].clone();
    let deleted = payer
        .shell
        .chrome("quick_unlock.delete", json!({ "fingerprint": fingerprint }));
    assert_eq!(deleted["result"], json!({}), "{deleted}");
    let made = payer.shell.chrome("vault.create", create());
    assert!(made["result"].is_object(), "{made}");
    payer.opens();
    phone.web.yes(&prompt, &json!({}));
    let heard = phone.web.hears(id);
    assert!(heard.contains("4100"), "{heard}");
    phone.web.sent_nothing();
    assert_eq!(phone.hears("eth_accounts", &json!([])), r#"{"result":[]}"#);
    let theirs = json!([HELLO, FIRST]);
    assert_eq!(phone.hears("personal_sign", &theirs), NO_WALLET);
    phone.web.ends();
}

/// What a desktop doesn't get, whoever it is.
#[test]
fn a_desktop_is_refused() {
    let _alone = alone();
    let (root, ..) = dirs();
    let mut phone = Phone::new(root.path(), &json!({}));
    let unsupported = r#"{"error":{"code":4200,"message":"Method not supported"}}"#;
    for method in [
        "eth_blockNumber",
        "eth_call",
        "eth_sign",
        "eth_sendRawTransaction",
    ] {
        assert_eq!(phone.hears(method, &json!([])), unsupported, "{method}");
    }
    let no_network = "This phone doesn't have the network. Add it in Freedom's settings first";
    let refused = json!({ "error": { "code": 4200, "message": no_network } }).to_string();
    let add = json!([{ "chainId": "0xa", "rpcUrls": ["https://rpc.example"] }]);
    assert_eq!(phone.hears("wallet_addEthereumChain", &add), refused);
    for (method, params) in [
        ("personal_sign", json!([HELLO, STRANGER])),
        ("personal_sign", json!([HELLO])),
        ("personal_sign", json!([FIRST, HELLO])),
        ("personal_sign", json!([HELLO, null])),
        ("eth_signTypedData_v4", json!([STRANGER, "{}"])),
        ("eth_signTypedData_v4", json!({})),
        ("eth_sendTransaction", from(STRANGER, 1)),
        ("eth_sendTransaction", from("me", 1)),
    ] {
        assert_eq!(phone.hears(method, &params), NO_WALLET, "{method} {params}");
    }
    let no_sender = "The transaction needs a sender address (from)";
    let refused = json!({ "error": { "code": -32602, "message": no_sender } }).to_string();
    let mut null = call(1);
    null["from"] = json!(null);
    for tx in [call(1), null] {
        assert_eq!(phone.hears("eth_sendTransaction", &json!([tx])), refused);
    }
    // The wallet switched off in the app's settings.
    let mut off = world();
    off["enabled"] = json!(false);
    let request = json!({ "method": "personal_sign", "params": [HELLO, FIRST], "world": off });
    let params = json!({ "session": phone.session, "request": request });
    let heard = phone.web.payer.call("remote.request", params);
    assert_eq!(heard["result"].to_string(), DISCONNECTED);
    for (method, params) in [
        ("remote.open", json!({ "session": 1 })),
        ("remote.close", json!({})),
        ("remote.request", json!({ "session": phone.session })),
        (
            "remote.request",
            json!({ "session": phone.session, "request": { "method": "eth_accounts" } }),
        ),
        (
            "remote.request",
            json!({ "session": phone.session, "request": request, "page": page_of(SITE) }),
        ),
    ] {
        let refused = phone.web.payer.call(method, params);
        assert_eq!(code(&refused), "invalid_argument", "{method}");
    }
    phone.web.sent_nothing();
    phone.web.ends();
}
