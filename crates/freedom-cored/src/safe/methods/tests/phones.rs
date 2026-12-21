//! SAFE-3's C2 against a scripted chain and a scripted phone (design 0016,
//! "Phone owners"): a Safe's phone owner signs through the Safe's own steps
//! over a phone job of 0012's. `vectors/safe.json`'s `phoneOwners` give the
//! typed data the phone is asked to sign (the job's request carries it as
//! ethers' `getPayload` writes it, for the owner's address), the phone's
//! answer and the entry after it, byte for byte but the clock and the mark;
//! a phone answering `v` 0 or 1 is written as 27 or 28. Each refusal before
//! the reads opens no job and reads nothing; each refusal of the reads opens
//! no job. The job holds the Safe until it settles: every other step is
//! `SAFE_BUSY`, until a signature, an error, main's end, or the job's 5
//! minutes on the vault's clock (held at 4:59.999, free at 5:00). Its
//! `phone.result` keeps nothing it refuses (another key, another hash, chain
//! or Safe, a high `s`, a wrong length, no recovery), leaves the job and the
//! hold open for another sender, and checks the entry again (`not_proposed`,
//! `SAFE_DISCARDED`, an owner that signed meanwhile, `store_full`). A
//! SafeMessage's job binds the session: at its threshold `SAFE_APPROVAL_NEEDED`
//! before any job, and a cancel during the job settles it (`phone.sent`
//! refused, `phone.result` `SAFE_DISCARDED`).

use fc_approval::phone::{JOB_TTL_MS, MAX_SIGNATURE_JOBS};
use fc_protocol::message::CallerKind;
use fc_vault::state::VaultState;

use super::super::owners::{
    DISCARDED_WHILE_TEXT, NOT_PROPOSED_TEXT, OTHER_OWNER_TEXT, PhoneOwner, TARGET_TEXT,
};
use super::messages::{session_of, vector_signatures};
use super::propose::{Flows, OA, OE, S3, S4, SIGNING_READS, mark_of, without_clock, world};
use super::*;

/// The `legal-12` test phrase (`vectors/keys.json`): E's key is its user
/// wallet 1.
const LEGAL: &str = "legal winner thank year wave sausage worth useful legal winner thank yellow";
const ABANDON: &str =
    "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
/// The flows' Ledger owner D and phone owner E, by wallet index.
const LEDGER_D: u64 = 1_000_000;
const PHONE_E: u64 = 1_000_001;
/// The chrome main relays the job to.
const TARGET: u64 = 42;
/// `phone.result`'s and `phone.sent`'s request ID, apart from the steps'.
const RESULT_ID: u64 = 77;

fn vectors() -> Value {
    let path = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../vectors/safe.json");
    serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
}

/// `phoneOwners`' flow `id`.
fn phone_flow(id: &str) -> Value {
    vectors()["phoneOwners"]["flows"]
        .as_array()
        .unwrap()
        .iter()
        .find(|flow| flow["id"] == id)
        .unwrap()
        .clone()
}

/// `phoneOwners`' message `id`.
fn phone_message(id: &str) -> Value {
    vectors()["phoneOwners"]["messages"]
        .as_array()
        .unwrap()
        .iter()
        .find(|case| case["id"] == id)
        .unwrap()
        .clone()
}

/// A flow's step `step` at `owner`, the first.
fn step_of<'a>(flow: &'a Value, step: &str, owner: Option<&str>) -> &'a Value {
    flow["steps"]
        .as_array()
        .unwrap()
        .iter()
        .find(|s| s["step"] == step && owner.is_none_or(|owner| s["owner"] == owner))
        .unwrap()
}

fn bytes32(text: &Value) -> [u8; 32] {
    parse_bytes(text.as_str().unwrap(), "hash")
        .unwrap()
        .try_into()
        .unwrap()
}

/// The key of `phrase`'s user wallet `index`.
fn key(phrase: &str, index: u32) -> fc_keys::Secp256k1Key {
    let seed = fc_keys::Mnemonic::parse(phrase).unwrap().to_seed();
    fc_keys::freedom::derive_user_wallet(&seed, index).unwrap()
}

/// `phrase`'s user wallet `index` signing `digest`, as `0x` hex.
fn signed_by(phrase: &str, index: u32, digest: &[u8; 32]) -> String {
    to_hex(&fc_evm::sign_digest(key(phrase, index).signing_key(), digest).unwrap())
}

/// The phone, E, signing `digest`.
fn phone_signs(digest: &[u8; 32]) -> String {
    signed_by(LEGAL, 1, digest)
}

/// The same signature with `s` as n − s and the parity flipped.
fn high_s(signature: &str) -> String {
    let bytes = parse_bytes(signature, "").unwrap();
    // secp256k1's order.
    let order = U256::from_be_slice(
        &parse_bytes(
            "0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141",
            "",
        )
        .unwrap(),
    )
    .unwrap();
    let s = U256::from_be_slice(&bytes[32..64]).unwrap();
    let mut out = bytes[..32].to_vec();
    out.extend_from_slice(&order.checked_sub(&s).unwrap().to_be_bytes());
    out.push(if bytes[64] == 27 { 28 } else { 27 });
    to_hex(&out)
}

/// The job a step answered with: its ID, after checking its shape.
fn job_of(reply: &Value) -> String {
    let phone = &result(reply)["phone"];
    assert_eq!(phone["expires_in_ms"], JOB_TTL_MS, "{reply}");
    let job = phone["job"].as_str().unwrap().to_owned();
    assert_eq!(job.len(), 32, "{reply}");
    job
}

/// The typed data a job asks the phone to sign, from its request: for the
/// phone owner E's address, `eth_signTypedData_v4` with exactly two params.
fn asked(reply: &Value) -> Value {
    let request = &result(reply)["phone"]["request"];
    assert_eq!(request["method"], "eth_signTypedData_v4", "{reply}");
    let params = request["params"].as_array().unwrap();
    assert_eq!(params.len(), 2, "{reply}");
    assert_eq!(params[0], OE, "the owner's address, checksummed");
    serde_json::from_str(params[1].as_str().unwrap()).unwrap()
}

/// The hash of the typed data a job asks the phone to sign, `types`
/// without EIP712Domain, as the phone's wallet hashes it.
fn asked_hash(typed: &Value) -> [u8; 32] {
    let mut types = typed["types"].clone();
    types.as_object_mut().unwrap().remove("EIP712Domain");
    fc_evm::typed_data_hash(&typed["domain"], &types, &typed["message"]).unwrap()
}

fn shell() -> Context {
    Context {
        caller: CallerKind::Shell,
        page: None,
    }
}

impl Harness {
    /// `safe.sign_owner` for the Safe at `index`, naming `owner`, with
    /// `target` when given.
    fn signs(&mut self, index: u64, owner: Option<u64>, target: Option<u64>) -> Value {
        let mut params = json!({ "safe": index });
        if let Some(owner) = owner {
            params["owner"] = json!(owner);
        }
        if let Some(target) = target {
            params["target"] = json!(target);
        }
        self.call("safe.sign_owner", params)
    }

    /// The phone owner E's job for the pending SafeTx of the Safe at
    /// `index`: the step's answer.
    fn phone_job(&mut self, index: u64) -> Value {
        self.signs(index, Some(PHONE_E), Some(TARGET))
    }

    /// A phone method from the chrome, as the vault routes it: the phone
    /// module's answer, and a Safe owner's job's end handed to the Safe
    /// methods, whose write runs at once.
    fn phone_call(&mut self, method: &str, params: Value) -> Value {
        let context = Context {
            caller: CallerKind::Chrome,
            page: None,
        };
        let clocks = self.clocks;
        let mut outs = self.phone.request(
            RESULT_ID,
            method,
            Some(&params.to_string()),
            &context,
            &mut self.approvals,
            clocks,
        );
        for answer in self.phone.take_safe_answers() {
            outs.extend(self.safes.phone_answered(answer, self.now));
        }
        self.drive(outs).expect("a reply")
    }

    /// `phone.result` for `job` from `sender`, answering `result`.
    fn phone_result(&mut self, job: &str, sender: u64, answer: &str) -> Value {
        self.phone_call(
            "phone.result",
            json!({ "job": job, "sender": sender, "result": answer }),
        )
    }

    /// `phone.result` for `job` from `sender`, with `error`.
    fn phone_error(&mut self, job: &str, sender: u64, error: Value) -> Value {
        self.phone_call(
            "phone.result",
            json!({ "job": job, "sender": sender, "error": error }),
        )
    }

    fn phone_sent(&mut self, job: &str, sender: u64) -> Value {
        self.phone_call("phone.sent", json!({ "job": job, "sender": sender }))
    }

    /// Whether a step of the Safe at `index` is refused `SAFE_BUSY`: the
    /// board's sweep, which the hold refuses before anything else.
    fn held(&mut self, index: u64) -> bool {
        // `safe.message_complete` asks the hold first, and another session's
        // ID changes nothing.
        let context = std::mem::replace(&mut self.context, shell());
        let session = "00".repeat(16);
        let reply = self.call(
            "safe.message_complete",
            json!({ "safe": index, "session": session }),
        );
        self.context = context;
        reply["error"]["data"]["safe"] == "SAFE_BUSY"
    }

    /// `phoneOwners`' flow `id` proposed at its nonce, the vault then
    /// locked (a phone needs none): the SafeTx's hash.
    fn phone_flow_proposed(&mut self, flow: &Value) -> [u8; 32] {
        let hash = self.flow_proposed(S4, flow);
        let start = step_of(flow, "start", None);
        assert_eq!(without_clock(self.entry_at(S4).unwrap()), start["pending"]);
        self.state = VaultState::new();
        self.asked.clear();
        hash
    }
}

/// The world of `phoneOwners`' flow `id`: S4 (D, A and E, 2 of 3) at its
/// nonce, proposed, A's signature kept, the vault locked.
fn proposed(id: &str) -> (Harness, Value, [u8; 32]) {
    let flow = phone_flow(id);
    let mut h = world(S4, flow["chainNonce"].as_u64().unwrap());
    let hash = h.phone_flow_proposed(&flow);
    (h, flow, hash)
}

/// The board's rows: each owner's address and whether it signed.
fn signed_rows(state: &Value) -> Vec<(Value, Value)> {
    state["owners"]
        .as_array()
        .unwrap()
        .iter()
        .map(|row| (row["address"].clone(), row["signed"].clone()))
        .collect()
}

// --- The vectors --------------------------------------------------------

/// The `two-of-three-phone-owner` flow through the core: A signs at the
/// proposal; then the phone owner E through `safe.sign_owner` with its
/// `target`, the vault locked, after the eight reads: the answer is its
/// job, whose request asks E's address to sign the typed data the
/// reference had the phone sign, as `getPayload` writes it, hashing to the
/// entry's hash. `phone.sent`, then `phone.result` with the phone's answer:
/// the entry is the reference's after it, byte for byte but the clock, the
/// core's mark kept, and the answer `{ state }`, the board's. E signed
/// already is answered at once, with no read and no job.
#[test]
fn a_phone_owner_signs_the_pending_safe_tx_through_its_job() {
    let (mut h, flow, hash) = proposed("two-of-three-phone-owner");
    let sign = step_of(&flow, "sign", Some("E"));
    assert_eq!(bytes32(&sign["phone"]["hash"]), hash);
    let reply = h.phone_job(S4);
    let job = job_of(&reply);
    assert_eq!(h.asked, SIGNING_READS);
    let typed = asked(&reply);
    assert_eq!(
        typed, sign["phone"]["payload"],
        "the reference's typed data"
    );
    assert_eq!(asked_hash(&typed), hash);
    assert_eq!(h.phone.signature_jobs(), 1);
    assert!(h.held(S4));
    assert_eq!(result(&h.phone_sent(&job, TARGET)), &json!({}));
    let answer = sign["phone"]["answered"].as_str().unwrap().to_owned();
    let reply = h.phone_result(&job, TARGET, &answer);
    let state = result(&reply)["state"].clone();
    assert!(result(&reply).get("signature").is_none());
    let entry = h.entry_at(S4).unwrap();
    assert_eq!(without_clock(entry.clone()), sign["pending"]);
    assert_eq!(entry["createdAt"], CLOCKS.wall_ms);
    assert_eq!(entry[entry::PROPOSAL], mark_of(S4, &hash));
    for key in [
        "chainId",
        "safeTxHash",
        "threshold",
        "collected",
        "call",
        "status",
    ] {
        assert_eq!(state[key], sign["state"][key], "{key}");
    }
    assert_eq!(signed_rows(&state), signed_rows(&sign["state"]));
    assert_eq!(state["proposed"], Value::Null, "no safe3 in this world");
    assert_eq!(h.phone.signature_jobs(), 0);
    // The job settled: the Safe is free, and the answer once only.
    assert!(!h.held(S4));
    let again = h.phone_result(&job, TARGET, &answer);
    assert_eq!(again["error"]["data"]["reason"], "settled", "{again}");
    // Signed already: the state, with no read and no job.
    h.asked.clear();
    let again = h.phone_job(S4);
    assert_eq!(result(&again)["collected"], 2, "{again}");
    assert!(h.asked.is_empty());
    assert_eq!(h.phone.signature_jobs(), 0);
}

/// The phone answers with `v` 0 or 1: the reference keeps the signature as
/// sent, which Safe 1.4.1 can't execute; the core writes it with `v` 27 or
/// 28, and the entry is otherwise the reference's (deviation
/// `owner-signatures`).
#[test]
fn a_phone_s_v_0_or_1_is_written_as_27_or_28() {
    for (id, v) in [("phone-owner-v-0", 27u8), ("phone-owner-v-1", 28)] {
        let (mut h, flow, hash) = proposed(id);
        assert_eq!(flow["deviation"], "owner-signatures");
        assert_eq!(flow["core"]["v"], v);
        let sign = step_of(&flow, "sign", Some("E"));
        let answered = sign["phone"]["answered"].as_str().unwrap().to_owned();
        assert_eq!(
            answered[answered.len() - 2..],
            format!("{:02x}", v - 27),
            "{id}"
        );
        let job = job_of(&h.phone_job(S4));
        let reply = h.phone_result(&job, TARGET, &answered);
        assert_eq!(result(&reply)["state"]["collected"], 2, "{id}: {reply}");
        let mut expected = sign["pending"].clone();
        let kept = &mut expected["signatures"][1];
        assert_eq!(kept["signer"], OE);
        assert_eq!(kept["data"], answered, "the reference keeps it as sent");
        let written = format!("{}{v:02x}", &answered[..answered.len() - 2]);
        *kept = json!({ "signer": OE, "data": written });
        assert_eq!(without_clock(h.entry_at(S4).unwrap()), expected, "{id}");
        // What the core wrote is the owner's over the SafeTx.
        let bytes: [u8; 65] = parse_bytes(&written, "").unwrap().try_into().unwrap();
        assert_eq!(fc_evm::recover_address(&hash, &bytes).unwrap(), address(OE));
    }
}

/// The `S4-phone-owner` message through the core: A signs at the start;
/// the phone owner E through `safe.message_sign` with its `target`, after
/// the eight reads: its job asks E's address to sign the reference's
/// SafeMessage typed data; `phone.result` with the phone's answer adds it
/// to the session and answers `{ state }`; the signatures and the joined
/// one are the reference's.
#[test]
fn a_phone_owner_signs_a_safe_message_through_its_job() {
    let case = phone_message("S4-phone-owner");
    let mut h = world(S4, 3);
    let answer = h.message_started(S4, &case["request"]);
    let session = session_of(&answer);
    let hash = bytes32(&case["hash"]);
    assert_eq!(result(&answer)["state"]["hash"], case["hash"]);
    h.state = VaultState::new();
    h.context = shell();
    h.asked.clear();
    let reply = h.call(
        "safe.message_sign",
        json!({ "safe": S4, "session": session, "owner": PHONE_E, "target": TARGET }),
    );
    let job = job_of(&reply);
    assert_eq!(h.asked, SIGNING_READS);
    let typed = asked(&reply);
    assert_eq!(typed, case["phone"]["payload"]);
    assert_eq!(asked_hash(&typed), hash);
    assert_eq!(bytes32(&case["phone"]["hash"]), hash);
    // The session's other steps wait for the job.
    let complete = h.board("safe.message_complete", S4, &session, None);
    assert_eq!(refusal(&complete), "SAFE_BUSY");
    let answered = case["phone"]["answered"].as_str().unwrap().to_owned();
    let reply = h.phone_result(&job, TARGET, &answered);
    let state = &result(&reply)["state"];
    assert_eq!(state["collected"], 2, "{reply}");
    assert_eq!(state["complete"], true);
    assert_eq!(state["hash"], case["hash"]);
    assert_eq!(h.kept(S4), vector_signatures(&case));
    let done = h.board("safe.message_complete", S4, &session, None);
    assert_eq!(result(&done)["signature"], case["signature"]);
}

// --- What it refuses before the reads -----------------------------------

/// Before any read, with no job opened and nothing written: no `target`
/// for the phone owner; a `target` for a vault owner, a Ledger owner or the
/// sweep; an owner whose record is no vault account's, Ledger's or
/// phone's; `vault_meta` not moved; no place for another signature job
/// (`busy`). For a SafeMessage the same, and at its threshold
/// `SAFE_APPROVAL_NEEDED`.
#[test]
fn a_phone_owner_is_refused_before_any_read_with_no_job() {
    let (mut h, _, _) = proposed("two-of-three-phone-owner");
    let before = std::fs::read(h.path()).unwrap();
    let no_job = |h: &mut Harness, reply: &Value, what: &str| {
        assert!(reply["error"].is_object(), "{what}: {reply}");
        assert!(h.asked.is_empty(), "{what}: {:?}", h.asked);
        assert_eq!(h.phone.signature_jobs(), 0, "{what}");
        assert!(h.safes.waits.is_empty(), "{what}");
    };
    let reply = h.signs(S4, Some(PHONE_E), None);
    assert_eq!(reply["error"]["message"], TARGET_TEXT, "{reply}");
    no_job(&mut h, &reply, "no target");
    for (owner, what) in [(Some(LEDGER_D), "a Ledger owner"), (None, "the sweep")] {
        let reply = h.signs(S4, owner, Some(TARGET));
        assert_eq!(reply["error"]["code"], "invalid_argument", "{what}");
        assert_eq!(reply["error"]["message"], TARGET_TEXT, "{what}: {reply}");
        no_job(&mut h, &reply, what);
    }
    // A vault owner that signed is the state, as it is without one (the
    // owner checks come first); one that hasn't is refused.
    let reply = h.signs(S4, Some(0), Some(TARGET));
    assert_eq!(result(&reply)["collected"], 1, "{reply}");
    {
        let flow = super::propose::flow("two-of-three-vault-owners");
        let mut h = world(S3, 4);
        h.state = VaultState::new();
        h.flow_proposed(S3, &flow);
        h.asked.clear();
        let reply = h.signs(S3, Some(0), Some(TARGET));
        assert_eq!(reply["error"]["message"], TARGET_TEXT, "{reply}");
        no_job(&mut h, &reply, "a vault owner");
    }
    // A target that isn't a webContents id.
    let reply = h.call(
        "safe.sign_owner",
        json!({ "safe": S4, "owner": PHONE_E, "target": -1 }),
    );
    assert_eq!(reply["error"]["code"], "invalid_argument");
    no_job(&mut h, &reply, "a target of -1");
    // No place left for a signature job: 64 open.
    for _ in 0..MAX_SIGNATURE_JOBS {
        h.phone
            .open_safe(9, [9; 20], 1, [0; 32], "{}".to_owned(), CLOCKS.vault_ms)
            .unwrap();
    }
    let reply = h.phone_job(S4);
    assert_eq!(reply["error"]["code"], "busy", "{reply}");
    assert!(h.asked.is_empty());
    assert!(h.safes.waits.is_empty());
    assert_eq!(h.phone.signature_jobs(), MAX_SIGNATURE_JOBS);
    // Their 5 minutes over, a place is free again; `vault_meta` not moved
    // is `not_moved` first.
    h.clocks.vault_ms += JOB_TTL_MS;
    h.phone.safe_room(h.clocks.vault_ms).unwrap();
    assert_eq!(h.phone.signature_jobs(), 0);
    let records = h.approvals.account_records().cloned();
    h.approvals.set_records(None);
    let reply = h.phone_job(S4);
    assert_eq!(reply["error"]["code"], "not_moved", "{reply}");
    no_job(&mut h, &reply, "not moved");
    h.approvals.set_records(records);
    // E's record no phone's, a vault's or a Ledger's: `unsupported`.
    for record in h.meta["derivedWallets"].as_array_mut().unwrap() {
        if record["index"] == PHONE_E {
            record["type"] = json!("watch");
        }
    }
    h.records();
    let reply = h.phone_job(S4);
    assert_eq!(refusal(&reply), "unsupported", "{reply}");
    assert_eq!(reply["error"]["message"], OTHER_OWNER_TEXT);
    no_job(&mut h, &reply, "not a phone record");
    assert_eq!(std::fs::read(h.path()).unwrap(), before);
}

/// `phone.job`'s G20 check, as the phone owner's: a phone record whose
/// address isn't the Safe owner's is `invalid_argument`, and so is a
/// record that isn't a phone's; the record's own address is the owner.
#[test]
fn a_phone_owner_is_the_phone_record_s_address() {
    let h = world(S4, 2);
    let safe = resolve(h.approvals.account_records().unwrap(), S4).unwrap();
    let mut approvals = h.approvals;
    let pending = SafePending::new();
    let mut phone = crate::phone::Phone::new();
    let ctx = Ctx {
        approvals: &mut approvals,
        pending: &pending,
        clocks: CLOCKS,
        now: h.now,
        unlocked: false,
        state: &VaultState::new(),
        phone: &mut phone,
    };
    let unused = |_| Err(fc_ledger::Refusal::EmptyMessage);
    let named = super::super::owners::named;
    match named(&ctx, &safe, PHONE_E, &address(OE), Some(TARGET), unused) {
        Ok(Named::Phone(owner)) => {
            let PhoneOwner {
                account,
                address: at,
                target,
                signature,
            } = *owner;
            assert_eq!((account, at, target), (1_000_001, address(OE), TARGET));
            assert!(signature.is_none());
        }
        _ => panic!("a phone owner"),
    }
    let error = named(&ctx, &safe, PHONE_E, &address(OA), Some(TARGET), unused)
        .err()
        .unwrap();
    assert_eq!(error.code, ErrorCode::InvalidArgument);
    assert_eq!(
        error.message,
        "address: not the phone account's (vault-meta.json)"
    );
}

/// A SafeMessage at its threshold: `SAFE_APPROVAL_NEEDED` before any read,
/// and no job.
#[test]
fn a_complete_session_opens_no_phone_job() {
    let case = phone_message("S4-phone-owner");
    let mut h = world(S4, 3);
    let answer = h.message_started(S4, &case["request"]);
    let session = session_of(&answer);
    // The session completed by another signer meanwhile: B's key isn't an
    // owner, so a signature for D, the Ledger, is planted as the device's.
    let hash = bytes32(&case["hash"]);
    let d = signed_by(LEGAL, 0, &hash);
    let d: [u8; 65] = parse_bytes(&d, "").unwrap().try_into().unwrap();
    let setup = Flows::setup(S4);
    let open = h.safes.sessions.open.get_mut(&S4).unwrap();
    let kept =
        fc_safe::OwnerSignature::check(&hash, &d, &address(super::propose::OD), setup.owners())
            .unwrap();
    assert!(open.signatures.add(kept));
    h.context = shell();
    h.asked.clear();
    let reply = h.call(
        "safe.message_sign",
        json!({ "safe": S4, "session": session, "owner": PHONE_E, "target": TARGET }),
    );
    assert_eq!(refusal(&reply), "SAFE_APPROVAL_NEEDED", "{reply}");
    assert!(h.asked.is_empty());
    assert_eq!(h.phone.signature_jobs(), 0);
    // And without `target`, the same order: the threshold first.
    let reply = h.call(
        "safe.message_sign",
        json!({ "safe": S4, "session": session, "owner": PHONE_E }),
    );
    assert_eq!(refusal(&reply), "SAFE_APPROVAL_NEEDED", "{reply}");
}

// --- What it refuses after the reads -------------------------------------

/// After the reads, no job: a changed setup (`safe_changed`), an unverified
/// read (`safe_unverified`), no code (`not_deployed`), the Safe's nonce
/// past the SafeTx's (the superseded refusal) or below it
/// (`nonce_behind`); the Safe free again, the file unchanged.
#[test]
fn a_phone_owner_s_reads_refused_open_no_job() {
    type Change = dyn Fn(Chain) -> Chain;
    let cases: Vec<(&str, Box<Change>)> = vec![
        (
            "changed",
            Box::new(|chain: Chain| chain.with("owners", owner_list(&[address(OA), address(OE)]))),
        ),
        (
            "unverified",
            Box::new(|chain: Chain| chain.served("nonce", Serve::Unverified)),
        ),
        (
            "not_deployed",
            Box::new(|chain: Chain| chain.with("code", json!("0x"))),
        ),
        (
            "superseded",
            Box::new(|chain: Chain| chain.with("nonce", hex_words(&[uint(3)]))),
        ),
        (
            "nonce_behind",
            Box::new(|chain: Chain| chain.with("nonce", hex_words(&[uint(1)]))),
        ),
    ];
    for (name, change) in cases {
        let (mut h, _, _) = proposed("two-of-three-phone-owner");
        h.chain = change(h.chain.clone());
        let before = std::fs::read(h.path()).unwrap();
        let reply = h.phone_job(S4);
        match name {
            "superseded" => assert_eq!(
                reply["error"]["message"],
                "This transaction can no longer be signed \u{2014} discard it",
                "{reply}"
            ),
            name => assert_eq!(refusal(&reply), name, "{reply}"),
        }
        // No code ends the reads there.
        match name {
            "not_deployed" => assert_eq!(h.asked, ["code"], "{name}"),
            name => assert_eq!(h.asked, SIGNING_READS, "{name}"),
        }
        assert_eq!(h.phone.signature_jobs(), 0, "{name}");
        assert!(!h.held(S4), "{name}");
        assert_eq!(std::fs::read(h.path()).unwrap(), before, "{name}");
    }
}

// --- The hold ---------------------------------------------------------------

/// While the job is open the Safe is held: the sweep, another owner, the
/// phone owner again, a discard and an execution are `SAFE_BUSY`, and a
/// proposal `SAFE_PENDING_EXISTS`; the steps' own bound doesn't end it. A
/// signature (above), an error from the phone, main's end of the job (its
/// Cancel or its timeout, under `shell`) and the job's 5 minutes on the
/// vault's clock each end it, with nothing written but the signature: held
/// at 4:59.999, free at 5:00, and the answer then `expired`.
#[test]
fn the_job_holds_the_safe_until_it_settles() {
    let (mut h, _, _) = proposed("two-of-three-phone-owner");
    let before = std::fs::read(h.path()).unwrap();
    let job = job_of(&h.phone_job(S4));
    for (method, params) in [
        ("safe.sign_owner", json!({ "safe": S4 })),
        ("safe.sign_owner", json!({ "safe": S4, "owner": LEDGER_D })),
        (
            "safe.sign_owner",
            json!({ "safe": S4, "owner": PHONE_E, "target": TARGET }),
        ),
        ("safe.discard", json!({ "safe": S4 })),
        ("safe.execute", json!({ "safe": S4 })),
    ] {
        let reply = h.call(method, params.clone());
        assert_eq!(refusal(&reply), "SAFE_BUSY", "{method} {params}");
    }
    let answer = result(&h.prepare(S4, super::propose::call())).clone();
    let token = h.token(S4, &h.payload(S4, &answer));
    let reply = h.propose(S4, &answer, &token, json!(null));
    assert_eq!(refusal(&reply), "SAFE_PENDING_EXISTS");
    assert!(h.safes.tick(h.now + Duration::from_secs(3600)).is_empty());
    assert_eq!(h.phone.signature_jobs(), 1);
    // The phone refuses: `failed`, its code; the Safe free.
    let reply = h.phone_error(&job, TARGET, json!({ "rpc_code": 4001, "message": "no" }));
    assert_eq!(
        result(&reply),
        &json!({ "outcome": "failed", "code": "REMOTE_USER_REJECTED" })
    );
    assert!(!h.held(S4));
    // Main ends the job as its own: its Cancel on the QR panel.
    let job = job_of(&h.phone_job(S4));
    assert!(h.held(S4));
    let reply = h.phone_error(&job, TARGET, json!({ "code": "REMOTE_USER_CANCELLED" }));
    assert_eq!(
        result(&reply),
        &json!({ "outcome": "failed", "code": "REMOTE_USER_CANCELLED" })
    );
    assert!(!h.held(S4));
    // Its 5 minutes, on the vault's clock.
    let opened = h.clocks.vault_ms;
    let job = job_of(&h.phone_job(S4));
    h.clocks.vault_ms = opened + JOB_TTL_MS - 1;
    assert!(h.held(S4), "held at 4:59.999");
    h.clocks.vault_ms = opened + JOB_TTL_MS;
    assert!(!h.held(S4), "free at 5:00");
    let late = h.phone_result(&job, TARGET, &phone_signs(&[0; 32]));
    assert_eq!(late["error"]["data"]["reason"], "expired", "{late}");
    assert_eq!(std::fs::read(h.path()).unwrap(), before);
    assert_eq!(h.phone.signature_jobs(), 0);
}

// --- What `phone.result` refuses --------------------------------------------

/// A signature that isn't the phone owner's over the job's SafeTx is
/// refused, nothing kept, and the job ends with the hold: another key
/// (another owner's, a stranger's), another SafeTx (another entry's, the
/// same on another chain, the same for another Safe), a high `s`, a `v` of
/// 29, a byte short or long, none at all, and one that recovers nothing.
/// Another sender's answer leaves the job and the hold open; a replayed
/// one, once the job settled, is `settled`.
#[test]
fn phone_result_keeps_nothing_it_refuses() {
    let (mut h, flow, hash) = proposed("two-of-three-phone-owner");
    let before = std::fs::read(h.path()).unwrap();
    let tx = fc_safe::SafeTx::from_fields(&step_of(&flow, "start", None)["pending"]["safeTxData"])
        .unwrap();
    let other_entry = fc_safe::SafeTx::new(*tx.to(), U256::from_u64(1), Vec::new(), 2)
        .unwrap()
        .hash(&Flows::address(S4))
        .unwrap();
    let typed = tx.typed_data(&Flows::address(S4));
    let mut types = typed["types"].clone();
    types.as_object_mut().unwrap().remove("EIP712Domain");
    let mut on_chain_1 = typed["domain"].clone();
    on_chain_1["chainId"] = json!(1);
    let other_chain = fc_evm::typed_data_hash(&on_chain_1, &types, &typed["message"]).unwrap();
    let other_safe = tx.hash(&Flows::address(S3)).unwrap();
    for other in [other_entry, other_chain, other_safe] {
        assert_ne!(other, hash);
    }
    let honest = phone_signs(&hash);
    let mut no_recovery = parse_bytes(&honest, "").unwrap();
    no_recovery[..32].fill(0);
    let cases: Vec<(&str, String, &str)> = vec![
        (
            "another owner's key",
            signed_by(ABANDON, 0, &hash),
            "wrong_account",
        ),
        (
            "a stranger's key",
            signed_by(ABANDON, 7, &hash),
            "wrong_account",
        ),
        ("another entry", phone_signs(&other_entry), "wrong_account"),
        ("another chain", phone_signs(&other_chain), "wrong_account"),
        ("another Safe", phone_signs(&other_safe), "wrong_account"),
        ("a high s", high_s(&honest), "bad_response"),
        (
            "a v of 29",
            format!("{}1d", &honest[..honest.len() - 2]),
            "bad_response",
        ),
        (
            "a byte short",
            honest[..honest.len() - 2].to_owned(),
            "bad_response",
        ),
        ("a byte long", format!("{honest}00"), "bad_response"),
        ("nothing", "0x".to_owned(), "bad_response"),
        ("no recovery", to_hex(&no_recovery), "bad_response"),
    ];
    for (what, answer, reason) in cases {
        let job = job_of(&h.phone_job(S4));
        let reply = h.phone_result(&job, TARGET, &answer);
        assert_eq!(reply["error"]["code"], "not_authorized", "{what}: {reply}");
        assert_eq!(reply["error"]["data"]["reason"], reason, "{what}: {reply}");
        assert_eq!(std::fs::read(h.path()).unwrap(), before, "{what}");
        assert!(!h.held(S4), "{what}");
        let again = h.phone_result(&job, TARGET, &honest);
        assert_eq!(again["error"]["data"]["reason"], "settled", "{what}");
    }
    // Another window: refused, the job and the hold left for the target's.
    let job = job_of(&h.phone_job(S4));
    let reply = h.phone_result(&job, TARGET + 1, &honest);
    assert_eq!(reply["error"]["data"]["reason"], "wrong_sender", "{reply}");
    let reply = h.phone_sent(&job, TARGET + 1);
    assert_eq!(reply["error"]["data"]["reason"], "wrong_sender", "{reply}");
    assert!(h.held(S4));
    assert_eq!(std::fs::read(h.path()).unwrap(), before);
    let reply = h.phone_result(&job, TARGET, &honest);
    assert_eq!(result(&reply)["state"]["collected"], 2, "{reply}");
    let after = std::fs::read(h.path()).unwrap();
    // Replayed: settled, nothing more kept.
    let reply = h.phone_result(&job, TARGET, &honest);
    assert_eq!(reply["error"]["data"]["reason"], "settled", "{reply}");
    assert_eq!(std::fs::read(h.path()).unwrap(), after);
}

/// The entry is checked again at the answer, in its turn: its mark lost
/// (the same SafeTx written without it) is `not_proposed`; the entry
/// discarded (main's clear) or marked superseded is `SAFE_DISCARDED` with
/// the reference's text; the Safe's record removed is `SAFE_DISCARDED`; an
/// owner that signed meanwhile is the state with nothing appended. Nothing
/// is kept, and the hold ends.
#[test]
fn the_entry_is_checked_again_at_the_answer() {
    let honest = phone_signs;
    // The mark lost.
    let (mut h, _, hash) = proposed("two-of-three-phone-owner");
    let job = job_of(&h.phone_job(S4));
    let mut entry = h.entry_at(S4).unwrap();
    entry.as_object_mut().unwrap().shift_remove(entry::PROPOSAL);
    h.pending
        .set_where(S4, fc_json::parse(&entry.to_string()).unwrap(), |_| true)
        .unwrap();
    let before = std::fs::read(h.path()).unwrap();
    let reply = h.phone_result(&job, TARGET, &honest(&hash));
    assert_eq!(refusal(&reply), "not_proposed", "{reply}");
    assert_eq!(reply["error"]["message"], NOT_PROPOSED_TEXT);
    assert_eq!(std::fs::read(h.path()).unwrap(), before);
    assert!(!h.held(S4));
    // Discarded by main's own clear.
    let (mut h, _, hash) = proposed("two-of-three-phone-owner");
    let job = job_of(&h.phone_job(S4));
    h.pending.clear(S4).unwrap();
    let reply = h.phone_result(&job, TARGET, &honest(&hash));
    assert_eq!(refusal(&reply), "SAFE_DISCARDED", "{reply}");
    assert_eq!(reply["error"]["message"], DISCARDED_WHILE_TEXT);
    assert!(h.entry_at(S4).is_none());
    // Marked superseded.
    let (mut h, _, hash) = proposed("two-of-three-phone-owner");
    let job = job_of(&h.phone_job(S4));
    let mut marked = h.entry_at(S4).unwrap();
    marked["superseded"] = json!(true);
    h.pending
        .set_where(S4, fc_json::parse(&marked.to_string()).unwrap(), |_| true)
        .unwrap();
    let before = std::fs::read(h.path()).unwrap();
    let reply = h.phone_result(&job, TARGET, &honest(&hash));
    assert_eq!(refusal(&reply), "SAFE_DISCARDED", "{reply}");
    assert_eq!(reply["error"]["message"], DISCARDED_WHILE_TEXT);
    assert_eq!(std::fs::read(h.path()).unwrap(), before);
    // The Safe's record removed: its hold goes with it.
    let (mut h, _, hash) = proposed("two-of-three-phone-owner");
    let job = job_of(&h.phone_job(S4));
    let before = std::fs::read(h.path()).unwrap();
    h.meta["derivedWallets"]
        .as_array_mut()
        .unwrap()
        .retain(|record| record["index"] != S4);
    h.records();
    assert!(h.safes.waits.is_empty());
    let reply = h.phone_result(&job, TARGET, &honest(&hash));
    assert_eq!(refusal(&reply), "SAFE_DISCARDED", "{reply}");
    assert_eq!(std::fs::read(h.path()).unwrap(), before);
    // E signed meanwhile (planted): the state, nothing appended.
    let (mut h, flow, hash) = proposed("two-of-three-phone-owner");
    let job = job_of(&h.phone_job(S4));
    let sign = step_of(&flow, "sign", Some("E"));
    let mut planted = h.entry_at(S4).unwrap();
    planted["signatures"] = sign["pending"]["signatures"].clone();
    h.pending
        .set_where(S4, fc_json::parse(&planted.to_string()).unwrap(), |_| true)
        .unwrap();
    let before = std::fs::read(h.path()).unwrap();
    let reply = h.phone_result(&job, TARGET, &honest(&hash));
    assert_eq!(result(&reply)["state"]["collected"], 2, "{reply}");
    assert_eq!(std::fs::read(h.path()).unwrap(), before);
}

/// Past the store's 1 MiB bound the phone's signature isn't written:
/// `store_full`, the store unchanged, the hold ended; at exactly 1 MiB it
/// is.
#[test]
fn a_phone_owner_s_signature_past_the_bound_is_store_full() {
    const MIB: usize = 1024 * 1024;
    // Another index's entry of `pad` bytes beside the flow's, then the
    // phone's answer.
    let run = |pad: usize| {
        let (mut h, _, hash) = proposed("two-of-three-phone-owner");
        let job = job_of(&h.phone_job(S4));
        let filler = json!({ "pad": "x".repeat(pad) });
        h.pending
            .set_where(S3, fc_json::parse(&filler.to_string()).unwrap(), |_| true)
            .unwrap();
        let before = std::fs::read(h.path()).unwrap();
        let reply = h.phone_result(&job, TARGET, &phone_signs(&hash));
        (reply, before, h)
    };
    let (reply, _, h) = run(0);
    assert_eq!(result(&reply)["state"]["collected"], 2, "{reply}");
    let pad = MIB - std::fs::read(h.path()).unwrap().len();
    let (reply, _, h) = run(pad);
    assert_eq!(result(&reply)["state"]["collected"], 2, "{reply}");
    assert_eq!(std::fs::read(h.path()).unwrap().len(), MIB);
    let (reply, before, mut h) = run(pad + 1);
    assert_eq!(refusal(&reply), "store_full", "{reply}");
    assert_eq!(std::fs::read(h.path()).unwrap(), before);
    assert!(!h.held(S4));
}

// --- A SafeMessage's job --------------------------------------------------

/// The session cancelled while its phone owner's job is open: the cancel
/// settles the job (the hold ends, the session drops, `{}`), so a later
/// `phone.sent` is refused (`discarded`) and the phone's answer is
/// `SAFE_DISCARDED`, nothing kept anywhere.
#[test]
fn a_cancel_during_the_job_settles_it() {
    let case = phone_message("S4-phone-owner");
    let mut h = world(S4, 3);
    let answer = h.message_started(S4, &case["request"]);
    let session = session_of(&answer);
    h.context = shell();
    let reply = h.call(
        "safe.message_sign",
        json!({ "safe": S4, "session": session, "owner": PHONE_E, "target": TARGET }),
    );
    let job = job_of(&reply);
    assert!(h.held(S4));
    let reply = h.board("safe.message_cancel", S4, &session, None);
    assert_eq!(result(&reply), &json!({}), "{reply}");
    assert!(!h.safes.sessions.open.contains_key(&S4));
    assert!(!h.held(S4));
    let reply = h.phone_sent(&job, TARGET);
    assert_eq!(reply["error"]["data"]["reason"], "discarded", "{reply}");
    let answered = case["phone"]["answered"].as_str().unwrap().to_owned();
    let reply = h.phone_result(&job, TARGET, &answered);
    assert_eq!(refusal(&reply), "SAFE_DISCARDED", "{reply}");
    assert_eq!(reply["error"]["message"], DISCARDED_WHILE_TEXT);
    assert_eq!(h.phone.signature_jobs(), 0);
    // A cancel of a session whose Safe a SafeTx's phone job holds ends the
    // session but leaves that job and its hold.
    let mut h = world(S4, 2);
    let flow = phone_flow("two-of-three-phone-owner");
    h.phone_flow_proposed(&flow);
    h.state = super::propose::unlocked();
    let answer = h.message_started(S4, &case["request"]);
    let session = session_of(&answer);
    h.context = shell();
    let job = job_of(&h.phone_job(S4));
    let reply = h.board("safe.message_cancel", S4, &session, None);
    assert_eq!(refusal(&reply), "SAFE_BUSY", "{reply}");
    assert!(h.held(S4));
    assert_eq!(result(&h.phone_sent(&job, TARGET)), &json!({}));
}

/// A session ended or replaced while the phone signs: `SAFE_DISCARDED`;
/// and one completed meanwhile, `SAFE_APPROVAL_NEEDED`; nothing kept.
#[test]
fn the_session_is_checked_again_at_the_answer() {
    let case = phone_message("S4-phone-owner");
    let hash = bytes32(&case["hash"]);
    let answered = case["phone"]["answered"].as_str().unwrap().to_owned();
    let start = |h: &mut Harness| {
        let answer = h.message_started(S4, &case["request"]);
        let session = session_of(&answer);
        h.context = shell();
        let reply = h.call(
            "safe.message_sign",
            json!({ "safe": S4, "session": session, "owner": PHONE_E, "target": TARGET }),
        );
        (session, job_of(&reply))
    };
    // Ended (a cancel while the job's write held it would end it; here it
    // is ended directly).
    let mut h = world(S4, 3);
    let (_, job) = start(&mut h);
    h.safes.sessions.open.get_mut(&S4).unwrap().ended = true;
    let reply = h.phone_result(&job, TARGET, &answered);
    assert_eq!(refusal(&reply), "SAFE_DISCARDED", "{reply}");
    assert_eq!(h.kept(S4).len(), 1, "A's alone");
    // Completed meanwhile by D's signature.
    let mut h = world(S4, 3);
    let (_, job) = start(&mut h);
    let d: [u8; 65] = parse_bytes(&signed_by(LEGAL, 0, &hash), "")
        .unwrap()
        .try_into()
        .unwrap();
    let setup = Flows::setup(S4);
    let kept =
        fc_safe::OwnerSignature::check(&hash, &d, &address(super::propose::OD), setup.owners())
            .unwrap();
    assert!(
        h.safes
            .sessions
            .open
            .get_mut(&S4)
            .unwrap()
            .signatures
            .add(kept)
    );
    let reply = h.phone_result(&job, TARGET, &answered);
    assert_eq!(refusal(&reply), "SAFE_APPROVAL_NEEDED", "{reply}");
    assert_eq!(h.kept(S4).len(), 2, "A's and D's");
}
