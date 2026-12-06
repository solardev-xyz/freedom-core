//! Safe approvals (design 0012, "A page's Safe and Swarm signatures"): what
//! a spent `safe-send` or `safe-message` token gives the signatures it
//! stands for, the vault owners' and the executor's.
//!
//! - **Recorded** at the token's spend ([`SafeApprovals::record`]), with
//!   the token's facts and whose it is: a page kind's for that page
//!   (`PageContext`'s origin, frame and navigation), used only under
//!   `page`; a wallet `safe-send`'s, used only under `shell`.
//! - **An id** of 16 random bytes, sent as 32 lowercase hex digits: a bearer
//!   secret like a token, never in `Debug` output, wiped when it ends, and
//!   compared in constant time against every open approval.
//! - **The owners** sign through `sign.typed_data` ([`SafeApprovals::check_owner`]).
//!   The first signs the SafeTx the token approved (its Safe, chain, `to`,
//!   `value` and `data`, under the request's nonce); its signature fixes
//!   that hash ([`SafeApprovals::owner_signed`]), and every later owner
//!   signs only it. Every owner of a Safe message signs the SafeMessage of
//!   the Safe and chain the token approved, over the digest computed at the
//!   spend: a domain with another `chainId` or `verifyingContract` is
//!   refused, at the first signature and every later one.
//! - **The executor** signs `execTransaction` to the Safe, with `value` 0
//!   and the approved SafeTx, field for field, while the fee check allows it
//!   ([`SafeApprovals::check_executor`]); its signature ends the approval.
//! - **Ended** by [`SafeApprovals::end`], by a newer `safe-send` approval
//!   for the same Safe, and by the executor's signature: under the
//!   approval, or under an `executor-send` token when the fee check stopped
//!   it ([`SafeApprovals::executing`]). At most [`MAX_SAFE_APPROVALS`] are
//!   open, the oldest dropped.
//! - **What is a Safe's** to sign, under any caller (APR-4):
//!   [`is_safe_typed_data`], typed data that declares a `SafeTx` or a
//!   `SafeMessage`, and [`is_safe_call`], a transaction calling
//!   `execTransaction`, `approveHash` or a module's `execTransactionFromModule`
//!   (APR-4d). Each needs a token that binds it; a Safe approval covers only
//!   the typed data and `execTransaction` it approved. And [`is_hash_sized`],
//!   a 32-byte message, which an owner's eth_sign signature approves: main
//!   signs none under `shell` (APR-4d).
//!
//! The SafeTx is the one protocol-kit's `createTransaction` makes for one
//! call, as the reference builds it (`safe-executor.js`): operation 0
//! (`CALL`), no refund (`safeTxGas`, `baseGas` and `gasPrice` 0, both
//! addresses zero). The SafeMessage is `safe-messages.js`'s: the Safe's
//! domain (`chainId`, `verifyingContract`) and `{ message: digest }`. Both
//! hashes and `execTransaction`'s calldata are fc-safe's, on the approved
//! chain (design 0016, SAFE-2's D5).

use std::fmt;

use fc_evm::{
    Transaction, TypedDataView, U256, ViewRequest, eip191_digest, keccak256, parse_address,
    parse_bytes, parse_json, parse_unsigned, typed_data_hash_named, typed_data_view,
};
use fc_safe::{EXEC_TRANSACTION_SELECTOR, exec_call, safe_message_hash, safe_tx_hash};
use rand_core::TryCryptoRng;
use serde_json::{Map, Value};
use zeroize::Zeroizing;

use crate::bind::{self, MAX_CHAIN_ID};
use crate::error::Error;
use crate::fee::{Evidence, Fees, judge_fees, reference_fee};

/// How many Safe approvals are open at once; the oldest is dropped.
pub const MAX_SAFE_APPROVALS: usize = 64;

/// The EIP-712 types a Safe's owners sign: a SafeTx, a transaction's
/// confirmation (`checkSignatures`), and a SafeMessage, EIP-1271's
/// (`CompatibilityFallbackHandler`).
pub const SAFE_TYPES: [&str; 2] = ["SafeTx", "SafeMessage"];

/// Whether typed data (`{ domain, types, message }`) is a Safe's: its
/// `types` declare a `SafeTx` or a `SafeMessage`. A Safe checks a
/// signature over the hash of its own primary type, whose type hash
/// starts with that name, so a signature over typed data that declares
/// neither is never a Safe's. One that declares either, primary or not, is
/// treated as a Safe's: wider than the primary type, so that it needs no
/// inference of its own.
pub fn is_safe_typed_data(typed_data: &Value) -> bool {
    typed_data
        .get("types")
        .and_then(Value::as_object)
        .is_some_and(|types| SAFE_TYPES.iter().any(|name| types.contains_key(*name)))
}

/// The functions by which a Safe 1.4.1 acts for its owners or a module
/// (design 0012, "Other ways to authorize a Safe action"): its execution
/// with the owners' signatures (APR-4b), an owner's approval of a hash
/// (`v` 1), and a module's call, which needs no signature (APR-4d).
const SAFE_FUNCTIONS: [&str; 4] = [
    "execTransaction(address,uint256,bytes,uint8,uint256,uint256,uint256,address,address,bytes)",
    "approveHash(bytes32)",
    "execTransactionFromModule(address,uint256,bytes,uint8)",
    "execTransactionFromModuleReturnData(address,uint256,bytes,uint8)",
];

/// Whether a transaction's `data` is a Safe's call (APR-4b, APR-4d): it
/// starts with the selector of one of [`SAFE_FUNCTIONS`], whatever contract
/// it goes to, as another contract's function with the same selector is
/// treated the same way. Only the start of `data` is read: a call wrapped
/// in another contract reaches the Safe as that contract's, with no
/// owner's weight (0012, "A call wrapped around `execTransaction`").
pub fn is_safe_call(data: &[u8]) -> bool {
    SAFE_FUNCTIONS.iter().any(|function| {
        let hash = keccak256(function.as_bytes());
        data.starts_with(&hash[..4])
    })
}

/// Whether a message is exactly 32 bytes, as `sign.message` parses it: the
/// form a Safe's owner signs with eth_sign (`v` above 30), over a SafeTx's
/// or a SafeMessage's hash (APR-4d). Main signs none under `shell`.
pub fn is_hash_sized(message: &[u8]) -> bool {
    message.len() == 32
}

/// A Safe approval's id.
pub struct SafeId(Zeroizing<[u8; 16]>);

impl SafeId {
    /// The id's text, for the reply that carries it to its caller.
    pub fn to_text(&self) -> Zeroizing<String> {
        text_16(&self.0)
    }
}

/// 16 bytes as 32 lowercase hex digits, in a buffer wiped when dropped.
pub(crate) fn text_16(bytes: &[u8; 16]) -> Zeroizing<String> {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut text = Zeroizing::new(String::with_capacity(32));
    for byte in bytes {
        text.push(char::from(HEX[usize::from(byte >> 4)]));
        text.push(char::from(HEX[usize::from(byte & 0xf)]));
    }
    text
}

impl fmt::Debug for SafeId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SafeId(..)")
    }
}

/// 32 lowercase hex digits, exactly, into `out`; whether `text` is such.
pub(crate) fn lower_hex_16(text: &str, out: &mut [u8; 16]) -> bool {
    let bytes = text.as_bytes();
    if bytes.len() != 32 || !bytes.iter().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
        return false;
    }
    let digit = |b: u8| if b <= b'9' { b - b'0' } else { b - b'a' + 10 };
    let (pairs, _) = bytes.as_chunks::<2>();
    for (byte, [high, low]) in out.iter_mut().zip(pairs) {
        *byte = (digit(*high) << 4) | digit(*low);
    }
    true
}

pub(crate) fn constant_time_eq(a: &[u8; 16], b: &[u8; 16]) -> bool {
    let diff = a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y));
    std::hint::black_box(diff) == 0
}

/// Whose approval it is, and who may present it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Holder {
    /// A page kind's (a site's `safe-send`, a `safe-message`): presented
    /// only under `page`, with this origin, frame and navigation.
    Page {
        origin: String,
        frame: u64,
        navigation: u64,
    },
    /// A wallet `safe-send`'s: presented only under `shell`.
    Wallet,
}

/// What the token approved.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Approved {
    /// A `safe-send`'s SafeTx: the Safe, its chain and the call.
    Send {
        safe: [u8; 20],
        chain_id: u64,
        to: [u8; 20],
        value: U256,
        data: Vec<u8>,
    },
    /// A `safe-message`'s Safe, its chain, and the digest: EIP-191's for a
    /// message, the EIP-712 hash for typed data, as a verifier computes it.
    Message {
        safe: [u8; 20],
        chain_id: u64,
        digest: [u8; 32],
    },
}

fn invalid(message: impl Into<String>) -> Error {
    Error::Invalid(message.into())
}

impl Approved {
    /// A `safe-send`'s payload (`{ safe, chain_id, tx: { to, value, data } }`),
    /// as its token bound it.
    pub fn send(payload: &Value) -> Result<Approved, Error> {
        let fields = bind::object(payload, "payload", &["safe", "chain_id", "tx"], &[])?;
        let tx = bind::object(&fields["tx"], "tx", &["to", "value", "data"], &[])?;
        let (safe, chain_id) = safe_and_chain(fields)?;
        Ok(Approved::Send {
            safe,
            chain_id,
            to: address(&tx["to"], "to")?,
            value: bind::quantity(&tx["value"], "value")?,
            data: bind::bytes(&tx["data"], "data")?,
        })
    }

    /// A `safe-message`'s payload (`{ safe, chain_id, method, params }`:
    /// the Safe's address and chain, which main reads from the Safe's
    /// record as the reference does before any owner signs, and the dApp's
    /// request), as its token bound it: the Safe, its chain, and the digest
    /// its SafeMessage carries, as the reference's `requestDigest` computes
    /// it (`safe-messages.js`):
    /// - `personal_sign`: EIP-191 over `params[0]`, `0x` hex as its bytes
    ///   (`normalizeMessage`), any other text as its UTF-8;
    /// - `eth_signTypedData_v4`: the EIP-712 hash of `params[1]`, an object
    ///   or its JSON text, with `domain` as `{}` when it is falsy and
    ///   `types` without `EIP712Domain` (`toCoreTypedData`), of its named
    ///   `primaryType` when it names one (design 0002, deviation
    ///   `named-primary`; the reference's ethers infers the root).
    pub fn message(payload: &Value) -> Result<Approved, Error> {
        let fields = bind::object(
            payload,
            "payload",
            &["safe", "chain_id", "method", "params"],
            &[],
        )?;
        let (safe, chain_id) = safe_and_chain(fields)?;
        let params = fields["params"]
            .as_array()
            .ok_or_else(|| invalid("Signature request is required"))?;
        let digest = match fields["method"].as_str() {
            Some("personal_sign") => {
                let message = params
                    .first()
                    .and_then(Value::as_str)
                    .ok_or_else(|| invalid("Message is required"))?;
                eip191_digest(&message_bytes(message)?)
            }
            Some("eth_signTypedData_v4") => typed_digest(params.get(1))?,
            _ => return Err(invalid("Unsupported signing method for Safe accounts")),
        };
        Ok(Approved::Message {
            safe,
            chain_id,
            digest,
        })
    }

    /// The Safe it approved for, whichever kind.
    fn safe(&self) -> &[u8; 20] {
        match self {
            Approved::Send { safe, .. } | Approved::Message { safe, .. } => safe,
        }
    }

    /// A `safe-send`'s Safe: a Safe has one pending SafeTx.
    fn sent_safe(&self) -> Option<&[u8; 20]> {
        match self {
            Approved::Send { safe, .. } => Some(safe),
            Approved::Message { .. } => None,
        }
    }
}

/// What a Safe message signs, as a standing rule judges it (design 0012,
/// "The rules": a Safe message goes as a message or typed data, for the
/// Safe's grant).
#[derive(Debug, Clone)]
pub enum SafeSigned {
    /// `personal_sign`: the bytes, as `normalizeMessage` reads them.
    Message(Vec<u8>),
    /// `eth_signTypedData_v4`: the core's view of the typed data, which
    /// says whether it warns.
    TypedData(TypedDataView),
}

/// A `safe-message`'s payload (`{ safe, chain_id, method, params }`) as a
/// standing rule reads it: the message's bytes, or the view of its typed
/// data (`domain` as `{}` when falsy, `types` without `EIP712Domain`, the
/// request's `primaryType`) on the Safe's chain, the one the page asked on.
pub fn standing_signed(payload: &Value, max_view_len: usize) -> Result<SafeSigned, Error> {
    let fields = bind::object(
        payload,
        "payload",
        &["safe", "chain_id", "method", "params"],
        &[],
    )?;
    let (_, chain_id) = safe_and_chain(fields)?;
    let params = fields["params"]
        .as_array()
        .ok_or_else(|| invalid("Signature request is required"))?;
    match fields["method"].as_str() {
        Some("personal_sign") => {
            let message = params
                .first()
                .and_then(Value::as_str)
                .ok_or_else(|| invalid("Message is required"))?;
            Ok(SafeSigned::Message(message_bytes(message)?))
        }
        Some("eth_signTypedData_v4") => {
            let parsed;
            let typed = match params.get(1) {
                Some(Value::String(text)) => {
                    parsed = parse_json(text).map_err(|_| invalid("Typed data is not JSON"))?;
                    &parsed
                }
                Some(value) => value,
                None => return Err(invalid("Typed data is required")),
            };
            let typed = typed
                .as_object()
                .ok_or_else(|| invalid("Typed data is required"))?;
            let empty = Value::Object(Map::new());
            let domain = if falsy(typed.get("domain")) {
                &empty
            } else {
                &typed["domain"]
            };
            let mut types = typed
                .get("types")
                .and_then(Value::as_object)
                .cloned()
                .ok_or_else(|| invalid("types: expected an object"))?;
            types.shift_remove("EIP712Domain");
            let message = typed
                .get("message")
                .ok_or_else(|| invalid("missing field message"))?;
            let view = typed_data_view(
                domain,
                &Value::Object(types),
                message,
                &ViewRequest {
                    primary_type: typed.get("primaryType"),
                    chain_id: Some(U256::from_u64(chain_id)),
                    max_len: max_view_len,
                },
            )
            .map_err(|e| invalid(e.to_string()))?;
            Ok(SafeSigned::TypedData(view))
        }
        _ => Err(invalid("Unsupported signing method for Safe accounts")),
    }
}

/// The payload's Safe and its chain, as the binding reads them.
fn safe_and_chain(fields: &Map<String, Value>) -> Result<([u8; 20], u64), Error> {
    let chain_id = bind::quantity(&fields["chain_id"], "chain_id")?
        .to_u64()
        .filter(|n| (1..=MAX_CHAIN_ID).contains(n))
        .ok_or_else(|| invalid("Invalid chainId"))?;
    Ok((address(&fields["safe"], "safe")?, chain_id))
}

fn address(value: &Value, field: &str) -> Result<[u8; 20], Error> {
    let text = value
        .as_str()
        .ok_or_else(|| invalid(format!("Invalid {field}")))?;
    parse_address(text).map_err(|_| invalid(format!("Invalid {field}")))
}

/// `normalizeMessage`: `0x` and pairs of hex digits as bytes, any other
/// text as its UTF-8.
fn message_bytes(message: &str) -> Result<Vec<u8>, Error> {
    match message.strip_prefix("0x") {
        Some(digits) => {
            if !digits.len().is_multiple_of(2) || !digits.bytes().all(|b| b.is_ascii_hexdigit()) {
                return Err(invalid("Invalid hex message"));
            }
            parse_bytes(message, "message").map_err(|_| invalid("Invalid hex message"))
        }
        None => Ok(message.as_bytes().to_vec()),
    }
}

/// JavaScript's falsiness, for a JSON value.
fn falsy(value: Option<&Value>) -> bool {
    match value {
        None | Some(Value::Null) => true,
        Some(Value::Bool(b)) => !b,
        Some(Value::Number(n)) => n.as_f64().is_some_and(|n| n == 0.0),
        Some(Value::String(s)) => s.is_empty(),
        Some(_) => false,
    }
}

fn typed_digest(typed: Option<&Value>) -> Result<[u8; 32], Error> {
    let parsed;
    let typed = match typed {
        Some(Value::String(text)) => {
            parsed = parse_json(text).map_err(|_| invalid("Typed data is not JSON"))?;
            &parsed
        }
        Some(value) => value,
        None => return Err(invalid("Typed data is required")),
    };
    let typed = typed
        .as_object()
        .ok_or_else(|| invalid("Typed data is required"))?;
    let empty = Value::Object(Map::new());
    let domain = if falsy(typed.get("domain")) {
        &empty
    } else {
        &typed["domain"]
    };
    let mut types = typed
        .get("types")
        .and_then(Value::as_object)
        .cloned()
        .ok_or_else(|| invalid("types: expected an object"))?;
    types.shift_remove("EIP712Domain");
    let message = typed
        .get("message")
        .ok_or_else(|| invalid("missing field message"))?;
    // The request's `primaryType`, as the view of the same request reads it
    // (`standing_signed`): the type the digest is of (fc-evm, deviation
    // `named-primary`).
    typed_data_hash_named(
        domain,
        &Value::Object(types),
        message,
        typed.get("primaryType"),
    )
    .map_err(|e| invalid(e.to_string()))
}

/// Why a Safe approval doesn't cover a signature.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum SafeRefusal {
    /// Never recorded, ended, or dropped (`unknown_token`).
    #[error("unknown or ended Safe approval")]
    Unknown,
    /// Presented by another caller or page, or for another request
    /// (`mismatch`).
    #[error("request differs from what was approved")]
    Mismatch,
    /// The executor's fee isn't one the check approves on its own
    /// (`fee_check`): the user confirms it with an `executor-send` token.
    #[error("the fee needs the user's confirmation")]
    FeeCheck,
}

/// An owner's signature the approval covers: [`SafeApprovals::owner_signed`]
/// takes it once the signature is made.
#[derive(Debug)]
pub struct OwnerCheck {
    id: Zeroizing<[u8; 16]>,
    hash: [u8; 32],
}

/// The executor's transaction the approval covers:
/// [`SafeApprovals::executor_signed`] takes it once it is signed.
#[derive(Debug)]
pub struct ExecutorCheck {
    id: Zeroizing<[u8; 16]>,
}

struct Entry {
    id: Zeroizing<[u8; 16]>,
    holder: Holder,
    approved: Approved,
    /// The SafeTx's EIP-712 hash, once an owner signed it. A SafeMessage's
    /// is known from the spend.
    fixed: Option<[u8; 32]>,
}

/// The open Safe approvals, oldest first. Kept in memory only: after a
/// restart an owner that hasn't signed, or the executor, needs a new
/// confirmation (`safe-approval`).
#[derive(Default)]
pub struct SafeApprovals {
    entries: Vec<Entry>,
}

impl fmt::Debug for SafeApprovals {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SafeApprovals")
            .field("open", &self.entries.len())
            .finish_non_exhaustive()
    }
}

impl SafeApprovals {
    pub fn new() -> Self {
        Self::default()
    }

    /// How many are open.
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Records an approval and returns its id. A `safe-send`'s ends the
    /// same Safe's older `safe-send` approval, as a Safe has one pending
    /// SafeTx; past [`MAX_SAFE_APPROVALS`] the oldest is dropped. A failed
    /// RNG records nothing and ends nothing.
    pub fn record<R: TryCryptoRng + ?Sized>(
        &mut self,
        holder: Holder,
        approved: Approved,
        rng: &mut R,
    ) -> Result<SafeId, Error> {
        let mut id = Zeroizing::new([0u8; 16]);
        rng.try_fill_bytes(&mut id[..])
            .map_err(|_| Error::Randomness)?;
        if let Some(safe) = approved.sent_safe() {
            self.entries
                .retain(|entry| entry.approved.sent_safe() != Some(safe));
        }
        // An id is one entry: drawn again, it replaces the old one.
        if let Some(index) = self.position(&id) {
            self.entries.remove(index);
        }
        while self.entries.len() >= MAX_SAFE_APPROVALS {
            self.entries.remove(0);
        }
        self.entries.push(Entry {
            id: id.clone(),
            holder,
            approved,
            fixed: None,
        });
        Ok(SafeId(id))
    }

    /// Ends an approval: whether it was open. An id that isn't one ends
    /// nothing.
    pub fn end(&mut self, id: &str) -> bool {
        match self.presented(id) {
            Some(index) => {
                self.entries.remove(index);
                true
            }
            None => false,
        }
    }

    /// Ends every open approval for `safe`, a send's and each message's,
    /// whoever holds them: the Safe's account is being removed (design
    /// 0013, `accounts.remove`). How many it ended.
    pub fn end_safe(&mut self, safe: &[u8; 20]) -> usize {
        let before = self.entries.len();
        self.entries.retain(|entry| entry.approved.safe() != safe);
        before - self.entries.len()
    }

    /// Ends every open `safe-send` approval for `safe`, whoever holds it,
    /// and none of its messages': its pending SafeTx is discarded (design
    /// 0016, `safe.discard`; a Safe has one pending SafeTx, and a newer
    /// send approval ends the older one). How many it ended.
    pub fn end_sends(&mut self, safe: &[u8; 20]) -> usize {
        let before = self.entries.len();
        self.entries
            .retain(|entry| entry.approved.sent_safe() != Some(safe));
        before - self.entries.len()
    }

    /// Whether an owner's `sign.typed_data` request is one the approval
    /// covers. `presenter` is the caller's [`Holder`] (`None` for
    /// `chrome`, which presents none); `typed_data` the request's
    /// `typed_data` object, and `hash` its EIP-712 hash as `sign.typed_data`
    /// computed it.
    pub fn check_owner(
        &self,
        id: &str,
        presenter: Option<&Holder>,
        typed_data: &Value,
        hash: &[u8; 32],
    ) -> Result<OwnerCheck, SafeRefusal> {
        let entry = self.entry(id, presenter)?;
        let expected = match (&entry.fixed, &entry.approved) {
            // The approved Safe's domain, at every owner's signature: the
            // request can't choose the Safe or the chain.
            (
                _,
                Approved::Message {
                    safe,
                    chain_id,
                    digest,
                },
            ) => {
                let chain_id = *chain_id;
                let domain = typed_data.get("domain").ok_or(SafeRefusal::Mismatch)?;
                let same_chain =
                    domain.get("chainId").and_then(quantity) == Some(U256::from_u64(chain_id));
                let same_safe = domain
                    .get("verifyingContract")
                    .and_then(Value::as_str)
                    .and_then(|text| parse_address(text).ok())
                    .is_some_and(|verifying| verifying == *safe);
                if !(same_chain && same_safe) {
                    return Err(SafeRefusal::Mismatch);
                }
                safe_message_hash(chain_id, safe, digest).map_err(|_| SafeRefusal::Mismatch)?
            }
            (Some(fixed), Approved::Send { .. }) => *fixed,
            (
                None,
                Approved::Send {
                    safe,
                    chain_id,
                    to,
                    value,
                    data,
                },
            ) => {
                let nonce = typed_data
                    .get("message")
                    .and_then(|message| message.get("nonce"))
                    .and_then(quantity)
                    .ok_or(SafeRefusal::Mismatch)?;
                safe_tx_hash(*chain_id, safe, to, value, data, &nonce)
                    .map_err(|_| SafeRefusal::Mismatch)?
            }
        };
        if expected != *hash {
            return Err(SafeRefusal::Mismatch);
        }
        Ok(OwnerCheck {
            id: entry.id.clone(),
            hash: expected,
        })
    }

    /// An owner signed what [`SafeApprovals::check_owner`] checked: the
    /// first fixes a SafeTx's hash (a SafeMessage's is fixed at the spend).
    /// Nothing, if the approval has ended since.
    pub fn owner_signed(&mut self, check: OwnerCheck) {
        if let Some(index) = self.position(&check.id) {
            let entry = &mut self.entries[index];
            if matches!(entry.approved, Approved::Send { .. }) {
                entry.fixed.get_or_insert(check.hash);
            }
        }
    }

    /// An owner signed what [`SafeApprovals::check_owner`] checked, on a
    /// device whose signature came back after the check (design 0016,
    /// "Approvals: enforced"), where [`SafeApprovals::owner_signed`]
    /// follows its check in the same turn. The approval must still be open
    /// (`Unknown` if it ended since), and a SafeTx's fixed to none or this
    /// one (`Mismatch` if another owner fixed another since); the first
    /// fixes it. On a refusal the signature isn't used, so one approval
    /// never has two SafeTxs signed.
    pub fn owner_signed_later(&mut self, check: OwnerCheck) -> Result<(), SafeRefusal> {
        let index = self.position(&check.id).ok_or(SafeRefusal::Unknown)?;
        let entry = &mut self.entries[index];
        if matches!(entry.approved, Approved::Send { .. }) {
            match entry.fixed {
                Some(fixed) if fixed != check.hash => return Err(SafeRefusal::Mismatch),
                Some(_) => {}
                None => entry.fixed = Some(check.hash),
            }
        }
        Ok(())
    }

    /// The executor signed, on a device whose signature came back after
    /// [`SafeApprovals::check_executor`] (design 0016): the approval must
    /// still be open (`Unknown` if it ended since, another executor's
    /// signature among the ways), and then ends, as
    /// [`SafeApprovals::executor_signed`] ends it.
    pub fn executor_signed_later(&mut self, check: ExecutorCheck) -> Result<(), SafeRefusal> {
        let index = self.position(&check.id).ok_or(SafeRefusal::Unknown)?;
        self.entries.remove(index);
        Ok(())
    }

    /// Whether the executor's `sign.transaction` is one the approval
    /// covers: `execTransaction` to the Safe on its chain, `value` 0, the
    /// approved SafeTx field for field (any signatures), and fees the check
    /// approves on its own against `evidence` (the newest
    /// `chain.fee_reference` reply for the chain), as the reference's
    /// `quotedExecutorSend` requires (`autoApprove`).
    pub fn check_executor(
        &self,
        id: &str,
        presenter: Option<&Holder>,
        tx: &Transaction,
        evidence: Option<&Evidence>,
        wall_ms: u64,
        vault_ms: u64,
    ) -> Result<ExecutorCheck, SafeRefusal> {
        let entry = self.entry(id, presenter)?;
        if !executes(&entry.approved, tx) {
            return Err(SafeRefusal::Mismatch);
        }
        let reference = reference_fee(evidence, wall_ms, vault_ms);
        if !judge_fees(&Fees::of(tx), reference.as_ref()).auto_approve {
            return Err(SafeRefusal::FeeCheck);
        }
        Ok(ExecutorCheck {
            id: entry.id.clone(),
        })
    }

    /// The open `safe-send` approval whose SafeTx `tx` executes, as
    /// [`SafeApprovals::check_executor`] compares it, whoever holds it: for
    /// the executor's signature under an `executor-send` token, when the
    /// fee check stopped the approval's own. Its signature ends the
    /// approval, as the approval's would ([`SafeApprovals::executor_signed`]).
    /// A Safe has one such approval at a time.
    pub fn executing(&self, tx: &Transaction) -> Option<ExecutorCheck> {
        self.entries
            .iter()
            .find(|entry| executes(&entry.approved, tx))
            .map(|entry| ExecutorCheck {
                id: entry.id.clone(),
            })
    }

    /// The executor signed: the approval ends.
    pub fn executor_signed(&mut self, check: ExecutorCheck) {
        if let Some(index) = self.position(&check.id) {
            self.entries.remove(index);
        }
    }

    /// The open approval for `id`, presented by `presenter`.
    fn entry(&self, id: &str, presenter: Option<&Holder>) -> Result<&Entry, SafeRefusal> {
        let entry = self
            .presented(id)
            .map(|index| &self.entries[index])
            .ok_or(SafeRefusal::Unknown)?;
        if presenter != Some(&entry.holder) {
            return Err(SafeRefusal::Mismatch);
        }
        Ok(entry)
    }

    fn presented(&self, id: &str) -> Option<usize> {
        let mut bytes = Zeroizing::new([0u8; 16]);
        if !lower_hex_16(id, &mut bytes) {
            return None;
        }
        self.position(&bytes)
    }

    fn position(&self, id: &[u8; 16]) -> Option<usize> {
        let mut found = None;
        for (index, entry) in self.entries.iter().enumerate() {
            if constant_time_eq(&entry.id, id) && found.is_none() {
                found = Some(index);
            }
        }
        found
    }
}

/// Whether `tx` executes the approved SafeTx: `execTransaction` to the
/// Safe on its chain, `value` 0, and the SafeTx field for field, whatever
/// its signatures. A SafeMessage is executed by nothing.
fn executes(approved: &Approved, tx: &Transaction) -> bool {
    let Approved::Send {
        safe,
        chain_id,
        to,
        value,
        data,
    } = approved
    else {
        return false;
    };
    tx.to() == Some(safe)
        && tx.value().is_zero()
        && tx.chain_id().to_u64() == Some(*chain_id)
        && exec_signatures(tx.data())
            .is_some_and(|signatures| exec_call(to, value, data, signatures) == tx.data())
}

/// A typed-data quantity: a decimal or `0x` string, or a JSON integer.
fn quantity(value: &Value) -> Option<U256> {
    match value {
        Value::String(text) => parse_unsigned(text),
        Value::Number(n) => n.as_u64().map(U256::from_u64),
        _ => None,
    }
}

/// The signatures an `execTransaction` call carries, read from where its
/// own head puts them; `None` when it isn't one. The call is then compared
/// whole with [`exec_call`]'s encoding, so anything else in it is checked
/// there.
fn exec_signatures(call: &[u8]) -> Option<&[u8]> {
    let body = call.strip_prefix(&EXEC_TRANSACTION_SELECTOR[..])?;
    let read = |at: usize| -> Option<usize> {
        let word = body.get(at..at.checked_add(32)?)?;
        let (high, low) = word.split_at(24);
        if high.iter().any(|b| *b != 0) {
            return None;
        }
        usize::try_from(u64::from_be_bytes(low.try_into().ok()?)).ok()
    };
    let offset = read(9 * 32)?;
    let len = read(offset)?;
    let start = offset.checked_add(32)?;
    body.get(start..start.checked_add(len)?)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

    use fc_evm::{to_hex, typed_data_hash};
    use serde_json::json;

    use super::*;

    const ZERO_ADDRESS: &str = "0x0000000000000000000000000000000000000000";

    struct Counter(u8);

    #[derive(Debug)]
    struct Never;

    impl fmt::Display for Never {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str("never")
        }
    }

    impl std::error::Error for Never {}

    impl rand_core::TryRng for Counter {
        type Error = Never;

        fn try_next_u32(&mut self) -> Result<u32, Never> {
            Ok(0)
        }

        fn try_next_u64(&mut self) -> Result<u64, Never> {
            Ok(0)
        }

        fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Never> {
            self.0 = self.0.wrapping_add(1);
            dst.fill(self.0);
            Ok(())
        }
    }

    impl rand_core::TryCryptoRng for Counter {}

    const SAFE: &str = "0x1111111111111111111111111111111111111111";
    const OTHER_SAFE: &str = "0x2222222222222222222222222222222222222222";
    const TO: &str = "0x833589fcd6edb6e08f4c7c32d4f71b54bda02913";

    fn send_payload(safe: &str) -> Value {
        json!({ "safe": safe, "chain_id": "100", "tx": { "to": TO, "value": "1000", "data": "0xa9059cbb" } })
    }

    fn page(navigation: u64) -> Holder {
        Holder::Page {
            origin: "https://app.example".into(),
            frame: 1,
            navigation,
        }
    }

    fn safe_tx(safe: &str, nonce: Value, operation: &str) -> Value {
        json!({
            "domain": { "chainId": 100, "verifyingContract": safe },
            "types": { "SafeTx": [
                { "name": "to", "type": "address" },
                { "name": "value", "type": "uint256" },
                { "name": "data", "type": "bytes" },
                { "name": "operation", "type": "uint8" },
                { "name": "safeTxGas", "type": "uint256" },
                { "name": "baseGas", "type": "uint256" },
                { "name": "gasPrice", "type": "uint256" },
                { "name": "gasToken", "type": "address" },
                { "name": "refundReceiver", "type": "address" },
                { "name": "nonce", "type": "uint256" },
            ]},
            "message": {
                "to": TO, "value": "1000", "data": "0xa9059cbb", "operation": operation,
                "safeTxGas": "0", "baseGas": "0", "gasPrice": "0",
                "gasToken": ZERO_ADDRESS, "refundReceiver": ZERO_ADDRESS, "nonce": nonce,
            },
        })
    }

    fn hash_of(typed: &Value) -> [u8; 32] {
        let mut types = typed["types"].as_object().unwrap().clone();
        types.shift_remove("EIP712Domain");
        typed_data_hash(&typed["domain"], &Value::Object(types), &typed["message"]).unwrap()
    }

    /// The SafeTx hash protocol-kit computes (`hashSafeTransaction` in
    /// the reference's `safe-executor.js`, protocol-kit 6 and ethers 6) for
    /// this SafeTx at nonce 7, checked with the reference checkout's
    /// modules.
    #[test]
    fn the_safe_tx_hash_is_protocol_kits() {
        let typed = safe_tx(SAFE, json!("7"), "0");
        let hash = |chain_id| {
            safe_tx_hash(
                chain_id,
                &parse_address(SAFE).unwrap(),
                &parse_address(TO).unwrap(),
                &U256::from_u64(1000),
                &[0xa9, 0x05, 0x9c, 0xbb],
                &U256::from_u64(7),
            )
            .unwrap()
        };
        assert_eq!(to_hex(&hash_of(&typed)), to_hex(&hash(100)));
        assert_eq!(to_hex(&hash_of(&typed)), SAFE_TX_HASH);
        // fc-safe's hash is the approved chain's: chain 1's binding too.
        let mut on_one = typed;
        on_one["domain"]["chainId"] = json!(1);
        assert_eq!(hash_of(&on_one), hash(1));
        assert_ne!(hash(1), hash(100));
    }

    // ethers 6.17's `TypedDataEncoder.hash` and protocol-kit 8.0.7's
    // `calculateSafeTransactionHash` over the SafeTx above (1.4.1's
    // `getEip712TxTypes`), with freedom-browser's modules: both give this.
    const SAFE_TX_HASH: &str = "0x998cd39c6cfdaab308838998ee0456944f47c736e91444969dacc84abf967597";

    /// The SafeMessage hash for `hello` under the Safe on chain 100, as
    /// ethers 6.17 hashes it with protocol-kit 8.0.7's
    /// `getEip712MessageTypes('1.4.1')`.
    #[test]
    fn the_safe_message_hash_is_protocol_kits() {
        let digest = eip191_digest(b"hello");
        let hash =
            |chain_id| safe_message_hash(chain_id, &parse_address(SAFE).unwrap(), &digest).unwrap();
        assert_eq!(
            to_hex(&hash(100)),
            "0x5f19309ed0ecec869313687ae3a6b8f9135c4d3997dc973eb66bc07f9374925d"
        );
        // On chain 1, the hash of the same message under chain 1's domain.
        let typed = json!({
            "domain": { "chainId": "1", "verifyingContract": SAFE },
            "types": { "SafeMessage": [{ "name": "message", "type": "bytes" }] },
            "message": { "message": to_hex(&digest) },
        });
        assert_eq!(hash_of(&typed), hash(1));
        assert_ne!(hash(1), hash(100));
    }

    /// `execTransaction`'s call as ethers 6.17's `Interface` encodes it
    /// (the reference's `EXEC_INTERFACE`), for the SafeTx above and 65
    /// bytes of signatures.
    #[test]
    fn the_exec_call_is_ethers() {
        let call = exec_call(
            &parse_address(TO).unwrap(),
            &U256::from_u64(1000),
            &[0xa9, 0x05, 0x9c, 0xbb],
            &[0x5a; 65],
        );
        let expected = format!(
            "0x6a761202{:0>64}{:0>64}{:0>64}{}{:0>64}{:0>64}{:0<64}{:0>64}{}{}",
            "833589fcd6edb6e08f4c7c32d4f71b54bda02913",
            "3e8",
            "140",
            "0".repeat(6 * 64),
            "180",
            "4",
            "a9059cbb",
            "41",
            "5a".repeat(65),
            "0".repeat(62),
        );
        assert_eq!(to_hex(&call), expected);
        assert_eq!(EXEC_TRANSACTION_SELECTOR, [0x6a, 0x76, 0x12, 0x02]);
    }

    #[test]
    fn the_first_owner_fixes_the_safe_tx() {
        let mut safes = SafeApprovals::new();
        let mut rng = Counter(0);
        let approved = Approved::send(&send_payload(SAFE)).unwrap();
        let id = safes.record(page(1), approved, &mut rng).unwrap();
        let id = id.to_text();
        let nonce7 = safe_tx(SAFE, json!("7"), "0");
        let nonce8 = safe_tx(SAFE, json!(8), "0");
        // Another page, another navigation, a wallet's caller, chrome.
        for presenter in [Some(page(2)), Some(Holder::Wallet), None] {
            assert_eq!(
                safes
                    .check_owner(&id, presenter.as_ref(), &nonce7, &hash_of(&nonce7))
                    .unwrap_err(),
                SafeRefusal::Mismatch
            );
        }
        // Another Safe, another operation, a hash that isn't the request's.
        for typed in [
            safe_tx(OTHER_SAFE, json!("7"), "0"),
            safe_tx(SAFE, json!("7"), "1"),
        ] {
            assert_eq!(
                safes
                    .check_owner(&id, Some(&page(1)), &typed, &hash_of(&typed))
                    .unwrap_err(),
                SafeRefusal::Mismatch
            );
        }
        let check = safes
            .check_owner(&id, Some(&page(1)), &nonce7, &hash_of(&nonce7))
            .unwrap();
        // Until an owner has signed, another nonce is the token's SafeTx.
        assert!(
            safes
                .check_owner(&id, Some(&page(1)), &nonce8, &hash_of(&nonce8))
                .is_ok()
        );
        safes.owner_signed(check);
        assert_eq!(
            safes
                .check_owner(&id, Some(&page(1)), &nonce8, &hash_of(&nonce8))
                .unwrap_err(),
            SafeRefusal::Mismatch
        );
        assert!(
            safes
                .check_owner(&id, Some(&page(1)), &nonce7, &hash_of(&nonce7))
                .is_ok()
        );
        assert!(safes.end(&id));
        assert!(!safes.end(&id));
        assert_eq!(
            safes
                .check_owner(&id, Some(&page(1)), &nonce7, &hash_of(&nonce7))
                .unwrap_err(),
            SafeRefusal::Unknown
        );
    }

    /// A device's signature, which comes back after its check (design
    /// 0016): the first fixes the SafeTx; one checked before another owner
    /// fixed another SafeTx is refused, so one approval never has two
    /// SafeTxs signed; and one whose approval ended since is refused too.
    #[test]
    fn a_device_owner_is_checked_again_when_it_signs() {
        let mut safes = SafeApprovals::new();
        let mut rng = Counter(0);
        let approved = Approved::send(&send_payload(SAFE)).unwrap();
        let id = safes.record(page(1), approved, &mut rng).unwrap().to_text();
        let nonce7 = safe_tx(SAFE, json!("7"), "0");
        let nonce8 = safe_tx(SAFE, json!("8"), "0");
        let check = |safes: &SafeApprovals, typed: &Value| {
            safes
                .check_owner(&id, Some(&page(1)), typed, &hash_of(typed))
                .unwrap()
        };
        // Both checked while nothing is fixed; nonce 8's owner signs first.
        let device7 = check(&safes, &nonce7);
        let vault8 = check(&safes, &nonce8);
        safes.owner_signed(vault8);
        assert_eq!(
            safes.owner_signed_later(device7).unwrap_err(),
            SafeRefusal::Mismatch
        );
        // The fixed SafeTx's own device signature is used.
        let device8 = check(&safes, &nonce8);
        safes.owner_signed_later(device8).unwrap();
        // The first device signature fixes it.
        let other = safes
            .record(
                page(1),
                Approved::send(&send_payload(OTHER_SAFE)).unwrap(),
                &mut rng,
            )
            .unwrap()
            .to_text();
        let other7 = safe_tx(OTHER_SAFE, json!("7"), "0");
        let other8 = safe_tx(OTHER_SAFE, json!("8"), "0");
        let first = safes
            .check_owner(&other, Some(&page(1)), &other7, &hash_of(&other7))
            .unwrap();
        safes.owner_signed_later(first).unwrap();
        assert_eq!(
            safes
                .check_owner(&other, Some(&page(1)), &other8, &hash_of(&other8))
                .unwrap_err(),
            SafeRefusal::Mismatch
        );
        // Ended while the device waited.
        let late = check(&safes, &nonce8);
        assert!(safes.end(&id));
        assert_eq!(
            safes.owner_signed_later(late).unwrap_err(),
            SafeRefusal::Unknown
        );
    }

    /// A Safe message for [`SAFE`] on chain 100.
    fn safe_message_of(digest: u8) -> Approved {
        Approved::Message {
            safe: parse_address(SAFE).unwrap(),
            chain_id: 100,
            digest: [digest; 32],
        }
    }

    fn message_payload(method: &str, params: Value) -> Value {
        json!({ "safe": SAFE, "chain_id": "100", "method": method, "params": params })
    }

    fn envelope(safe: &str, chain_id: Value, digest: &[u8]) -> Value {
        json!({
            "domain": { "chainId": chain_id, "verifyingContract": safe },
            "types": { "SafeMessage": [{ "name": "message", "type": "bytes" }] },
            "message": { "message": to_hex(digest) },
        })
    }

    #[test]
    fn a_safe_message_signs_its_digest() {
        let mut safes = SafeApprovals::new();
        let mut rng = Counter(0);
        let payload = message_payload("personal_sign", json!(["0x68656c6c6f", SAFE]));
        let approved = Approved::message(&payload).unwrap();
        let digest = eip191_digest(b"hello");
        assert_eq!(
            approved,
            Approved::Message {
                safe: parse_address(SAFE).unwrap(),
                chain_id: 100,
                digest,
            }
        );
        // Its text is the same message (`normalizeMessage`).
        let text = message_payload("personal_sign", json!(["hello"]));
        assert_eq!(Approved::message(&text).unwrap(), approved);
        let id = safes.record(page(1), approved, &mut rng).unwrap().to_text();
        let other = envelope(SAFE, json!("100"), &eip191_digest(b"other"));
        assert_eq!(
            safes
                .check_owner(&id, Some(&page(1)), &other, &hash_of(&other))
                .unwrap_err(),
            SafeRefusal::Mismatch
        );
        let first = envelope(SAFE, json!("100"), &digest);
        let check = safes
            .check_owner(&id, Some(&page(1)), &first, &hash_of(&first))
            .unwrap();
        safes.owner_signed(check);
        // Every later owner signs the same SafeMessage, its chain spelled
        // as any quantity.
        for chain_id in [json!("100"), json!(100), json!("0x64")] {
            let later = envelope(SAFE, chain_id, &digest);
            assert!(
                safes
                    .check_owner(&id, Some(&page(1)), &later, &hash_of(&later))
                    .is_ok()
            );
        }
    }

    /// Ending a Safe's approvals ends its send's and each of its messages',
    /// for every holder, and no other Safe's.
    #[test]
    fn ending_a_safes_approvals_ends_only_that_safes() {
        let mut safes = SafeApprovals::new();
        let mut rng = Counter(0);
        let send = |safe| Approved::send(&send_payload(safe)).unwrap();
        let message =
            || Approved::message(&message_payload("personal_sign", json!(["hi"]))).unwrap();
        safes.record(page(1), send(SAFE), &mut rng).unwrap();
        safes.record(Holder::Wallet, message(), &mut rng).unwrap();
        safes.record(page(2), message(), &mut rng).unwrap();
        let other = safes
            .record(page(3), send(OTHER_SAFE), &mut rng)
            .unwrap()
            .to_text();
        let mut safe = [0u8; 20];
        safe.copy_from_slice(&[0x11; 20]);
        assert_eq!(safes.end_safe(&safe), 3);
        assert_eq!(safes.len(), 1);
        assert_eq!(safes.end_safe(&safe), 0);
        assert!(safes.end(&other));
        assert!(safes.is_empty());
    }

    /// A discard ends the Safe's send approvals, for every holder, and
    /// neither its messages' nor another Safe's (design 0016,
    /// `safe.discard`).
    #[test]
    fn a_discard_ends_only_that_safes_sends() {
        let mut safes = SafeApprovals::new();
        let mut rng = Counter(0);
        let send = |safe| Approved::send(&send_payload(safe)).unwrap();
        let message =
            || Approved::message(&message_payload("personal_sign", json!(["hi"]))).unwrap();
        safes.record(Holder::Wallet, send(SAFE), &mut rng).unwrap();
        safes.record(page(2), message(), &mut rng).unwrap();
        safes.record(page(3), send(OTHER_SAFE), &mut rng).unwrap();
        // A newer send's approval for the Safe ends its older one.
        safes.record(page(1), send(SAFE), &mut rng).unwrap();
        assert_eq!(safes.len(), 3);
        let safe = [0x11; 20];
        assert_eq!(safes.end_sends(&safe), 1);
        assert_eq!(safes.len(), 2);
        assert_eq!(safes.end_sends(&safe), 0);
        assert_eq!(safes.end_safe(&safe), 1);
        assert_eq!(safes.len(), 1);
    }

    /// A Safe message is the approved Safe's, on its chain: Safe B's
    /// address, another chain, or both are refused at the first owner's
    /// signature and at every later one, each with its own correct hash
    /// and the approved digest.
    #[test]
    fn a_safe_message_is_the_approved_safes() {
        let mut safes = SafeApprovals::new();
        let mut rng = Counter(0);
        let digest = eip191_digest(b"hello");
        let approved = Approved::message(&message_payload("personal_sign", json!(["hello"])));
        let id = safes
            .record(page(1), approved.unwrap(), &mut rng)
            .unwrap()
            .to_text();
        let mut elsewhere = vec![
            envelope(OTHER_SAFE, json!("100"), &digest),
            envelope(SAFE, json!("1"), &digest),
            envelope(OTHER_SAFE, json!("1"), &digest),
        ];
        // A domain without its chain or its Safe, and none at all.
        let mut bare = envelope(SAFE, json!("100"), &digest);
        bare["domain"] = json!({ "verifyingContract": SAFE });
        elsewhere.push(bare.clone());
        bare["domain"] = json!({ "chainId": "100" });
        elsewhere.push(bare.clone());
        bare.as_object_mut().unwrap().remove("domain");
        let refused = |safes: &SafeApprovals, elsewhere: &[Value]| {
            for typed in elsewhere {
                let hash = typed_data_hash(
                    typed.get("domain").unwrap_or(&json!({})),
                    &typed["types"],
                    &typed["message"],
                )
                .unwrap();
                assert_eq!(
                    safes
                        .check_owner(&id, Some(&page(1)), typed, &hash)
                        .unwrap_err(),
                    SafeRefusal::Mismatch,
                    "{typed}"
                );
            }
        };
        refused(&safes, &elsewhere);
        refused(&safes, std::slice::from_ref(&bare));
        let first = envelope(SAFE, json!("100"), &digest);
        let check = safes
            .check_owner(&id, Some(&page(1)), &first, &hash_of(&first))
            .unwrap();
        safes.owner_signed(check);
        refused(&safes, &elsewhere);
        assert!(
            safes
                .check_owner(&id, Some(&page(1)), &first, &hash_of(&first))
                .is_ok()
        );
    }

    #[test]
    fn a_safe_message_digest_is_the_verifiers() {
        let typed = json!({
            "types": {
                "EIP712Domain": [{ "name": "name", "type": "string" }],
                "Mail": [{ "name": "contents", "type": "string" }],
            },
            "domain": { "name": "Ether Mail" },
            "primaryType": "Mail",
            "message": { "contents": "Hello" },
        });
        let expected = typed_data_hash(
            &json!({ "name": "Ether Mail" }),
            &json!({ "Mail": [{ "name": "contents", "type": "string" }] }),
            &json!({ "contents": "Hello" }),
        )
        .unwrap();
        for params in [
            json!([SAFE, typed.clone()]),
            json!([SAFE, typed.to_string()]),
        ] {
            let payload = message_payload("eth_signTypedData_v4", params);
            assert_eq!(
                Approved::message(&payload).unwrap(),
                Approved::Message {
                    safe: parse_address(SAFE).unwrap(),
                    chain_id: 100,
                    digest: expected,
                }
            );
        }
        let mut refused = vec![
            message_payload("eth_sign", json!([SAFE, "0x00"])),
            message_payload("personal_sign", json!(["0x6"])),
            message_payload("personal_sign", json!([7])),
            message_payload("eth_signTypedData_v4", json!([SAFE])),
            message_payload("personal_sign", json!("hello")),
        ];
        // The Safe and its chain are required, and checked.
        let hello = message_payload("personal_sign", json!(["hello"]));
        for (field, value) in [
            ("safe", None),
            ("chain_id", None),
            ("safe", Some(json!("0x12"))),
            ("chain_id", Some(json!("0"))),
            ("chain_id", Some(json!(100))),
            ("chain_id", Some(json!(format!("{}", MAX_CHAIN_ID + 1)))),
        ] {
            let mut payload = hello.clone();
            match value {
                Some(value) => payload[field] = value,
                None => {
                    payload.as_object_mut().unwrap().remove(field);
                }
            }
            refused.push(payload);
        }
        for payload in refused {
            assert!(Approved::message(&payload).is_err(), "{payload}");
        }
    }

    /// A dApp's typed data for a Safe is the digest of its named
    /// `primaryType` (fc-evm, deviation `named-primary`), as its view is:
    /// MetaMask's test dApp's, with a type `Mail` doesn't reach, has
    /// eth-sig-util's digest; without the name it is refused, as ethers
    /// refuses it, and a name that isn't a type is refused.
    #[test]
    fn a_safe_messages_typed_data_is_of_its_named_type() {
        let typed = json!({
            "domain": { "chainId": "1", "name": "Ether Mail", "verifyingContract": "0xCcCCccccCCCCcCCCCCCcCcCccCcCCCcCcccccccC", "version": "1" },
            "message": {
                "contents": "Hello, Bob!",
                "from": { "name": "Cow", "wallets": ["0xCD2a3d9F938E13CD947Ec05AbC7FE734Df8DD826", "0xDeaDbeefdEAdbeefdEadbEEFdeadbeEFdEaDbeeF"] },
                "to": [{ "name": "Bob", "wallets": ["0xbBbBBBBbbBBBbbbBbbBbbbbBBbBbbbbBbBbbBBbB", "0xB0BdaBea57B0BDABeA57b0bdABEA57b0BDabEa57", "0xB0B0b0b0b0b0B000000000000000000000000000"] }],
                "attachment": "0x",
            },
            "primaryType": "Mail",
            "types": {
                "EIP712Domain": [{ "name": "name", "type": "string" }, { "name": "version", "type": "string" }, { "name": "chainId", "type": "uint256" }, { "name": "verifyingContract", "type": "address" }],
                "Group": [{ "name": "name", "type": "string" }, { "name": "members", "type": "Person[]" }],
                "Mail": [{ "name": "from", "type": "Person" }, { "name": "to", "type": "Person[]" }, { "name": "contents", "type": "string" }, { "name": "attachment", "type": "bytes" }],
                "Person": [{ "name": "name", "type": "string" }, { "name": "wallets", "type": "address[]" }],
            },
        });
        // `@metamask/eth-sig-util` 10.0.1's `eip712Hash(typed, "V4")`.
        let eth_sig_util = "0x37524b6d85cc097f8918e1782290ed31bf1939302ec96e054bdfba7abefb1427";
        let digest = |typed: &Value| match Approved::message(&message_payload(
            "eth_signTypedData_v4",
            json!([SAFE, typed]),
        )) {
            Ok(Approved::Message { digest, .. }) => Ok(to_hex(&digest)),
            Ok(other) => panic!("{other:?}"),
            Err(error) => Err(error),
        };
        assert_eq!(digest(&typed).unwrap(), eth_sig_util);
        assert_eq!(digest(&json!(typed.to_string())).unwrap(), eth_sig_util);
        // The view a standing rule judges is of the same type.
        let payload = message_payload("eth_signTypedData_v4", json!([SAFE, typed]));
        match standing_signed(&payload, 1 << 16).unwrap() {
            SafeSigned::TypedData(view) => {
                assert_eq!(to_hex(&view.hash), eth_sig_util);
                assert!(!view.view.contains("Group"), "{}", view.view);
            }
            other => panic!("{other:?}"),
        }
        let mut unnamed = typed.clone();
        unnamed.as_object_mut().unwrap().remove("primaryType");
        let mut undeclared = typed.clone();
        undeclared["primaryType"] = json!("Order");
        for refused in [unnamed, undeclared] {
            assert!(digest(&refused).is_err(), "{refused}");
        }
    }

    fn executor_tx(safe: &str, value: &str, call: &[u8], max_fee: &str) -> Transaction {
        Transaction::from_json(&json!({
            "type": 2,
            "chain_id": "100",
            "nonce": "4",
            "gas_limit": "100000",
            "to": safe,
            "value": value,
            "data": to_hex(call),
            "max_fee_per_gas": max_fee,
            "max_priority_fee_per_gas": "1000000000",
        }))
        .unwrap()
    }

    fn evidence(per_gas: &str) -> Evidence {
        Evidence::read(
            &json!({
                "header": null,
                "lowest_priority": null,
                "quote": { "source": "direct", "type": "eip1559", "maxFeePerGas": per_gas, "answered": 2 },
            }),
            1_000,
        )
    }

    #[test]
    fn the_executor_signs_the_approved_safe_tx_once() {
        let mut safes = SafeApprovals::new();
        let mut rng = Counter(0);
        let approved = Approved::send(&send_payload(SAFE)).unwrap();
        let id = safes
            .record(Holder::Wallet, approved, &mut rng)
            .unwrap()
            .to_text();
        let to = parse_address(TO).unwrap();
        let signatures = [0x5au8; 65];
        let call = exec_call(
            &to,
            &U256::from_u64(1000),
            &[0xa9, 0x05, 0x9c, 0xbb],
            &signatures,
        );
        assert_eq!(exec_signatures(&call), Some(&signatures[..]));
        let good = evidence("2000000000");
        let at = |safes: &SafeApprovals, tx: &Transaction, evidence: Option<&Evidence>| {
            safes.check_executor(&id, Some(&Holder::Wallet), tx, evidence, 0, 2_000)
        };
        let tx = executor_tx(SAFE, "0", &call, "2000000000");
        // Under page, and under chrome.
        assert_eq!(
            safes
                .check_executor(&id, Some(&page(1)), &tx, Some(&good), 0, 2_000)
                .unwrap_err(),
            SafeRefusal::Mismatch
        );
        assert_eq!(
            safes
                .check_executor(&id, None, &tx, Some(&good), 0, 2_000)
                .unwrap_err(),
            SafeRefusal::Mismatch
        );
        // Another Safe, a value, a changed SafeTx field.
        let mut operation = call.clone();
        operation[4 + 3 * 32 + 31] = 1;
        let mut refund = call.clone();
        refund[4 + 6 * 32 + 31] = 1;
        let other_value = exec_call(
            &to,
            &U256::from_u64(1001),
            &[0xa9, 0x05, 0x9c, 0xbb],
            &signatures,
        );
        let mut trailing = call.clone();
        trailing.push(0);
        for tx in [
            executor_tx(OTHER_SAFE, "0", &call, "2000000000"),
            executor_tx(SAFE, "1", &call, "2000000000"),
            executor_tx(SAFE, "0", &operation, "2000000000"),
            executor_tx(SAFE, "0", &refund, "2000000000"),
            executor_tx(SAFE, "0", &other_value, "2000000000"),
            executor_tx(SAFE, "0", &trailing, "2000000000"),
        ] {
            assert_eq!(
                at(&safes, &tx, Some(&good)).unwrap_err(),
                SafeRefusal::Mismatch
            );
        }
        // No evidence, and a fee above three times the reference.
        assert_eq!(at(&safes, &tx, None).unwrap_err(), SafeRefusal::FeeCheck);
        let dear = executor_tx(SAFE, "0", &call, "7000000000");
        assert_eq!(
            at(&safes, &dear, Some(&good)).unwrap_err(),
            SafeRefusal::FeeCheck
        );
        // Two checked; a device's signature that comes back after the
        // other executor's ended the approval isn't used.
        let device = at(&safes, &tx, Some(&good)).unwrap();
        let check = at(&safes, &tx, Some(&good)).unwrap();
        safes.executor_signed(check);
        assert_eq!(
            at(&safes, &tx, Some(&good)).unwrap_err(),
            SafeRefusal::Unknown
        );
        assert_eq!(
            safes.executor_signed_later(device).unwrap_err(),
            SafeRefusal::Unknown
        );
        // One that comes back first ends it.
        let again = safes
            .record(
                Holder::Wallet,
                Approved::send(&send_payload(SAFE)).unwrap(),
                &mut rng,
            )
            .unwrap()
            .to_text();
        let device = safes
            .check_executor(&again, Some(&Holder::Wallet), &tx, Some(&good), 0, 2_000)
            .unwrap();
        safes.executor_signed_later(device).unwrap();
        assert_eq!(
            safes
                .check_executor(&again, Some(&Holder::Wallet), &tx, Some(&good), 0, 2_000)
                .unwrap_err(),
            SafeRefusal::Unknown
        );
    }

    /// The executor's signature under an `executor-send` token ends the
    /// approval whose SafeTx it executes, whoever holds it; a SafeMessage's,
    /// another Safe's and another SafeTx's are left.
    #[test]
    fn an_executor_send_finds_the_approval_it_executes() {
        let mut safes = SafeApprovals::new();
        let mut rng = Counter(0);
        let message = safes
            .record(page(1), safe_message_of(7), &mut rng)
            .unwrap()
            .to_text();
        let other = safes
            .record(
                Holder::Wallet,
                Approved::send(&send_payload(OTHER_SAFE)).unwrap(),
                &mut rng,
            )
            .unwrap()
            .to_text();
        let id = safes
            .record(
                page(1),
                Approved::send(&send_payload(SAFE)).unwrap(),
                &mut rng,
            )
            .unwrap()
            .to_text();
        let to = parse_address(TO).unwrap();
        let call = |value: u64| {
            exec_call(
                &to,
                &U256::from_u64(value),
                &[0xa9, 0x05, 0x9c, 0xbb],
                &[0x5a; 65],
            )
        };
        // Another SafeTx, a value sent, another chain: none.
        let elsewhere = Transaction::from_json(&json!({
            "type": 2, "chain_id": "1", "nonce": "4", "gas_limit": "100000", "to": SAFE,
            "value": "0", "data": to_hex(&call(1000)), "max_fee_per_gas": "7000000000",
            "max_priority_fee_per_gas": "1000000000",
        }))
        .unwrap();
        for tx in [
            executor_tx(SAFE, "0", &call(1001), "7000000000"),
            executor_tx(SAFE, "1", &call(1000), "7000000000"),
            elsewhere,
        ] {
            assert!(safes.executing(&tx).is_none());
        }
        // Its own, at any fee: ended once signed.
        let tx = executor_tx(SAFE, "0", &call(1000), "7000000000");
        let check = safes.executing(&tx).unwrap();
        safes.executor_signed(check);
        assert!(safes.executing(&tx).is_none());
        assert!(!safes.end(&id));
        assert!(safes.end(&message));
        assert!(safes.end(&other));
    }

    /// What a Safe signs: typed data declaring a `SafeTx` or a
    /// `SafeMessage`, primary or not, and a call to `execTransaction`.
    #[test]
    fn what_is_a_safes_to_sign() {
        assert!(is_safe_typed_data(&safe_tx(SAFE, json!("1"), "0")));
        let message = json!({
            "domain": { "chainId": "100", "verifyingContract": SAFE },
            "types": { "SafeMessage": [{ "name": "message", "type": "bytes" }] },
            "message": { "message": "0x01" },
        });
        assert!(is_safe_typed_data(&message));
        let nested = json!({
            "domain": {},
            "types": {
                "Wrapper": [{ "name": "inner", "type": "SafeMessage" }],
                "SafeMessage": [{ "name": "message", "type": "bytes" }],
            },
            "message": { "inner": { "message": "0x01" } },
        });
        assert!(is_safe_typed_data(&nested));
        for other in [
            json!({ "domain": {}, "types": { "Mail": [{ "name": "a", "type": "string" }] }, "message": {} }),
            json!({ "domain": {}, "types": { "safeTx": [{ "name": "a", "type": "string" }] }, "message": {} }),
            json!({ "domain": {}, "types": [], "message": {} }),
            json!("SafeTx"),
        ] {
            assert!(!is_safe_typed_data(&other), "{other}");
        }
        let call = exec_call(&[0x11; 20], &U256::from_u64(1), &[], &[]);
        assert!(is_safe_call(&call));
        assert!(is_safe_call(&EXEC_TRANSACTION_SELECTOR));
        assert!(!is_safe_call(&call[1..]));
        assert!(!is_safe_call(&[0xa9, 0x05, 0x9c, 0xbb]));
        assert!(!is_safe_call(&[]));
    }

    /// APR-4d: `approveHash` and both module calls are a Safe's, as
    /// `execTransaction` is, by the selector at the start of `data` alone:
    /// with arguments or none, but not three bytes of one, one after the
    /// first byte, nor one a bit off. A message is hash-sized at exactly 32
    /// bytes.
    #[test]
    fn approve_hash_and_a_modules_call_are_a_safes() {
        let selectors: [[u8; 4]; 4] = [
            [0x6a, 0x76, 0x12, 0x02],
            [0xd4, 0xd9, 0xbd, 0xcd],
            [0x46, 0x87, 0x21, 0xa7],
            [0x52, 0x29, 0x07, 0x3f],
        ];
        for (function, selector) in SAFE_FUNCTIONS.iter().zip(selectors) {
            assert_eq!(keccak256(function.as_bytes())[..4], selector, "{function}");
            let mut call = selector.to_vec();
            assert!(is_safe_call(&call), "{function}");
            call.extend_from_slice(&[0x55; 32]);
            assert!(is_safe_call(&call), "{function}");
            assert!(!is_safe_call(&selector[..3]), "{function}");
            let mut after = vec![0x00];
            after.extend_from_slice(&call);
            assert!(!is_safe_call(&after), "{function}");
            for bit in 0..32 {
                let mut off = call.clone();
                off[bit / 8] ^= 1 << (bit % 8);
                assert!(!is_safe_call(&off), "{function} bit {bit}");
            }
        }
        assert!(is_hash_sized(&[0; 32]));
        for len in [0, 1, 31, 33, 64] {
            assert!(!is_hash_sized(&vec![0; len]), "{len}");
        }
    }

    #[test]
    fn a_newer_send_ends_the_safes_older_one_and_64_are_kept() {
        let mut safes = SafeApprovals::new();
        let mut rng = Counter(0);
        let first = safes
            .record(
                page(1),
                Approved::send(&send_payload(SAFE)).unwrap(),
                &mut rng,
            )
            .unwrap()
            .to_text();
        let other = safes
            .record(
                page(1),
                Approved::send(&send_payload(OTHER_SAFE)).unwrap(),
                &mut rng,
            )
            .unwrap()
            .to_text();
        // A message for the same Safe neither ends its send nor is ended by
        // a newer one.
        let message = safes
            .record(page(1), safe_message_of(7), &mut rng)
            .unwrap()
            .to_text();
        let second = safes
            .record(
                page(1),
                Approved::send(&send_payload(SAFE)).unwrap(),
                &mut rng,
            )
            .unwrap()
            .to_text();
        assert!(!safes.end(&first));
        assert_eq!(safes.len(), 3);
        for _ in 0..MAX_SAFE_APPROVALS - 1 {
            safes.record(page(1), safe_message_of(1), &mut rng).unwrap();
        }
        assert_eq!(safes.len(), MAX_SAFE_APPROVALS);
        // The two oldest went.
        assert!(!safes.end(&other));
        assert!(!safes.end(&message));
        assert!(safes.end(&second));
        assert!(!safes.end("not an id"));
        assert_eq!(
            format!(
                "{:?}",
                safes
                    .record(Holder::Wallet, safe_message_of(0), &mut rng)
                    .unwrap()
            ),
            "SafeId(..)"
        );
    }

    /// A Safe message, as a standing rule reads it: a message's bytes, or
    /// the view of its typed data on the Safe's chain.
    #[test]
    fn a_safe_message_as_a_rule_reads_it() {
        let safe = "0x1111111111111111111111111111111111111111";
        let message = json!({ "safe": safe, "chain_id": "100", "method": "personal_sign", "params": ["hello", "0x11"] });
        match standing_signed(&message, 1 << 16).unwrap() {
            SafeSigned::Message(bytes) => assert_eq!(bytes, b"hello"),
            other => panic!("{other:?}"),
        }
        let typed = |chain_id: &str| {
            json!({ "safe": safe, "chain_id": chain_id, "method": "eth_signTypedData_v4", "params": ["0x11", {
                "types": { "EIP712Domain": [{ "name": "chainId", "type": "uint256" }],
                    "Order": [{ "name": "amount", "type": "uint256" }] },
                "domain": { "chainId": 100 }, "primaryType": "Order", "message": { "amount": "1" },
            }] })
        };
        let chain = |chain_id: &str| match standing_signed(&typed(chain_id), 1 << 16).unwrap() {
            SafeSigned::TypedData(view) => {
                let view: Value = serde_json::from_str(&view.view).unwrap();
                view["chain"].clone()
            }
            other => panic!("{other:?}"),
        };
        assert_eq!(chain("100"), "match");
        assert_eq!(chain("1"), "mismatch");
        let other = json!({ "safe": safe, "chain_id": "100", "method": "eth_sign", "params": [] });
        assert!(standing_signed(&other, 1 << 16).is_err());
        let unbound = json!({ "method": "personal_sign", "params": ["hello"] });
        assert!(standing_signed(&unbound, 1 << 16).is_err());
    }
}
