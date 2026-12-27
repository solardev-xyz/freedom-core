//! A held payment's label at the chain's finalized block (`intent-labels.js`;
//! design 0005, "Labels, not permissions" and "Evidence for labels").
//!
//! - **paid:** one of its own transactions is in a block of the finalized
//!   chain, with status 1;
//! - **failed:** one is there with status 0;
//! - **taken:** another transaction of the sender used its nonce there;
//! - **held:** anything else.
//!
//! A label settles the payment: its bytes are forgotten, and paying the same
//! again takes a new nonce. So it rests only on verified answers that don't
//! depend on which node gave them, all tied to one finalized block F by hash:
//! the sender's nonce *at F's hash*, and a receipt or a block whose hash is
//! on the chain of headers verified from F down. A missing receipt is
//! evidence of nothing, and an answer that isn't well formed leaves the
//! payment held.
//!
//! [`Reading`] reads one label without I/O: [`Reading::next`] names the
//! reads it needs, and once each has its answer ([`Reading::answered`]) it is
//! called again. It starts over each time, over the answers it has. What it
//! verified of the chain is in [`Headers`], which the chain's payments share.

use std::collections::BTreeMap;

use fc_json::JsValue;

use crate::waiting::Seen;

/// How far below F a label may look. Past it the payment stays held.
pub const MAX_DEPTH: u64 = 8192;

/// Headers are asked for this many at a time, each lot verified before the
/// next.
const WALK_CHUNK: u64 = 256;

/// A block with more transactions is malformed.
const MAX_BLOCK_TRANSACTIONS: usize = 65_536;

/// The largest height a block may name (2^53 - 1).
const MAX_HEIGHT: u64 = (1 << 53) - 1;

pub type Hash = [u8; 32];
pub type Address = [u8; 20];

/// A read of the chain, at trust and in the background: it is never asked of
/// the user, and gives way to what the user waits for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Read {
    /// The finalized block's header.
    Finalized,
    /// The header at a height.
    Header(u64),
    /// The header with a hash.
    HeaderOf(Hash),
    /// The block with a hash, and its transactions.
    Block(Hash),
    /// The sender's nonce at the block with a hash (EIP-1898).
    Count { sender: Address, at: Hash },
    /// A transaction's receipt.
    Receipt(Hash),
}

impl Read {
    pub fn method(&self) -> &'static str {
        match self {
            Read::Finalized | Read::Header(_) => "eth_getBlockByNumber",
            Read::HeaderOf(_) | Read::Block(_) => "eth_getBlockByHash",
            Read::Count { .. } => "eth_getTransactionCount",
            Read::Receipt(_) => "eth_getTransactionReceipt",
        }
    }

    /// The JSON-RPC params, as text.
    pub fn params(&self) -> String {
        let hex = fc_evm::to_hex;
        match self {
            Read::Finalized => r#"["finalized",false]"#.to_owned(),
            Read::Header(height) => format!(r#"["{height:#x}",false]"#),
            Read::HeaderOf(hash) => format!(r#"["{}",false]"#, hex(hash)),
            Read::Block(hash) => format!(r#"["{}",true]"#, hex(hash)),
            Read::Count { sender, at } => {
                format!(r#"["{}",{{"blockHash":"{}"}}]"#, hex(sender), hex(at))
            }
            Read::Receipt(hash) => format!(r#"["{}"]"#, hex(hash)),
        }
    }

    /// What `reply` says, the chain's own success (`{ result, source, trust,
    /// … }`), if a label may rest on it: verified, by Myotis, Colibri or a
    /// quorum of at least two endpoints that agree, and well formed. Only
    /// what a label uses of it is kept.
    pub fn answer(&self, reply: &JsValue) -> Answer {
        if !is_evidence(reply) {
            return Answer::Unusable;
        }
        let Some(result) = reply.get("result") else {
            return Answer::Unusable;
        };
        match self {
            Read::Finalized | Read::Header(_) | Read::HeaderOf(_) => {
                header(result).map(Answer::Header)
            }
            Read::Block(_) => block(result),
            Read::Count { .. } => quantity(result).map(Answer::Count),
            Read::Receipt(_) if matches!(result, JsValue::Null) => Some(Answer::Receipt(None)),
            Read::Receipt(_) => receipt(result).map(|found| Answer::Receipt(Some(found))),
        }
        .unwrap_or(Answer::Unusable)
    }
}

/// What a read gave.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Answer {
    /// Nothing: it failed, or nobody verified it, or it isn't well formed.
    Unusable,
    Header(Header),
    Block(Header, Vec<Spent>),
    Count(u64),
    /// None: verifiably, there is no receipt.
    Receipt(Option<Receipt>),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Header {
    pub number: u64,
    pub hash: Hash,
    pub parent: Hash,
}

/// A block's transaction: who spent which nonce with it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Spent {
    /// None if it can't be read.
    pub hash: Option<Hash>,
    pub from: Address,
    pub nonce: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Receipt {
    pub transaction: Hash,
    pub from: Address,
    pub block: u64,
    pub block_hash: Hash,
    pub succeeded: bool,
}

/// `isVerifiedEvidence`.
fn is_evidence(reply: &JsValue) -> bool {
    let text = |value: Option<&JsValue>| value.and_then(JsValue::as_str).map(str::to_owned);
    let Some(trust) = reply.get("trust") else {
        return false;
    };
    let (source, method) = (text(reply.get("source")), text(trust.get("method")));
    if text(trust.get("level")).as_deref() != Some("verified") || source != method {
        return false;
    }
    match method.as_deref() {
        Some("myotis" | "colibri") => true,
        Some("quorum") => trust.get("quorum").is_some_and(|quorum| {
            matches!(quorum.get("achieved"), Some(JsValue::Bool(true)))
                && matches!(quorum.get("m"), Some(JsValue::Number(agreed)) if *agreed >= 2.0)
        }),
        _ => false,
    }
}

fn bytes<const N: usize>(value: Option<&JsValue>) -> Option<[u8; N]> {
    let text = value?.as_str()?;
    fc_evm::parse_bytes(text.starts_with("0x").then_some(text)?, "bytes")
        .ok()?
        .try_into()
        .ok()
}

/// A JSON-RPC quantity of up to 32 bytes. One past 64 bits reads as the
/// largest, which is past every height and nonce there is.
fn quantity(value: &JsValue) -> Option<u64> {
    let digits = value.as_str()?.strip_prefix("0x")?;
    if digits.is_empty() || digits.len() > 64 || !digits.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    Some(u64::from_str_radix(digits, 16).unwrap_or(u64::MAX))
}

fn header(value: &JsValue) -> Option<Header> {
    Some(Header {
        number: quantity(value.get("number")?).filter(|number| *number <= MAX_HEIGHT)?,
        hash: bytes(value.get("hash"))?,
        parent: bytes(value.get("parentHash"))?,
    })
}

fn block(value: &JsValue) -> Option<Answer> {
    let transactions = value.get("transactions")?.as_array()?;
    if transactions.len() > MAX_BLOCK_TRANSACTIONS {
        return None;
    }
    // One without a sender or a nonce is nobody's spending of a nonce.
    let spent = transactions.iter().filter_map(|tx| {
        Some(Spent {
            hash: bytes(tx.get("hash")),
            from: bytes(tx.get("from"))?,
            nonce: quantity(tx.get("nonce")?)?,
        })
    });
    Some(Answer::Block(header(value)?, spent.collect()))
}

fn receipt(value: &JsValue) -> Option<Receipt> {
    Some(Receipt {
        transaction: bytes(value.get("transactionHash"))?,
        from: bytes(value.get("from"))?,
        block: quantity(value.get("blockNumber")?)?,
        block_hash: bytes(value.get("blockHash"))?,
        succeeded: match quantity(value.get("status")?)? {
            0 => false,
            1 => true,
            _ => return None,
        },
    })
}

/// The finalized chain's headers, each verified by the hash its child names,
/// from a finalized block down. At most [`MAX_DEPTH`] and one of them.
#[derive(Debug, Default)]
pub struct Headers(BTreeMap<u64, Header>);

impl Headers {
    fn highest(&self) -> Option<Header> {
        self.0.last_key_value().map(|(_, header)| *header)
    }

    fn lowest(&self) -> Option<Header> {
        self.0.first_key_value().map(|(_, header)| *header)
    }

    /// `finalized` alone: nothing known links to it.
    fn begin(&mut self, finalized: Header) {
        self.0.clear();
        self.add(finalized);
    }

    fn add(&mut self, header: Header) {
        self.0.insert(header.number, header);
    }

    /// How many are kept.
    pub fn len(&self) -> usize {
        self.0.len()
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

/// The finalized block where a payment's nonce was last seen unused, so the
/// block that used it is above.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Bracket {
    pub number: u64,
    pub hash: Hash,
}

/// What a label is read for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Subject {
    pub sender: Address,
    pub nonce: u64,
    /// Every transaction signed for the payment.
    pub hashes: Vec<Hash>,
}

/// How a payment ended, at the finalized block `block`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum End {
    Paid(Hash),
    Failed(Hash),
    /// Another transaction used its nonce, perhaps this very payment signed
    /// elsewhere.
    Taken,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Label {
    Ended { end: End, block: u64 },
    Held(Seen),
}

/// The sender's verified nonce at a finalized block.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NonceAt {
    pub block: u64,
    pub hash: Hash,
    /// It is past the payment's.
    pub used: bool,
}

/// A label, and what its reads leave for the next.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Found {
    pub label: Label,
    /// None if it couldn't be read.
    pub nonce: Option<NonceAt>,
    /// The bracket to keep: moved up, as it was, or dropped.
    pub bracket: Option<Bracket>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Next {
    /// It needs each of these answered.
    Read(Vec<Read>),
    Done(Found),
}

/// Why a label isn't there yet.
enum Stop {
    Need(Vec<Read>),
    Held(Seen),
}

const UNKNOWN: Stop = Stop::Held(Seen::Unknown);
const TOO_DEEP: Stop = Stop::Held(Seen::Unverifiable);

/// One label being read (`readLabel`).
#[derive(Debug)]
pub struct Reading {
    of: Subject,
    bracket: Option<Bracket>,
    answers: BTreeMap<Read, Answer>,
    /// The headers from a new F down towards the ones verified before.
    above: Headers,
    /// The lowest height of the lot of headers asked for last.
    lot: Option<u64>,
}

impl Reading {
    pub fn new(of: Subject, bracket: Option<Bracket>) -> Self {
        Reading {
            of,
            bracket,
            answers: BTreeMap::new(),
            above: Headers::default(),
            lot: None,
        }
    }

    pub fn answered(&mut self, read: Read, answer: Answer) {
        self.answers.insert(read, answer);
    }

    /// The label, or what else it needs. Called once every read asked for
    /// has its answer.
    pub fn next(&mut self, headers: &mut Headers) -> Next {
        let mut found = Found {
            label: Label::Held(Seen::Unknown),
            nonce: None,
            bracket: self.bracket,
        };
        found.label = match self.label(headers, &mut found) {
            Ok(label) => label,
            Err(Stop::Held(seen)) => Label::Held(seen),
            Err(Stop::Need(reads)) => return Next::Read(reads),
        };
        Next::Done(found)
    }

    fn read(&self, read: Read) -> Result<&Answer, Stop> {
        self.answers
            .get(&read)
            .ok_or_else(|| Stop::Need(vec![read]))
    }

    fn label(&mut self, headers: &mut Headers, found: &mut Found) -> Result<Label, Stop> {
        // The finalized block, and the verified chain below it.
        let Answer::Header(finalized) = *self.read(Read::Finalized)? else {
            return Err(UNKNOWN);
        };
        self.anchor(headers, finalized)?;

        // The sender's nonce there, by its hash.
        let used = self.past_at(finalized.hash)?;
        found.nonce = Some(NonceAt {
            block: finalized.number,
            hash: finalized.hash,
            used,
        });
        // The bracket moves up, never down to an older finalized block.
        let before = found.bracket;
        if !used && before.is_none_or(|bracket| bracket.number <= finalized.number) {
            found.bracket = Some(Bracket {
                number: finalized.number,
                hash: finalized.hash,
            });
        }

        // A receipt of its own, in a block of the finalized chain.
        for hash in self.of.hashes.clone() {
            let receipt = match self.read(Read::Receipt(hash))? {
                Answer::Receipt(None) => continue,
                Answer::Receipt(Some(receipt))
                    if receipt.transaction == hash && receipt.from == self.of.sender =>
                {
                    *receipt
                }
                _ => return Err(UNKNOWN),
            };
            if self.hash_at(headers, finalized, receipt.block)? != receipt.block_hash {
                return Err(UNKNOWN);
            }
            if !used {
                // Evidence that disagrees moves nothing.
                found.bracket = before;
                return Err(UNKNOWN);
            }
            return Ok(Label::Ended {
                end: if receipt.succeeded {
                    End::Paid(hash)
                } else {
                    End::Failed(hash)
                },
                block: finalized.number,
            });
        }
        if !used {
            return Ok(Label::Held(Seen::Absent));
        }

        // Its nonce is used, by none of its receipts: the block that used
        // it, above the bracket if that verifies, and the transaction there.
        let mut from = None;
        if let Some(bracket) = found.bracket {
            from = self.verified(headers, finalized, bracket)?;
            if from.is_none() {
                found.bracket = None;
            }
        }
        let height = self.used_at(headers, finalized, from)?;
        let hash = self.hash_at(headers, finalized, height)?;
        let Answer::Block(header, spent) = self.read(Read::Block(hash))? else {
            return Err(UNKNOWN);
        };
        if header.number != height || header.hash != hash {
            return Err(UNKNOWN);
        }
        // Exactly one transaction uses a nonce. An answer that names two, or
        // none by its hash, says nothing.
        let mut by = spent
            .iter()
            .filter(|tx| tx.from == self.of.sender && tx.nonce == self.of.nonce);
        let (Some(Spent { hash: Some(by), .. }), None) = (by.next(), by.next()) else {
            return Err(UNKNOWN);
        };
        if self.of.hashes.contains(by) {
            // Its own: the nodes that gave no receipt lag.
            return Ok(Label::Held(Seen::Included));
        }
        Ok(Label::Ended {
            end: End::Taken,
            block: finalized.number,
        })
    }

    /// Whether the sender's nonce is past the payment's at the block `at`.
    fn past_at(&self, at: Hash) -> Result<bool, Stop> {
        let sender = self.of.sender;
        match self.read(Read::Count { sender, at })? {
            Answer::Count(count) => Ok(*count > self.of.nonce),
            _ => Err(UNKNOWN),
        }
    }

    /// `anchor`: the verified chain extended up to F, if F links to it, or F
    /// found on it.
    fn anchor(&mut self, headers: &mut Headers, finalized: Header) -> Result<(), Stop> {
        let Some(top) = headers.highest() else {
            headers.begin(finalized);
            return Ok(());
        };
        if finalized.number > top.number {
            if finalized.number - top.number > MAX_DEPTH {
                headers.begin(finalized);
                return Ok(());
            }
            let mut above = std::mem::take(&mut self.above);
            if above.is_empty() {
                above.begin(finalized);
            }
            let walked = self.walk(&mut above, top.number + 1);
            self.above = above;
            walked?;
            if self.above.lowest().map(|lowest| lowest.parent) != Some(top.hash) {
                // The finalized chain doesn't fork: one of the two is wrong,
                // and neither is trusted against the other.
                return Err(UNKNOWN);
            }
            headers.0.append(&mut self.above.0);
            headers.0 = headers
                .0
                .split_off(&finalized.number.saturating_sub(MAX_DEPTH));
            return Ok(());
        }
        if top.number - finalized.number > MAX_DEPTH {
            return Err(TOO_DEEP);
        }
        self.walk(headers, finalized.number)?;
        match headers.0.get(&finalized.number) {
            Some(known) if known.hash == finalized.hash => Ok(()),
            _ => Err(UNKNOWN),
        }
    }

    /// `walkDown`: the headers below the lowest verified, down to `height`,
    /// each with the hash its child names. They are asked for by height, a
    /// lot at a time, and one that isn't the child's parent again by its
    /// hash. What is verified stays so, whatever comes after.
    fn walk(&mut self, headers: &mut Headers, height: u64) -> Result<(), Stop> {
        while let Some(child) = headers.lowest().filter(|child| child.number > height) {
            let Some(low) = self.lot else {
                let low = child.number.saturating_sub(WALK_CHUNK).max(height);
                self.lot = Some(low);
                return Err(Stop::Need(
                    (low..child.number).rev().map(Read::Header).collect(),
                ));
            };
            let number = child.number - 1;
            let is_parent = |answer: &Answer| match answer {
                Answer::Header(header)
                    if header.number == number && header.hash == child.parent =>
                {
                    Some(*header)
                }
                _ => None,
            };
            let by_number = self.answers.remove(&Read::Header(number));
            let parent = match by_number.as_ref().and_then(is_parent) {
                Some(parent) => parent,
                None => {
                    let by_hash = is_parent(self.read(Read::HeaderOf(child.parent))?);
                    self.answers.remove(&Read::HeaderOf(child.parent));
                    by_hash.ok_or(UNKNOWN)?
                }
            };
            headers.add(parent);
            if number == low {
                self.lot = None;
            }
        }
        Ok(())
    }

    /// The verified hash at `height`.
    fn hash_at(
        &mut self,
        headers: &mut Headers,
        finalized: Header,
        height: u64,
    ) -> Result<Hash, Stop> {
        self.header_at(headers, finalized, height)
            .map(|header| header.hash)
    }

    fn header_at(
        &mut self,
        headers: &mut Headers,
        finalized: Header,
        height: u64,
    ) -> Result<Header, Stop> {
        if height > finalized.number {
            // It is on chain, not final yet.
            return Err(Stop::Held(Seen::Included));
        }
        let top = headers.highest().map_or(finalized.number, |top| top.number);
        if top.max(finalized.number) - height > MAX_DEPTH {
            return Err(TOO_DEEP);
        }
        self.walk(headers, height)?;
        headers.0.get(&height).copied().ok_or(UNKNOWN)
    }

    /// A probe's verified hash. It may be one below the deepest header, whose
    /// hash that one names: a bound for the search, never evidence.
    fn probe(
        &mut self,
        headers: &mut Headers,
        finalized: Header,
        height: u64,
    ) -> Result<Hash, Stop> {
        if finalized.number.checked_sub(height) == Some(MAX_DEPTH + 1) {
            return self
                .header_at(headers, finalized, height + 1)
                .map(|header| header.parent);
        }
        self.hash_at(headers, finalized, height)
    }

    /// The bracket's height, if its hash is the verified one there. None if
    /// it isn't, or can't be looked at; a failed read keeps the bracket.
    fn verified(
        &mut self,
        headers: &mut Headers,
        finalized: Header,
        bracket: Bracket,
    ) -> Result<Option<u64>, Stop> {
        if bracket.number >= finalized.number {
            return Ok(None);
        }
        match self.probe(headers, finalized, bracket.number) {
            Ok(hash) => Ok((hash == bracket.hash).then_some(bracket.number)),
            Err(Stop::Held(Seen::Unverifiable)) => Ok(None),
            Err(stop) => Err(stop),
        }
    }

    /// `usedAt`: the height of the block that used the nonce, the lowest
    /// where the sender's is past it. A binary search between `from`, where
    /// it isn't, and F; without one, in growing steps down from F first.
    fn used_at(
        &mut self,
        headers: &mut Headers,
        finalized: Header,
        from: Option<u64>,
    ) -> Result<u64, Stop> {
        let deepest = finalized.number.saturating_sub(MAX_DEPTH + 1);
        let mut above = finalized.number;
        let mut step = 1;
        let mut below = match from {
            Some(from) => from,
            None => loop {
                let probe = above.saturating_sub(step).max(deepest);
                if probe >= above {
                    return Err(TOO_DEEP);
                }
                let at = self.probe(headers, finalized, probe)?;
                if !self.past_at(at)? {
                    break probe;
                }
                above = probe;
                step *= 2;
            },
        };
        while above - below > 1 {
            let middle = below + (above - below) / 2;
            let at = self.probe(headers, finalized, middle)?;
            if self.past_at(at)? {
                above = middle;
            } else {
                below = middle;
            }
        }
        Ok(above)
    }
}
