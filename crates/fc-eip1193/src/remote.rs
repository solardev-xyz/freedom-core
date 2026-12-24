//! A desktop that signs and pays with this phone's wallets (design 0023):
//! what its session may ask, as which wallet, and on which network. The
//! answers are the dispatcher's, for a document only the core makes
//! ([`KEY`]).
//!
//! - **One session at a time,** in memory alone. A request under any other
//!   gets `4900`.
//! - **The wallet is the one the request names,** any the phone shows; a
//!   payment that names none is the connected wallet's. The session's entry
//!   ([`Sessions::entry`]) stands where a site's grant would, holds that
//!   wallet and nothing else, and so has no rule that could answer.
//! - **The network is the session's own** from its first switch on. Until then
//!   it is the one that typed data names, as a desktop switches for a payment
//!   only, and otherwise the app's.
//! - **One question at a time:** another is `-32002`.

use fc_json::JsValue;

use crate::send::quantity_of;
use crate::sign::{Shown, UNDEFINED, element, index_of, prop};
use crate::{Answer, Request, Step, World, strictly_equal, v8json};

/// The key of a session's document, which no page has.
pub const KEY: &str = "openlv://remote";

/// What a session is told without asking the user, or anyone.
const TOLD: [&str; 3] = ["eth_chainId", "net_version", "eth_accounts"];
/// What takes the session's one question.
const ASKED: [&str; 5] = [
    "eth_requestAccounts",
    "wallet_switchEthereumChain",
    "personal_sign",
    "eth_signTypedData_v4",
    "eth_sendTransaction",
];

/// `Number.MAX_SAFE_INTEGER`: a prompt has its network as a number.
const MAX_CHAIN_ID: u64 = (1 << 53) - 1;

const INVALID_PARAMS: i64 = -32602;
const UNSUPPORTED: i64 = 4200;
const BUSY: (i64, &str) = (-32002, "Another wallet request is already pending");
const NO_WALLET: &str = "This phone has no wallet with the address the request names";
/// The desktop shows it: the user adds networks on the phone themselves.
const NO_NETWORK: &str = "This phone doesn't have the network. Add it in Freedom's settings first";
const NO_SENDER: &str = "The transaction needs a sender address (from)";

/// The phone's sessions: the one there is, if any.
#[derive(Debug, Default)]
pub struct Sessions {
    opened: u64,
    session: Option<Session>,
}

#[derive(Debug)]
struct Session {
    number: u64,
    /// The network it switched to.
    chain: Option<u64>,
    /// The wallet the user connected.
    connected: Option<[u8; 20]>,
    /// The request that has its question, with the wallet it names.
    asked: Option<(u64, Option<[u8; 20]>)>,
}

impl Sessions {
    /// Opens a session in place of the one there is: its number, and the
    /// request the other may still have open.
    pub fn open(&mut self) -> (u64, Option<u64>) {
        self.opened += 1;
        let other = self.session.replace(Session {
            number: self.opened,
            chain: None,
            connected: None,
            asked: None,
        });
        (self.opened, other.and_then(Session::ends))
    }

    /// Ends session `number`, if it is the one there is: the request it may
    /// still have open.
    pub fn close(&mut self, number: u64) -> Option<u64> {
        self.session
            .take_if(|session| session.number == number)
            .and_then(Session::ends)
    }

    /// Session `number`'s `request`, as request `id`, on the world the app
    /// sends with the phone's own wallets in it. `open` says whether a
    /// request before it is still open.
    pub fn request(
        &mut self,
        number: u64,
        id: u64,
        request: &mut Request,
        open: impl FnOnce(u64) -> bool,
    ) -> Step {
        let Some(session) = self.session.as_mut().filter(|it| it.number == number) else {
            return Step::Answer(Answer::disconnected());
        };
        session
            .request(id, request, open)
            .unwrap_or_else(Step::Answer)
    }

    /// What stands for the site's grant while the session's question is
    /// open: the wallet its request names, by its number in `wallets` now.
    /// `None` once the phone no longer shows it.
    pub fn entry(&self, wallets: &[JsValue]) -> Option<JsValue> {
        let (_, account) = self.session.as_ref()?.asked?;
        grant(wallets, account?)
    }

    /// The user connected the wallet with number `account` in `wallets`:
    /// whether the session has it now. It goes by the address, so a number
    /// that comes to mean another wallet connects nothing.
    pub fn connect(&mut self, wallets: &[JsValue], account: u32) -> bool {
        let number = JsValue::Number(f64::from(account));
        let wallet = wallets
            .iter()
            .find(|wallet| strictly_equal(index_of(wallet), &number));
        let address = wallet.map(|wallet| Shown::of(wallet.get("address")));
        match (&mut self.session, address) {
            (Some(session), Some(Shown::Address(address))) => {
                session.connected = Some(address);
                true
            }
            _ => false,
        }
    }
}

impl Session {
    fn ends(self) -> Option<u64> {
        self.asked.map(|(id, _)| id)
    }

    fn request(
        &mut self,
        id: u64,
        request: &mut Request,
        open: impl FnOnce(u64) -> bool,
    ) -> Result<Step, Answer> {
        let method = request.method.as_str();
        if method == "wallet_addEthereumChain" {
            return Err(Answer::error(UNSUPPORTED, NO_NETWORK));
        }
        let asked = ASKED.contains(&method);
        if !asked && !TOLD.contains(&method) {
            return Err(Answer::unsupported());
        }
        if asked && self.asked.is_some_and(|(before, _)| open(before)) {
            return Err(Answer::error(BUSY.0, BUSY.1));
        }
        let account = self.account(request)?;
        if asked {
            self.asked = Some((id, account));
        }
        let chain = self.chain.or_else(|| match request.method.as_str() {
            "eth_signTypedData_v4" => named_chain(&element(request.params.as_ref(), 1)),
            _ => None,
        });
        request.world.chain = None;
        request.world.window_chain = chain.or(request.world.window_chain);
        let account = account.and_then(|account| grant(request.world.wallets(), account));
        Ok(match crate::start(request, Some(KEY), |_| account) {
            Step::Switch(switch) => {
                self.chain = Some(switch.chain_id());
                Step::Answer(switch.answer())
            }
            step => step,
        })
    }

    /// The wallet `request` is for: the one it names, which the phone must
    /// show, or the connected one.
    fn account(&self, request: &Request) -> Result<Option<[u8; 20]>, Answer> {
        let params = request.params.as_ref();
        let named = match request.method.as_str() {
            "personal_sign" => element(params, 1),
            "eth_signTypedData_v4" => element(params, 0),
            "eth_sendTransaction" => match element(params, 0).get("from").unwrap_or(&UNDEFINED) {
                JsValue::Null | JsValue::Undefined => {
                    return match self.connected {
                        Some(connected) => Ok(Some(connected)),
                        None => Err(Answer::error(INVALID_PARAMS, NO_SENDER)),
                    };
                }
                from => from.clone(),
            },
            _ => return Ok(self.connected),
        };
        match Shown::of(Some(&named)) {
            Shown::Address(address) if wallet_at(&request.world, address) => Ok(Some(address)),
            _ => Err(Answer::error(INVALID_PARAMS, NO_WALLET)),
        }
    }
}

/// The network `typed` data names in its domain. A form this doesn't read is
/// none, nor is a number that a prompt can't show exactly, and the data's view
/// then says that the two differ.
fn named_chain(typed: &JsValue) -> Option<u64> {
    let parsed = match typed {
        JsValue::String(text) => v8json::parse(text).ok()?,
        typed => typed.clone(),
    };
    let chain = quantity_of(parsed.get("domain")?.get("chainId")?).ok()??;
    let chain = chain.parse().ok()?;
    (1..=MAX_CHAIN_ID).contains(&chain).then_some(chain)
}

fn wallet_at(world: &World, address: [u8; 20]) -> bool {
    grant(world.wallets(), address).is_some()
}

/// A grant of the wallet at `address` alone, as the dispatcher reads one.
fn grant(wallets: &[JsValue], address: [u8; 20]) -> Option<JsValue> {
    let wallet = wallets
        .iter()
        .find(|wallet| Shown::of(wallet.get("address")) == Shown::Address(address))?;
    Some(JsValue::Object(vec![prop(
        "walletIndex",
        index_of(wallet).clone(),
    )]))
}
