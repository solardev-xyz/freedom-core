//! The account list file (freedom-browser #1037): every account's name and
//! address, with what it takes to bring it back on another computer or
//! after a reinstall, and never a key. Main writes one and reads one
//! (`wallet/account-list.js`); what may be taken from one is decided here:
//! [`parse`], its `parseAccountList`'s rule for the file's `accounts`, and
//! [`VaultMeta::import_accounts`], `identity-manager.js`'s
//! `planAccountListImport`.
//!
//! What differs from the reference:
//! - A Safe's address is checked here, by the caller's [`Vault`], where the
//!   reference takes main's word for it (`safeChecks`).
//! - An import that would leave the file too large to read back
//!   ([`vault_meta::MAX_FILE_BYTES`]) is refused: the reference has no limit.
//! - An ICAP address past 2^160 names no account, and isn't a list's: the
//!   reference takes it as the 41 hex digits `getAddress` gives.

use fc_evm::checksum_address;
use fc_json::{JsString, JsValue};

use crate::address::value_address_bytes;
use crate::js;
use crate::vault_meta::{
    self, Changed, Failed, LEDGER, MNEMONIC, REMOTE, Refusal, SAFE, VaultMeta, is_hardware_index,
    next_hardware_index, string, type_of, usable_index, wallet_list,
};

/// The refusal of a file that isn't a whole, valid list, and its code.
pub const INVALID: &str = "This file isn't an account list from Freedom";
pub const INVALID_CODE: &str = "INVALID_ACCOUNT_LIST";

/// The refusal of an import the file has no room for.
pub const NO_ROOM: &str = "Your wallet's list has no room for these accounts";

/// The most accounts a list holds.
pub const MAX_ACCOUNTS: usize = 1000;
/// The longest name the wallet's name fields take, in code points.
const MAX_NAME_LENGTH: usize = 32;
/// The largest uint256 has 78 digits.
const MAX_SALT_DIGITS: usize = 78;

/// A list's account, checked.
#[derive(Debug, Clone, PartialEq)]
pub struct Account {
    /// Trimmed, at most 32 code points, not empty.
    pub name: JsString,
    /// Checksummed.
    pub address: String,
    pub kind: Kind,
}

#[derive(Debug, Clone, PartialEq)]
pub enum Kind {
    /// At `path`, canonical; none at one that holds another of Freedom's
    /// keys.
    Mnemonic {
        path: Option<String>,
    },
    Ledger,
    Remote,
    Safe(Safe),
}

/// A Safe's init parameters, its owners by address.
#[derive(Debug, Clone, PartialEq)]
pub struct Safe {
    /// Checksummed, no two alike.
    pub owners: Vec<String>,
    pub threshold: usize,
    /// 1 to 78 decimal digits.
    pub salt_nonce: String,
}

/// Why no account may sit on a path.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PathError {
    Malformed,
    /// Freedom uses the key there for something else.
    Reserved,
}

/// What an import asks of the vault, the caller's.
pub trait Vault {
    type Error;
    fn unlocked(&self) -> bool;
    /// The address at a canonical path, the vault unlocked.
    fn address_at(&self, path: &str) -> Result<String, Self::Error>;
    /// The address that follows from a Safe's parameters, checksummed; none
    /// for parameters no Safe has.
    fn safe_address(&self, safe: &Safe) -> Option<String>;
}

impl Kind {
    fn type_name(&self) -> &'static str {
        match self {
            Kind::Mnemonic { .. } => MNEMONIC,
            Kind::Ledger => LEDGER,
            Kind::Remote => REMOTE,
            Kind::Safe(_) => SAFE,
        }
    }
}

/// `parseName(value)`.
pub(crate) fn name(value: Option<&JsValue>) -> Option<JsString> {
    let trimmed = js::trim(value?.as_js_string()?);
    let mut cut = Vec::new();
    let mut buffer = [0; 2];
    // `Array.from`: code points, a lone surrogate one of them.
    for decoded in char::decode_utf16(trimmed.units()).take(MAX_NAME_LENGTH) {
        match decoded {
            Ok(c) => cut.extend_from_slice(c.encode_utf16(&mut buffer)),
            Err(lone) => cut.push(lone.unpaired_surrogate()),
        }
    }
    let name = js::trim(&JsString::from_units(&cut));
    (!name.is_empty()).then_some(name)
}

/// `parseAddress(value)`.
fn address(value: Option<&JsValue>) -> Option<String> {
    value_address_bytes(value?).map(|bytes| checksum_address(&bytes))
}

/// `parseSafe(entry)`: one of the two presets Freedom creates.
fn safe(entry: &JsValue) -> Option<Safe> {
    let owners = entry
        .get("owners")?
        .as_array()?
        .iter()
        .map(|owner| address(Some(owner)))
        .collect::<Option<Vec<_>>>()?;
    if owners
        .iter()
        .enumerate()
        .any(|(i, owner)| owners[..i].contains(owner))
    {
        return None;
    }
    let threshold = [(2, 1), (3, 2)].into_iter().find_map(|(of, threshold)| {
        (owners.len() == of && js::equals_number(entry.get("threshold"), threshold as f64))
            .then_some(threshold)
    })?;
    let salt_nonce = entry.get("saltNonce")?.as_str()?;
    if !(1..=MAX_SALT_DIGITS).contains(&salt_nonce.len())
        || !salt_nonce.bytes().all(|byte| byte.is_ascii_digit())
    {
        return None;
    }
    Some(Safe {
        owners,
        threshold,
        salt_nonce: salt_nonce.to_owned(),
    })
}

/// `parseAccount(entry)`.
fn account(entry: &JsValue, path: &impl Fn(&str) -> Result<String, PathError>) -> Option<Account> {
    if !matches!(entry, JsValue::Object(_)) {
        return None;
    }
    let kind = entry.get("type")?.as_str()?;
    let name = name(entry.get("name"))?;
    let address = address(entry.get("address"))?;
    let kind = match kind {
        MNEMONIC => {
            let text = entry.get("path")?.as_js_string()?;
            if !text.is_well_formed() {
                return None;
            }
            match path(text.as_str()) {
                Ok(path) => Kind::Mnemonic { path: Some(path) },
                Err(PathError::Reserved) => Kind::Mnemonic { path: None },
                Err(PathError::Malformed) => return None,
            }
        }
        LEDGER => Kind::Ledger,
        REMOTE => Kind::Remote,
        SAFE => Kind::Safe(safe(entry)?),
        _ => return None,
    };
    Some(Account {
        name,
        address,
        kind,
    })
}

/// `parseAccountList(text)`'s rule for the list's `accounts`: every one of
/// them, or none if any isn't whole and valid, so a damaged file never
/// half-imports. `path` makes one canonical.
pub fn parse(
    accounts: &JsValue,
    path: impl Fn(&str) -> Result<String, PathError>,
) -> Result<Vec<Account>, Refusal> {
    let refused = || Refusal::coded(INVALID, INVALID_CODE);
    let entries = accounts.as_array().ok_or_else(refused)?;
    if !(1..=MAX_ACCOUNTS).contains(&entries.len()) {
        return Err(refused());
    }
    let accounts = entries
        .iter()
        .map(|entry| account(entry, &path))
        .collect::<Option<Vec<_>>>()
        .ok_or_else(refused)?;
    let by_address = Positions::of(&accounts);
    if by_address.0.len() != accounts.len() {
        return Err(refused());
    }
    // Freedom never lets a Safe own another Safe.
    let owns_safe = accounts.iter().any(|account| match &account.kind {
        Kind::Safe(safe) => safe.owners.iter().any(|owner| {
            by_address
                .get(owner)
                .and_then(|at| accounts.get(at))
                .is_some_and(|owner| matches!(owner.kind, Kind::Safe(_)))
        }),
        _ => false,
    });
    if owns_safe {
        return Err(refused());
    }
    Ok(accounts)
}

/// Where each address is in a list, in any case; the last where several
/// are.
struct Positions(std::collections::BTreeMap<Vec<u16>, usize>);

impl Positions {
    fn of(accounts: &[Account]) -> Self {
        Positions(
            accounts
                .iter()
                .enumerate()
                .map(|(at, account)| (key(&account.address), at))
                .collect(),
        )
    }

    /// Of a wallet list's accounts ([`VaultMeta::listed`]).
    fn listed(listed: &[JsValue]) -> Self {
        Positions(
            listed
                .iter()
                .enumerate()
                .filter_map(|(at, wallet)| {
                    let address = wallet.get("address")?.as_js_string()?;
                    Some((js::lowercase(address), at))
                })
                .collect(),
        )
    }

    fn get(&self, address: &str) -> Option<usize> {
        self.0.get(&key(address)).copied()
    }

    fn set(&mut self, address: &str, at: usize) {
        self.0.insert(key(address), at);
    }
}

fn key(address: &str) -> Vec<u16> {
    js::lowercase(&JsString::from(address))
}

/// `m/44'/60'/{n}'/0/0`'s `n`: Freedom's own scheme, where a recovery-phrase
/// account's index is its BIP-44 account.
fn scheme_account(path: &str) -> Option<f64> {
    path.strip_prefix("m/44'/60'/")?
        .strip_suffix("'/0/0")
        .filter(|digits| digits.bytes().all(|byte| byte.is_ascii_digit()))?
        .parse()
        .ok()
}

/// What an import does with an account, and why it is left out.
type Skip = &'static str;
const LOCKED: Skip = "locked";

/// `planAccountListImport`, on copies of the list.
struct Plan<'a, V> {
    vault: &'a V,
    accounts: &'a [Account],
    in_file: Positions,
    wallets: Vec<JsValue>,
    listed: Positions,
    next_index: f64,
    rows: Vec<JsValue>,
    skipped: Vec<Option<Skip>>,
    changed: bool,
}

fn row(kind: &str, account: &Account) -> JsValue {
    let mut row = JsValue::Object(Vec::new());
    row.set("kind", string(kind));
    row.set("name", JsValue::String(account.name.clone()));
    row.set("address", string(&account.address));
    row.set("type", string(account.kind.type_name()));
    if let Kind::Safe(safe) = &account.kind {
        row.set("threshold", JsValue::Number(safe.threshold as f64));
        row.set("ownerCount", JsValue::Number(safe.owners.len() as f64));
    }
    row
}

impl<V: Vault> Plan<'_, V> {
    /// An account the list has: it takes the file's name.
    fn keep(&mut self, account: &Account, at: usize) -> JsValue {
        let Some(record) = self.wallets.get_mut(at) else {
            return JsValue::Null;
        };
        let was = record.get("name").cloned();
        let file = JsValue::String(account.name.clone());
        let same = matches!(&was, Some(JsValue::String(name)) if *name == account.name);
        let mut row = JsValue::Object(Vec::new());
        row.set("kind", string(if same { "same" } else { "rename" }));
        row.set("name", file.clone());
        row.set("address", string(&account.address));
        row.set("type", type_of(record));
        if js::equals_str(record.get("type"), SAFE) {
            row.set(
                "threshold",
                record
                    .get("threshold")
                    .cloned()
                    .unwrap_or(JsValue::Undefined),
            );
            let owners = record.get("owners").and_then(JsValue::as_array);
            row.set(
                "ownerCount",
                JsValue::Number(owners.map_or(0, <[JsValue]>::len) as f64),
            );
        }
        if !same {
            row.set("from", was.unwrap_or(JsValue::Undefined));
            record.set("name", file);
            self.changed = true;
        }
        row
    }

    fn skip(&mut self, position: usize, account: &Account, reason: Skip) -> JsValue {
        if let Some(skipped) = self.skipped.get_mut(position) {
            *skipped = Some(reason);
        }
        let mut row = row("skip", account);
        row.set("reason", string(reason));
        row
    }

    fn add(&mut self, account: &Account, record: JsValue) -> JsValue {
        self.listed.set(&account.address, self.wallets.len());
        self.wallets.push(record);
        self.changed = true;
        row("add", account)
    }

    /// The next hardware index, never one handed out already: none past
    /// `Number.MAX_SAFE_INTEGER` (a counter edited by hand), where the next
    /// index is the same double.
    fn take_index(&mut self) -> Result<JsValue, Refusal> {
        let index = usable_index(self.next_index)?;
        self.next_index = index + 1.0;
        Ok(JsValue::Number(index))
    }

    /// A recovery-phrase account: added when the unlocked vault gives that
    /// address at that path.
    fn mnemonic(
        &mut self,
        position: usize,
        account: &Account,
        path: Option<&str>,
    ) -> Result<JsValue, Failed<V::Error>> {
        // Checked first so it reads the same while locked.
        let Some(path) = path else {
            return Ok(self.skip(position, account, "reserved-path"));
        };
        if !self.vault.unlocked() {
            return Ok(self.skip(position, account, LOCKED));
        }
        if key(&self.vault.address_at(path).map_err(Failed::Derive)?) != key(&account.address) {
            return Ok(self.skip(position, account, "not-from-seed"));
        }
        // On Freedom's own scheme the record goes back to its own index, as
        // `add_mnemonic` would have made it; anything else, or an index
        // already in use here, is an account at a path in the hardware
        // range.
        let own = scheme_account(path).map(JsValue::Number).filter(|index| {
            !is_hardware_index(Some(index))
                && !self.wallets.iter().any(|wallet| {
                    wallet
                        .get("index")
                        .is_some_and(|i| js::same_value_zero(i, index))
                })
        });
        let mut record = JsValue::Object(Vec::new());
        let at_path = own.is_none();
        let index = match own {
            Some(index) => index,
            None => self.take_index().map_err(Failed::Refused)?,
        };
        record.set("index", index);
        record.set("name", JsValue::String(account.name.clone()));
        record.set("address", string(&account.address));
        if at_path {
            record.set("type", string(MNEMONIC));
            record.set("path", string(path));
        }
        Ok(self.add(account, record))
    }

    /// A Safe: added when every owner is listed, or added by this same
    /// import, and its address follows from them.
    fn safe(
        &mut self,
        position: usize,
        account: &Account,
        safe: &Safe,
    ) -> Result<JsValue, Refusal> {
        let owners: Vec<Option<usize>> = safe
            .owners
            .iter()
            .map(|owner| self.listed.get(owner))
            .collect();
        let record = |at: &usize| self.wallets.get(*at);
        let found: Vec<&JsValue> = owners.iter().flatten().filter_map(record).collect();
        if found
            .iter()
            .any(|owner| js::equals_str(owner.get("type"), SAFE))
        {
            return Ok(self.skip(position, account, "owner-is-safe"));
        }
        let missing: Vec<&String> = safe
            .owners
            .iter()
            .zip(&owners)
            .filter(|(_, at)| at.is_none())
            .map(|(owner, _)| owner)
            .collect();
        if !missing.is_empty() {
            let in_file = |owner: &str| self.in_file.get(owner);
            let named = missing.iter().map(|owner| {
                let name = in_file(owner)
                    .and_then(|at| self.accounts.get(at))
                    .map_or(JsValue::Null, |account| {
                        JsValue::String(account.name.clone())
                    });
                let mut entry = JsValue::Object(Vec::new());
                entry.set("name", name);
                entry.set("address", string(owner));
                entry
            });
            let named = JsValue::Array(named.collect());
            // Owners that only wait for the vault are added once it is
            // unlocked: each one's own row was left out as locked, not for
            // a reason unlocking doesn't change.
            let waits = missing.iter().all(|owner| {
                in_file(owner).and_then(|at| self.skipped.get(at).copied().flatten())
                    == Some(LOCKED)
            });
            let reason = if waits { "owners-locked" } else { "owners" };
            let mut row = self.skip(position, account, reason);
            row.set("missingOwners", named);
            return Ok(row);
        }
        match self.vault.safe_address(safe) {
            Some(address) if key(&address) == key(&account.address) => {}
            Some(_) => return Ok(self.skip(position, account, "safe-mismatch")),
            None => return Ok(self.skip(position, account, "safe-unchecked")),
        }
        let member = |name: &str| {
            let of = |owner: &&JsValue| owner.get(name).cloned().unwrap_or(JsValue::Undefined);
            JsValue::Array(found.iter().map(of).collect())
        };
        let (indices, names) = (member("index"), member("name"));
        // A record from before addresses were stored: the Safe looks its
        // owners' addresses up in their records.
        for (at, owner) in owners.iter().flatten().zip(&safe.owners) {
            if let Some(record) = self.wallets.get_mut(*at)
                && !record.get("address").is_some_and(JsValue::truthy)
            {
                record.set("address", string(owner));
            }
        }
        let mut record = JsValue::Object(Vec::new());
        record.set("index", self.take_index()?);
        record.set("name", JsValue::String(account.name.clone()));
        record.set("address", string(&account.address));
        record.set("type", string(SAFE));
        record.set("owners", indices);
        record.set("threshold", JsValue::Number(safe.threshold as f64));
        record.set("saltNonce", string(&safe.salt_nonce));
        record.set("deployed", JsValue::Object(Vec::new()));
        let mut row = self.add(account, record);
        row.set("ownerNames", names);
        Ok(row)
    }
}

impl VaultMeta {
    /// `applyAccountListImport(accounts)`: the accounts of a list, taken
    /// into the wallet list, and a row for each, in the list's order.
    ///
    /// Accounts are matched by address. One already in the wallet list
    /// takes the file's name. One that isn't is added only when this
    /// computer can show the address is really that account's, because the
    /// list is shown and used as the user's own ([`Plan::mnemonic`],
    /// [`Plan::safe`]). A Ledger's or phone's is never added: only the device can show the
    /// address is its own. Nothing is ever removed.
    ///
    /// `listed` is the wallet list ([`VaultMeta::listed`]).
    pub fn import_accounts<V: Vault>(
        &mut self,
        accounts: &[Account],
        listed: &[JsValue],
        vault: &V,
    ) -> Result<Changed<Vec<JsValue>>, Failed<V::Error>> {
        let meta = self
            .value()
            .ok_or_else(|| Failed::Refused(Refusal::new(vault_meta::NO_VAULT)))?;
        let wallets = wallet_list(meta);
        let mut plan = Plan {
            vault,
            accounts,
            in_file: Positions::of(accounts),
            next_index: next_hardware_index(meta, &wallets),
            wallets,
            listed: Positions::listed(listed),
            rows: vec![JsValue::Null; accounts.len()],
            skipped: vec![None; accounts.len()],
            changed: false,
        };
        // Safes last, so an owner added by this same import counts.
        let is_safe = |account: &Account| matches!(account.kind, Kind::Safe(_));
        for safes in [false, true] {
            for (position, account) in accounts.iter().enumerate() {
                if is_safe(account) != safes {
                    continue;
                }
                let row = match (plan.listed.get(&account.address), &account.kind) {
                    (Some(at), _) => plan.keep(account, at),
                    (None, Kind::Mnemonic { path }) => {
                        plan.mnemonic(position, account, path.as_deref())?
                    }
                    (None, Kind::Safe(safe)) => plan
                        .safe(position, account, safe)
                        .map_err(Failed::Refused)?,
                    (None, Kind::Ledger) => plan.skip(position, account, LEDGER),
                    (None, Kind::Remote) => plan.skip(position, account, REMOTE),
                };
                if let Some(slot) = plan.rows.get_mut(position) {
                    *slot = row;
                }
            }
        }
        let Plan {
            wallets,
            next_index,
            rows,
            changed,
            ..
        } = plan;
        if changed {
            let mut next = meta.clone();
            next.set("derivedWallets", JsValue::Array(wallets));
            next.set("nextHardwareWalletIndex", JsValue::Number(next_index));
            if next.stringify_pretty().len() > vault_meta::MAX_FILE_BYTES {
                return Err(Failed::Refused(Refusal::new(NO_ROOM)));
            }
            self.save(next);
        }
        Ok(Changed {
            value: rows,
            wrote: changed,
        })
    }
}
