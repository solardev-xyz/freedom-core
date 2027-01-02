//! `vault-meta.json`'s methods, `accounts.*` (design 0013,
//! "`vault-meta.json`"; PRF-5c-1): one per change `identity-manager.js`
//! makes, each through `fc-wallet-state`'s codec, in the identity
//! directory beside the vault.
//!
//! - **One writer per store.** Until `core.hello` names `vault_meta` in
//!   `store_moved`, main writes the file. The reads are served from it as
//!   main left it: an unreadable file reads as missing and stays where it
//!   is, and `accounts.list`'s first-list default is answered but not
//!   written. Every write answers `not_moved` (`data.store`) at admission,
//!   and nothing is written, renamed or removed.
//! - **Once moved** the core writes it alone, by 0001's single-file write
//!   (`fc_store::file::write_file`; a test build fails a step with
//!   `vault_meta:<step>` in `FREEDOM_CORED_TEST_GRANT_WRITE_FAIL`). It is
//!   read at each request. An unreadable file is renamed aside
//!   (`vault-meta.json.unreadable`) and logged, and the store reads as no
//!   file (`vault-meta-unreadable`); if the rename fails, the request fails
//!   `storage` and nothing writes the file. The core's temp files a crash
//!   left are removed when the store is named.
//! - **The vault queue.** Each request queues behind the vault's jobs, so it
//!   serializes with `vault.create` and `vault.import`, and runs on the
//!   event loop once it reaches the head: the loop holds the lock state the
//!   addresses are derived from, and the Safe approvals and dApp grants
//!   `accounts.remove` ends. The file's reads and writes run there, as 0012's
//!   grant files' do.
//! - **Refusals** are the reference's: `invalid_argument` with its message,
//!   and its `err.code` as `data.code` where it sets one.
//! - **A failed write** (the temp file's write, its fsync, the rename) is
//!   `storage` (`data.file: "vault_meta"`), and the file is as it was. A
//!   failed directory flush after the rename answers the change with
//!   `durable: false`.
//! - **`accounts.remove`:** the refusals, a Swarm feed's among them from
//!   main's `swarm_references`; for a Safe, every open Safe approval for
//!   its address ended, then its `safe-pending.json` entry cleared once
//!   `safe_pending` is moved (main's until then, which clears it after the
//!   answer); the account's dApp grants forgotten, as
//!   `approval.forget_account` forgets them; then the record removed. The
//!   forget comes before the record, where the reference forgets after and
//!   logs a failure (0013's `accounts-remove-forget-first`): a removed index
//!   is handed out again, so a grant left in the file would be the next
//!   account's after a restart. A forget that fails, `not_moved` for the
//!   dApp file included, refuses the removal with the account still there,
//!   and so does a clear that fails once `safe_pending` is moved. The
//!   answer is `durable: false` if any of the writes wasn't.
//! - **The core's own checks** (G20; 0013's "the core's own checks (0012)
//!   need to know an account's type"): once moved, [`Records`], the
//!   loop's snapshot of the file, gives an account's kind and address for
//!   `approval.issue`'s `phone`,
//!   `approval.check`'s `account_kind`, `x402.authorize`'s `device` and
//!   `phone.job`'s `address`, which refuse a claim that disagrees. Before
//!   the move main owns the file, and its word stands there, as before.
//! - **The expected signer** (design 0013, "The expected signer"): every
//!   path that picks an account by index resolves it as `accounts.resolve
//!   { index }` does ([`by_index`], [`Records::signer`]) and never takes
//!   the first record of an index another names too ([`Records::sole`],
//!   [`shared_index`]); a request's `expect: { address, kind }` is checked
//!   against it ([`expected`]), answered [`signer_changed`].
//! - **A Ledger's methods** (design 0016, "Accounts"; LDG-2's L3), once
//!   moved: `ledger.accounts`' check reads the records no device has
//!   matched from that snapshot ([`Records::ledger_checks`]), and keeps
//!   what the device answered on each ([`Op::LedgerChecked`]); `ledger.add`
//!   writes the record of the address the device showed
//!   ([`Op::LedgerAdd`]). Each end queues here like an `accounts.*` request,
//!   behind the vault's jobs, so no write meets a vault create's or
//!   import's.

use std::path::{Path, PathBuf};

use fc_approval::standing::AccountKind;
use fc_evm::checksum_address;
use fc_json::JsValue;
use fc_keys::{Secp256k1Key, WalletPath, WalletPathError};
use fc_ledger::LedgerPath;
use fc_protocol::error::{ErrorBody, ErrorCode};
use fc_safe::{Setup, parse_salt};
use fc_store::file::{Read, read_file, set_aside, set_aside_names, write_file};
use fc_store::fsx::{self, Done};
use fc_vault::state::VaultState;
use fc_wallet_state::account_list::{self, PathError};
use fc_wallet_state::value_address_bytes;
use fc_wallet_state::vault_meta::{
    self, Device, Failed, MnemonicAccount, Refusal, SafeParams, VaultMeta,
};
use serde_json::json;

use crate::approvals::Approvals;
use crate::safe_pending::{self, SafePending};
use crate::testhooks::GrantWrite;

/// The store's name in `store_moved`, `not_moved`'s `data.store`, a
/// storage error's `data.file`, and the write hook's.
pub const STORE: &str = "vault_meta";

/// The methods, in `core.hello`'s capability order.
pub const METHODS: &[&str] = &[
    "accounts.list",
    "accounts.meta",
    "accounts.active",
    "accounts.add_mnemonic",
    "accounts.preview_path",
    "accounts.add_at_path",
    "accounts.preview_import",
    "accounts.import",
    "accounts.add_ledger",
    "accounts.add_remote",
    "accounts.record_address_check",
    "accounts.add_safe",
    "accounts.mark_safe_deployed",
    "accounts.set_active",
    "accounts.rename",
    "accounts.set_hidden",
    "accounts.reorder",
    "accounts.remove",
    "accounts.resolve",
];

/// The methods served before the store is named: reads that write nothing
/// then.
const READS: &[&str] = &[
    "accounts.list",
    "accounts.meta",
    "accounts.active",
    "accounts.preview_path",
    "accounts.preview_import",
];

/// `previewWalletAtPath`'s refusal while the vault is locked, and
/// `addWalletAtPath`'s.
const UNLOCK_TO_PREVIEW: &str = "Vault must be unlocked to preview a wallet";
const UNLOCK_TO_ADD: &str = "Vault must be unlocked to create a new wallet";

/// What a request asks, its parameters checked at admission.
pub enum Op {
    List,
    Meta,
    Active,
    AddMnemonic {
        name: JsValue,
    },
    PreviewPath {
        path: JsValue,
    },
    AddAtPath {
        name: JsValue,
        path: JsValue,
    },
    /// An account list file's `accounts` (#1037): what importing them would
    /// do, or that done.
    Import {
        accounts: JsValue,
        preview: bool,
    },
    AddLedger {
        name: JsValue,
        address: JsValue,
        path: JsValue,
    },
    AddRemote {
        name: JsValue,
        address: JsValue,
    },
    RecordAddressCheck {
        device: Device,
        index: f64,
        matched: bool,
    },
    AddSafe {
        name: JsValue,
        address: JsValue,
        owners: JsValue,
        threshold: JsValue,
        salt_nonce: JsValue,
    },
    MarkSafeDeployed {
        index: f64,
        chain_id: f64,
    },
    /// `safe.create` (design 0016, SAFE-2): `createSafeAccount`, whose
    /// owners' addresses, salt and address the core resolves, draws and
    /// computes itself, then `addSafeWallet` as `accounts.add_safe`.
    CreateSafe {
        name: JsValue,
        owners: JsValue,
        threshold: JsValue,
    },
    SetActive {
        index: f64,
    },
    Rename {
        index: f64,
        name: JsValue,
    },
    /// An app's `accounts.set_hidden` and `accounts.reorder` (design 0021).
    SetHidden {
        index: f64,
        hidden: bool,
    },
    Reorder {
        indices: Vec<f64>,
    },
    Remove {
        index: f64,
        /// The origins of the Swarm feeds main found naming the account.
        swarm_origins: Vec<String>,
    },
    /// `accounts.resolve` (freedom-browser #1566): which account the core
    /// signs as, read only.
    Resolve {
        query: Query,
    },
    /// `ledger.accounts`' end (design 0016, D1): discovery's accounts, as
    /// answered, and each record the check read with the address the
    /// device holds at its path, for the store to keep.
    LedgerChecked {
        accounts: JsValue,
        checks: Vec<(LedgerCheck, [u8; 20])>,
    },
    /// `ledger.add`'s end, once moved: the record of the address the device
    /// showed at the path, as `addLedgerWallet` adds it (`matched`).
    LedgerAdd {
        name: JsValue,
        path: String,
        address: String,
    },
}

impl Op {
    fn writes(&self) -> bool {
        !matches!(
            self,
            Op::List
                | Op::Meta
                | Op::Active
                | Op::Resolve { .. }
                | Op::PreviewPath { .. }
                | Op::Import { preview: true, .. }
        )
    }

    /// The answer when the store can't keep the result: for discovery's
    /// check, its accounts with `mismatched` empty, as a failed check
    /// leaves it (`ipc.js:24–33`). Every other request answers its error.
    pub fn fallback(&self) -> Option<JsValue> {
        match self {
            Op::LedgerChecked { accounts, .. } => Some(discovery(accounts.clone(), Vec::new())),
            _ => None,
        }
    }
}

/// `ledger.accounts`' answer: `{ accounts, mismatched }`.
fn discovery(accounts: JsValue, mismatched: Vec<JsValue>) -> JsValue {
    let mut answer = JsValue::Object(Vec::new());
    answer.set("accounts", accounts);
    answer.set("mismatched", JsValue::Array(mismatched));
    answer
}

/// A Ledger record discovery's check reads (design 0016, D1): its index,
/// its path and address as the record holds them, and the path parsed.
#[derive(Debug, Clone)]
pub struct LedgerCheck {
    pub index: f64,
    pub path: JsValue,
    pub address: JsValue,
    pub at: LedgerPath,
}

/// The records discovery's check reads in `meta` (design 0016, D1):
/// `getLedgerRecordsToCheck`'s, those `account-checks.js` reads (a path
/// that is a non-empty string, an address that is a string), each at one of
/// the schemes' paths (deviation `path-strict`: the core reads no other), in
/// the wallet list's order, at most 20 (deviation `check-bound`).
fn ledger_checks(meta: &VaultMeta) -> Vec<LedgerCheck> {
    meta.ledger_records_to_check()
        .into_iter()
        .filter_map(|record| {
            let index = match record.get("index") {
                Some(JsValue::Number(index)) => *index,
                _ => return None,
            };
            let path = record.get("path")?.clone();
            let address = record.get("address")?.clone();
            address.as_js_string()?;
            let at = match &path {
                JsValue::String(text) if !text.is_empty() && text.is_well_formed() => {
                    LedgerPath::parse(text.as_str()).ok()?
                }
                _ => return None,
            };
            Some(LedgerCheck {
                index,
                path,
                address,
                at,
            })
        })
        .take(fc_ledger::MAX_CHECKS)
        .collect()
}

/// Whether the device holds a record's address: `account-checks.js`'s
/// comparison, the record's text in lower case against the device's.
fn device_holds(address: &JsValue, held: &[u8; 20]) -> bool {
    address
        .as_js_string()
        .is_some_and(|text| text.as_str().to_lowercase() == fc_evm::to_hex(held))
}

/// `vault-meta.json` in the identity directory, and whether it is moved.
pub struct Store {
    dir: PathBuf,
    moved: bool,
    owner: Owner,
}

/// Whose file it has to be.
enum Owner {
    /// Desktop's, which names no vault.
    Any,
    /// On a phone, the vault's with this fingerprint (design 0019, "A
    /// phone's vault methods"). `None`: there is no vault, and so no
    /// record.
    Vault(Option<String>),
    /// On a phone whose vault couldn't be read.
    Unknown,
}

fn invalid() -> ErrorBody {
    ErrorBody::new(ErrorCode::InvalidArgument, "Invalid parameters")
}

pub(crate) fn not_moved() -> ErrorBody {
    ErrorBody::new(
        ErrorCode::NotMoved,
        "main still writes vault-meta.json (vault_meta isn't in store_moved)",
    )
    .with_data(json!({ "store": STORE }))
}

pub(crate) fn storage(kind: &str) -> ErrorBody {
    ErrorBody::new(ErrorCode::Storage, "Storage error")
        .with_data(json!({ "kind": kind, "file": STORE }))
}

/// What an unlock on a phone leaves beside its vault (design 0019, "A
/// phone's vault methods"): metadata that names it. Run by a job, and no
/// `accounts.*` runs beside one.
///
/// - **With this wallet's `addresses`,** which its phrase gave, it names the
///   vault from now on: the vault was written anew, and the metadata beside
///   it got lost.
/// - **Otherwise,** or where there is none, or none that reads, the vault
///   gets its own, and what was there is renamed aside: the names and
///   accounts in it were another wallet's.
///
/// A flush that failed is only logged: what a power cut undoes then is
/// written again by the next unlock.
pub(crate) fn own_meta(
    dir: &std::path::Path,
    fingerprint: &str,
    addresses: &crate::vault::Addresses,
) -> std::io::Result<()> {
    let path = dir.join(vault_meta::FILE_NAME);
    let recorded = match read_file(&path, vault_meta::MAX_FILE_BYTES) {
        Read::Bytes(bytes) => VaultMeta::load(&bytes).ok(),
        Read::Missing | Read::Unreadable => None,
        Read::Failed(kind) => return Err(kind.into()),
    };
    let text = match recorded {
        Some(meta) if meta.is_of_vault(fingerprint) => return Ok(()),
        Some(mut meta) if meta.is_of_wallet(&addresses.user_wallet, &addresses.bee_wallet) => {
            crate::log::warn(
                "the vault opened beside metadata of this wallet's from another file of it",
                json!({}),
            );
            meta.set_vault_file(fingerprint);
            meta.text()
        }
        _ => {
            match set_aside(dir, vault_meta::FILE_NAME) {
                Err(e) if e.kind() != std::io::ErrorKind::NotFound => return Err(e),
                _ => {}
            }
            crate::log::warn(
                "the vault opened beside metadata that isn't its own: written anew",
                json!({}),
            );
            crate::vault::new_meta(false, addresses, Some(fingerprint)).ok()
        }
    }
    .ok_or_else(|| std::io::Error::other("the metadata's text"))?;
    if write_file(&path, text.as_bytes(), &GrantWrite(STORE))? == Done::NotDurable {
        crate::log::warn("vault-meta.json isn't flushed", json!({}));
    }
    Ok(())
}

/// Removes the metadata of a phone's vault that is gone, and what was
/// renamed aside, whatever is in them (design 0019, "Deleting a wallet"):
/// where there is no vault, the names and addresses in them are nobody's any
/// more. That is no part of the delete, so a failure is only logged, and
/// `vault.refresh` tries again.
pub(crate) fn forget_meta(dir: &std::path::Path) {
    for name in std::iter::once(vault_meta::FILE_NAME.to_owned())
        .chain(set_aside_names(vault_meta::FILE_NAME))
    {
        if let Err(e) = fsx::remove(&dir.join(name), || true) {
            crate::log::warn(
                "could not remove a deleted vault's metadata",
                json!({ "error": e.kind().to_string() }),
            );
        }
    }
}

/// The metadata, if it names the vault with this fingerprint as its own.
/// None where there is none, it is another's, or it doesn't read.
pub(crate) fn meta_of(
    dir: &std::path::Path,
    fingerprint: &str,
) -> std::io::Result<Option<VaultMeta>> {
    match read_file(&dir.join(vault_meta::FILE_NAME), vault_meta::MAX_FILE_BYTES) {
        Read::Bytes(bytes) => Ok(VaultMeta::load(&bytes)
            .ok()
            .filter(|meta| meta.is_of_vault(fingerprint))),
        Read::Missing | Read::Unreadable => Ok(None),
        // It may be this vault's.
        Read::Failed(kind) => Err(kind.into()),
    }
}

/// The reference's error: its message, and its code where it sets one.
fn refused(refusal: Refusal) -> ErrorBody {
    let body = ErrorBody::new(ErrorCode::InvalidArgument, refusal.message);
    match refusal.code {
        Some(code) => body.with_data(json!({ "code": code })),
        None => body,
    }
}

/// The request's members: an object holding only `allowed`, each with any
/// JSON value.
fn members(raw: Option<&str>, allowed: &[&str]) -> Result<JsValue, ErrorBody> {
    let value = fc_json::parse(raw.unwrap_or("{}")).map_err(|_| invalid())?;
    match &value {
        JsValue::Object(props) if props.iter().all(|(k, _)| allowed.iter().any(|a| k == *a)) => {
            Ok(value)
        }
        _ => Err(invalid()),
    }
}

/// A member as given, `undefined` when absent (`createDerivedWallet(name)`
/// called without one): the codec refuses what the reference refuses
/// (a missing address or path, a Safe's owners).
fn any(params: &JsValue, key: &str) -> JsValue {
    params.get(key).cloned().unwrap_or(JsValue::Undefined)
}

fn number(params: &JsValue, key: &str) -> Result<f64, ErrorBody> {
    match params.get(key) {
        Some(JsValue::Number(n)) => Ok(*n),
        _ => Err(invalid()),
    }
}

/// Each of `keys` present in the request spelled as a non-negative integer
/// (`1`, not `1.0` or `-0`), as `sign.*` reads an index (`as_u64`): a
/// question about who signs asks about an index signing would take.
fn integer_spelled(raw: Option<&str>, keys: &[&str]) -> Result<(), ErrorBody> {
    let value: serde_json::Value =
        serde_json::from_str(raw.unwrap_or("{}")).map_err(|_| invalid())?;
    if keys
        .iter()
        .filter_map(|key| value.get(key))
        .all(serde_json::Value::is_u64)
    {
        Ok(())
    } else {
        Err(invalid())
    }
}

/// `swarm_references`: the references main's feed store found, each an
/// object with its `origin`.
fn origins(params: &JsValue) -> Result<Vec<String>, ErrorBody> {
    let references = params
        .get("swarm_references")
        .and_then(JsValue::as_array)
        .ok_or_else(invalid)?;
    references
        .iter()
        .map(|reference| {
            reference
                .get("origin")
                .and_then(JsValue::as_js_string)
                .map(|origin| origin.to_string())
                .ok_or_else(invalid)
        })
        .collect()
}

impl Store {
    pub fn new(dir: PathBuf) -> Self {
        Store {
            dir,
            moved: false,
            owner: Owner::Any,
        }
    }

    /// On a phone: the vault that is there now, or `None` where that isn't
    /// known.
    pub fn set_vault(&mut self, vault: Option<Option<String>>) {
        self.owner = vault.map_or(Owner::Unknown, Owner::Vault);
    }

    /// The file's records, if they are this vault's. Until an unlock has
    /// written the vault its own ([`own_meta`]), another's names and accounts
    /// are never answered, checked against or written over.
    fn own(&self, meta: VaultMeta) -> Result<VaultMeta, ErrorBody> {
        match &self.owner {
            Owner::Any => Ok(meta),
            Owner::Vault(None) => Ok(VaultMeta::none()),
            Owner::Vault(Some(vault)) if meta.is_of_vault(vault) => Ok(meta),
            Owner::Vault(Some(_)) => Err(storage("other_vault")),
            Owner::Unknown => Err(storage("other")),
        }
    }

    /// On a phone: whether the file is that of the vault that is there.
    pub fn is_the_vaults(&self) -> bool {
        matches!(&self.owner, Owner::Vault(Some(vault))
            if matches!(meta_of(&self.dir, vault), Ok(Some(_))))
    }

    /// The hello's `store_moved` named `vault_meta`: the core writes the
    /// file from now on. The core's temp files a crash left are removed.
    pub fn configure_moved(&mut self) {
        self.moved = true;
        if let Err(e) = fsx::remove_temps(&self.dir, vault_meta::FILE_NAME) {
            crate::log::warn(
                "cannot remove vault-meta.json's temp files",
                json!({ "kind": crate::secrets::io_kind(&e) }),
            );
        }
    }

    /// Whether the hello named `vault_meta`.
    pub fn moved(&self) -> bool {
        self.moved
    }

    /// The records' snapshot for the core's own checks (G20), once moved:
    /// the file as it stands, read and never written. The loop takes it
    /// where no vault job is running ([`Records`]).
    pub fn snapshot(&self) -> Option<Records> {
        self.snapshot_with(crate::vault_meta_journal::remaining)
    }

    /// [`Store::snapshot`], whether a vault journal remains told by
    /// `remaining`.
    fn snapshot_with(&self, remaining: fn(&Path) -> std::io::Result<bool>) -> Option<Records> {
        if !self.moved {
            return None;
        }
        match remaining(&self.dir) {
            Ok(false) => {}
            // While a vault journal remains the file may be a replaced
            // vault's.
            Ok(true) => return Some(Records::Pending),
            // The directory couldn't say whether one does: no answer about
            // the journal, as a read the OS failed is none about the file,
            // so the snapshot is taken again while no vault job runs, where
            // a journal there would hold it back until a vault job or an
            // `accounts.*` request.
            Err(_) => return Some(Records::Unread),
        }
        let meta = match read_file(&self.path(), vault_meta::MAX_FILE_BYTES) {
            Read::Bytes(bytes) => VaultMeta::load(&bytes).unwrap_or_else(|_| VaultMeta::none()),
            Read::Missing | Read::Unreadable => VaultMeta::none(),
            Read::Failed(_) => return Some(Records::Unread),
        };
        Some(self.own(meta).map_or(Records::Pending, Records::Read))
    }

    /// `getDerivedWallets()` read only, the file as it stands whether moved
    /// or not, for the swarm thread's store ops (design 0015, D7): its
    /// mnemonic accounts' addresses derived against `state` (the stored
    /// ones while locked), the first list's default answered, not written.
    /// A damaged file lists none, as before the move; a read the OS failed
    /// is `storage`.
    pub fn listed(&self, state: &VaultState) -> Result<Vec<JsValue>, ErrorBody> {
        self.meta()?.listed(|accounts| derive_all(state, accounts))
    }

    /// The file as it stands whether moved or not, read and never written,
    /// for the swarm thread: a damaged one reads as none, as before the
    /// move; a read the OS failed is `storage`.
    pub fn meta(&self) -> Result<VaultMeta, ErrorBody> {
        self.own(match read_file(&self.path(), vault_meta::MAX_FILE_BYTES) {
            Read::Bytes(bytes) => VaultMeta::load(&bytes).unwrap_or_else(|_| VaultMeta::none()),
            Read::Missing | Read::Unreadable => VaultMeta::none(),
            Read::Failed(kind) => return Err(storage(crate::secrets::io_kind(&kind.into()))),
        })
    }

    /// `afterUnlock`'s migration, once moved: a file without `addresses`
    /// gains the unlock's (design 0013, "The unlock's migration"). A failed
    /// write doesn't fail the unlock: it is logged, and the next unlock
    /// tries again (`vault-meta-unlock-migration`).
    pub fn migrate_unlock(&self, addresses: &crate::vault::Addresses) {
        if !self.moved {
            return;
        }
        let migrated = self.load().and_then(|mut meta| {
            let changed = meta.migrate_addresses(&addresses.user_wallet, &addresses.bee_wallet);
            if changed.wrote {
                self.save(&meta).map(|_| ())
            } else {
                Ok(())
            }
        });
        if let Err(error) = migrated {
            crate::log::warn(
                "the unlock's vault-meta.json migration failed; the next unlock tries again",
                json!({ "error": error.message }),
            );
        }
    }

    /// A request's operation, at admission: every write `not_moved` until
    /// the store is named, the parameters checked.
    pub fn op(&self, method: &str, raw: Option<&str>) -> Result<Op, ErrorBody> {
        if !self.moved && !READS.contains(&method) {
            return Err(not_moved());
        }
        Ok(match method {
            "accounts.list" | "accounts.meta" | "accounts.active" => {
                members(raw, &[])?;
                match method {
                    "accounts.list" => Op::List,
                    "accounts.meta" => Op::Meta,
                    _ => Op::Active,
                }
            }
            "accounts.add_mnemonic" => {
                let p = members(raw, &["name"])?;
                Op::AddMnemonic {
                    name: any(&p, "name"),
                }
            }
            "accounts.preview_path" => {
                let p = members(raw, &["path"])?;
                Op::PreviewPath {
                    path: any(&p, "path"),
                }
            }
            "accounts.add_at_path" => {
                let p = members(raw, &["name", "path"])?;
                Op::AddAtPath {
                    name: any(&p, "name"),
                    path: any(&p, "path"),
                }
            }
            "accounts.preview_import" | "accounts.import" => {
                let p = members(raw, &["accounts"])?;
                Op::Import {
                    accounts: any(&p, "accounts"),
                    preview: method == "accounts.preview_import",
                }
            }
            "accounts.add_ledger" => {
                let p = members(raw, &["name", "address", "path"])?;
                Op::AddLedger {
                    name: any(&p, "name"),
                    address: any(&p, "address"),
                    path: any(&p, "path"),
                }
            }
            "accounts.add_remote" => {
                let p = members(raw, &["name", "address"])?;
                Op::AddRemote {
                    name: any(&p, "name"),
                    address: any(&p, "address"),
                }
            }
            "accounts.record_address_check" => {
                let p = members(raw, &["type", "index", "matched"])?;
                let device = match p.get("type").and_then(JsValue::as_str) {
                    Some("ledger") => Device::Ledger,
                    Some("remote") => Device::Remote,
                    _ => return Err(invalid()),
                };
                let matched = match p.get("matched") {
                    Some(JsValue::Bool(matched)) => *matched,
                    _ => return Err(invalid()),
                };
                Op::RecordAddressCheck {
                    device,
                    index: number(&p, "index")?,
                    matched,
                }
            }
            "accounts.add_safe" => {
                let p = members(
                    raw,
                    &["name", "address", "owners", "threshold", "salt_nonce"],
                )?;
                Op::AddSafe {
                    name: any(&p, "name"),
                    address: any(&p, "address"),
                    owners: any(&p, "owners"),
                    threshold: any(&p, "threshold"),
                    salt_nonce: any(&p, "salt_nonce"),
                }
            }
            "accounts.mark_safe_deployed" => {
                let p = members(raw, &["index", "chain_id"])?;
                Op::MarkSafeDeployed {
                    index: number(&p, "index")?,
                    chain_id: number(&p, "chain_id")?,
                }
            }
            "accounts.set_active" => {
                let p = members(raw, &["index"])?;
                Op::SetActive {
                    index: number(&p, "index")?,
                }
            }
            "accounts.rename" => {
                let p = members(raw, &["index", "name"])?;
                Op::Rename {
                    index: number(&p, "index")?,
                    name: any(&p, "name"),
                }
            }
            "accounts.set_hidden" => {
                let p = members(raw, &["index", "hidden"])?;
                Op::SetHidden {
                    index: number(&p, "index")?,
                    hidden: match p.get("hidden") {
                        Some(JsValue::Bool(hidden)) => *hidden,
                        _ => return Err(invalid()),
                    },
                }
            }
            "accounts.reorder" => {
                let p = members(raw, &["indices"])?;
                let indices = p.get("indices").and_then(JsValue::as_array);
                let index = |value: &JsValue| match value {
                    JsValue::Number(index) => Ok(*index),
                    _ => Err(invalid()),
                };
                let indices = indices.ok_or_else(invalid)?.iter().map(index);
                Op::Reorder {
                    indices: indices.collect::<Result<_, _>>()?,
                }
            }
            "accounts.remove" => {
                let p = members(raw, &["index", "swarm_references"])?;
                Op::Remove {
                    index: number(&p, "index")?,
                    swarm_origins: origins(&p)?,
                }
            }
            "accounts.resolve" => {
                let p = members(raw, &["index", "address", "prefer_index"])?;
                integer_spelled(raw, &["index", "prefer_index"])?;
                Op::Resolve {
                    query: Query::of(&p)?,
                }
            }
            _ => return Err(crate::vault::internal()),
        })
    }

    /// `safe.create`'s operation, at admission: `not_moved` until the store
    /// is named (the core writes the record), the parameters checked.
    pub fn create_safe_op(&self, raw: Option<&str>) -> Result<Op, ErrorBody> {
        if !self.moved {
            return Err(not_moved());
        }
        let p = members(raw, &["name", "owners", "threshold"])?;
        Ok(Op::CreateSafe {
            name: any(&p, "name"),
            owners: any(&p, "owners"),
            threshold: any(&p, "threshold"),
        })
    }

    fn path(&self) -> PathBuf {
        self.dir.join(vault_meta::FILE_NAME)
    }

    /// `accounts.resolve`'s `metadata`: `ok` with a file, `set_aside` with
    /// none where an unreadable one was renamed aside, by this request
    /// (`now`) or an earlier one (a copy kept as `<name>.unreadable` or
    /// `-2` to `-9`, of any kind, links unfollowed), `none` with neither.
    fn metadata(&self, meta: &VaultMeta, now: bool) -> &'static str {
        if meta.exists() {
            return "ok";
        }
        let kept = set_aside_names(vault_meta::FILE_NAME)
            .any(|name| std::fs::symlink_metadata(self.dir.join(name)).is_ok());
        if now || kept { "set_aside" } else { "none" }
    }

    /// The file as it stands. A damaged one reads as no file; once moved it
    /// is renamed aside first, and a failed rename fails the request. So
    /// does a read the OS failed, moved or not: the file may be whole, so it
    /// stays, no write replaces it, no read answers it as no accounts, and
    /// the next request reads it again.
    fn load(&self) -> Result<VaultMeta, ErrorBody> {
        self.load_noting().map(|(meta, _)| meta)
    }

    /// [`Store::load`], and whether it renamed the file aside.
    fn load_noting(&self) -> Result<(VaultMeta, bool), ErrorBody> {
        let (meta, aside) = self.load_any()?;
        Ok((self.own(meta)?, aside))
    }

    fn load_any(&self) -> Result<(VaultMeta, bool), ErrorBody> {
        let reason = match read_file(&self.path(), vault_meta::MAX_FILE_BYTES) {
            Read::Missing => return Ok((VaultMeta::none(), false)),
            Read::Bytes(bytes) => match VaultMeta::load(&bytes) {
                Ok(meta) => return Ok((meta, false)),
                Err(unreadable) => unreadable.reason(),
            },
            Read::Unreadable => "unreadable_file",
            Read::Failed(kind) => {
                let kind = crate::secrets::io_kind(&kind.into());
                crate::log::warn(
                    "vault-meta.json's read failed: left as it is",
                    json!({ "kind": kind }),
                );
                return Err(storage(kind));
            }
        };
        if !self.moved {
            return Ok((VaultMeta::none(), false));
        }
        let renamed = set_aside(&self.dir, vault_meta::FILE_NAME);
        crate::log::warn(
            "vault-meta.json can't be read: renamed aside",
            json!({ "reason": reason, "renamed": renamed.is_ok() }),
        );
        match renamed {
            Ok(_) => Ok((VaultMeta::none(), true)),
            Err(e) => Err(storage(crate::secrets::io_kind(&e))),
        }
    }

    /// Writes the file: whether the change is durable.
    fn save(&self, meta: &VaultMeta) -> Result<bool, ErrorBody> {
        if !self.moved {
            return Err(not_moved());
        }
        let text = meta.text().ok_or_else(crate::vault::internal)?;
        // A file past what a load reads would be set aside by the next
        // request, every account with it: refused before it replaces the
        // one there (#697).
        if text.len() > vault_meta::MAX_FILE_BYTES {
            return Err(file_too_large());
        }
        match write_file(&self.path(), text.as_bytes(), &GrantWrite(STORE)) {
            Ok(Done::Durable) => Ok(true),
            Ok(Done::NotDurable) => {
                crate::log::warn("vault-meta.json isn't flushed", json!({}));
                Ok(false)
            }
            Err(e) => {
                crate::log::error(
                    "vault-meta.json's write failed",
                    json!({ "kind": crate::secrets::io_kind(&e) }),
                );
                Err(storage(crate::secrets::io_kind(&e)))
            }
        }
    }

    /// Runs `op` on the event loop: its answer, an object. `state` is the
    /// vault's lock state; `approvals` holds the Safe approvals and the
    /// dApp grants `accounts.remove` ends, and `pending` the Safe entries
    /// it clears.
    pub fn run(
        &self,
        id: u64,
        op: Op,
        state: &VaultState,
        approvals: &mut Approvals,
        pending: &SafePending,
    ) -> Result<JsValue, ErrorBody> {
        let op = match op {
            Op::LedgerChecked { accounts, checks } => {
                return Ok(self.ledger_checked(id, accounts, &checks));
            }
            op => op,
        };
        if op.writes() && !self.moved {
            return Err(not_moved());
        }
        let (mut meta, set_aside_now) = self.load_noting()?;
        // The answer's refusal past one frame, by the operation: a list
        // says so (#697).
        let list = matches!(op, Op::List | Op::Resolve { .. });
        let mut answer = JsValue::Object(Vec::new());
        let wrote = match op {
            Op::Meta => {
                answer.set("meta", meta.value().cloned().unwrap_or(JsValue::Null));
                false
            }
            Op::Active => {
                answer.set("index", JsValue::Number(meta.active_index()));
                false
            }
            Op::Resolve { query } => {
                answer = resolve(&meta, state, &query);
                answer.set(
                    "metadata",
                    JsValue::string(self.metadata(&meta, set_aside_now)),
                );
                false
            }
            Op::List => {
                let listed = meta.list(|accounts| derive_all(state, accounts))?;
                answer.set("wallets", JsValue::Array(listed.value));
                // Before the move the default is answered, not written; nor
                // where writing it would make a file past what a load reads
                // (a nearly full legacy file without a list).
                listed.wrote && self.moved && fits_the_file(&meta)
            }
            Op::AddMnemonic { name } => {
                let changed = meta
                    .add_mnemonic(state.is_unlocked(), &name, |index| derive_one(state, index))
                    .map_err(|failed| match failed {
                        Failed::Refused(refusal) => refused(refusal),
                        Failed::Derive(body) => body,
                    })?;
                answer.set("wallet", changed.value);
                changed.wrote
            }
            Op::PreviewPath { path } => {
                let at = at_path(&meta, state, &path, UNLOCK_TO_PREVIEW)?;
                answer.set("path", JsValue::string(&at.path));
                answer.set("address", JsValue::string(&at.address));
                let existing = vault_meta::listed_at(&at.listed, &at.address)
                    .and_then(|wallet| wallet.get("name"));
                answer.set("existing_name", existing.cloned().unwrap_or(JsValue::Null));
                false
            }
            Op::AddAtPath { name, path } => {
                let at = at_path(&meta, state, &path, UNLOCK_TO_ADD)?;
                let changed = meta
                    .add_at_path(&name, &at.path, &at.address, &at.listed)
                    .map_err(refused)?;
                answer.set("wallet", changed.value);
                changed.wrote
            }
            Op::Import { accounts, preview } => {
                let accounts = account_list::parse(&accounts, list_path).map_err(refused)?;
                let listed = meta.listed(|accounts| derive_all(state, accounts))?;
                let changed = meta
                    .import_accounts(&accounts, &listed, &Importer(state))
                    .map_err(|failed| match failed {
                        Failed::Refused(refusal) => refused(refusal),
                        Failed::Derive(body) => body,
                    })?;
                answer.set("rows", JsValue::Array(changed.value));
                changed.wrote && !preview
            }
            Op::AddLedger {
                name,
                address,
                path,
            } => {
                let changed = meta.add_ledger(&name, &address, &path).map_err(refused)?;
                answer.set("wallet", changed.value);
                changed.wrote
            }
            Op::AddRemote { name, address } => {
                let changed = meta.add_remote(&name, &address).map_err(refused)?;
                answer.set("wallet", changed.value);
                changed.wrote
            }
            Op::RecordAddressCheck {
                device,
                index,
                matched,
            } => {
                let changed = meta.record_address_check(device, index, matched);
                answer.set(
                    "address_check",
                    changed.value.map_or(JsValue::Null, JsValue::string),
                );
                changed.wrote
            }
            Op::AddSafe {
                name,
                address,
                owners,
                threshold,
                salt_nonce,
            } => {
                let params = SafeParams {
                    address: &address,
                    owners: &owners,
                    threshold: &threshold,
                    salt_nonce: &salt_nonce,
                };
                let changed = meta.add_safe(&name, params).map_err(refused)?;
                answer.set("wallet", changed.value);
                changed.wrote
            }
            Op::MarkSafeDeployed { index, chain_id } => {
                meta.mark_safe_deployed(index, chain_id)
                    .map_err(refused)?
                    .wrote
            }
            Op::CreateSafe {
                name,
                owners,
                threshold,
            } => {
                let (address, salt_nonce) =
                    crate::safe::methods::created(&meta, &owners, &threshold)?;
                let params = SafeParams {
                    address: &address,
                    owners: &owners,
                    threshold: &threshold,
                    salt_nonce: &salt_nonce,
                };
                let changed = meta.add_safe(&name, params).map_err(refused)?;
                answer.set("wallet", changed.value);
                changed.wrote
            }
            Op::SetActive { index } => meta.set_active(index).map_err(refused)?.wrote,
            Op::Rename { index, name } => meta.rename(index, &name).map_err(refused)?.wrote,
            Op::SetHidden { index, hidden } => {
                return self.set_hidden(meta, index, hidden, approvals);
            }
            Op::Reorder { indices } => meta.reorder(&indices).map_err(refused)?.wrote,
            Op::Remove {
                index,
                swarm_origins,
            } => return self.remove(meta, index, &swarm_origins, approvals, pending),
            Op::LedgerAdd {
                name,
                path,
                address,
            } => {
                let changed = meta
                    .add_ledger(
                        &name,
                        &JsValue::string(address.as_str()),
                        &JsValue::string(path.as_str()),
                    )
                    .map_err(refused)?;
                answer.set("path", JsValue::string(path));
                answer.set("address", JsValue::string(address));
                answer.set("wallet", changed.value);
                changed.wrote
            }
            Op::LedgerChecked { .. } => return Err(crate::vault::internal()),
        };
        // The whole reply measured before anything is written, with the
        // request's own id, `durable: false` counted where a write may add
        // it: past one frame the request is refused with nothing changed,
        // never answered `too_large` for a write that happened (#697).
        let durable_room = if wrote { DURABLE_FALSE.len() } else { 0 };
        if reply_len(id, answer.stringify().len() + durable_room) > fc_protocol::frame::MAX_PAYLOAD
        {
            return Err(too_large(if list {
                "list_too_large"
            } else {
                "reply_too_large"
            }));
        }
        if wrote && !self.save(&meta)? {
            answer.set("durable", JsValue::Bool(false));
        }
        Ok(answer)
    }

    /// `ledger.accounts`' check kept (design 0016, D1): each record the
    /// check read, still a Ledger's at its index with the path and the
    /// address it was read with (D9: a record's path and address must be
    /// the ones asked), takes the device's answer as
    /// `accounts.record_address_check` does, a `matched` one staying
    /// matched; the ones left `mismatched` come back. A result the store
    /// can't keep (the file unreadable and not set aside, a failed write,
    /// the store not moved), or one whose answer to request `id` won't fit
    /// one frame (#697: measured before the write), is a failed check:
    /// logged, nothing written, `mismatched` empty.
    fn ledger_checked(
        &self,
        id: u64,
        accounts: JsValue,
        checks: &[(LedgerCheck, [u8; 20])],
    ) -> JsValue {
        let kept = self.load().and_then(|mut meta| {
            let mut mismatched = Vec::new();
            let mut wrote = false;
            for (check, held) in checks {
                let Some(record) = meta.record(check.index) else {
                    continue;
                };
                let same = record.get("type").and_then(JsValue::as_str) == Some("ledger")
                    && record.get("path") == Some(&check.path)
                    && record.get("address") == Some(&check.address);
                if !same {
                    continue;
                }
                let matched = device_holds(&check.address, held);
                let changed = meta.record_address_check(Device::Ledger, check.index, matched);
                wrote |= changed.wrote;
                if changed.value == Some("mismatched") {
                    let mut entry = JsValue::Object(Vec::new());
                    for key in ["index", "name", "address", "path"] {
                        entry.set(key, record.get(key).cloned().unwrap_or(JsValue::Undefined));
                    }
                    mismatched.push(entry);
                }
            }
            let answer = discovery(accounts.clone(), mismatched.clone());
            if reply_len(id, answer.stringify().len()) > fc_protocol::frame::MAX_PAYLOAD {
                return Err(too_large("reply_too_large"));
            }
            if wrote {
                self.save(&meta)?;
            }
            Ok(mismatched)
        });
        match kept {
            Ok(mismatched) => discovery(accounts, mismatched),
            Err(error) => {
                crate::log::warn(
                    "the Ledger record check can't be kept: mismatched is empty",
                    json!({ "code": error.code }),
                );
                discovery(accounts, Vec::new())
            }
        }
    }

    /// `accounts.set_hidden` (design 0021): a hidden account's sites are
    /// disconnected, before its record says so, as a removed one's are. One
    /// that is hidden already lets go of them again, for a write before may
    /// have failed.
    fn set_hidden(
        &self,
        mut meta: VaultMeta,
        index: f64,
        hidden: bool,
        approvals: &mut Approvals,
    ) -> Result<JsValue, ErrorBody> {
        let changed = meta.set_hidden(index, hidden).map_err(refused)?;
        if changed.wrote && !fits_the_file(&meta) {
            return Err(file_too_large());
        }
        let mut durable = match account_index(index) {
            Some(account) if hidden => approvals.forget_removed_account(account)?,
            _ => true,
        };
        if changed.wrote {
            durable &= self.save(&meta)?;
        }
        let mut answer = JsValue::Object(Vec::new());
        if !durable {
            answer.set("durable", JsValue::Bool(false));
        }
        Ok(answer)
    }

    /// `accounts.remove`: the refusals; a Safe's approvals ended and its
    /// pending entry cleared before its record goes ("cleanup precedes the
    /// meta write"); the account's dApp grants forgotten; the record
    /// removed. A failed clear or forget refuses the removal.
    /// `durable: false` if any write wasn't.
    fn remove(
        &self,
        mut meta: VaultMeta,
        index: f64,
        swarm_origins: &[String],
        approvals: &mut Approvals,
        pending: &SafePending,
    ) -> Result<JsValue, ErrorBody> {
        let removal = meta.check_remove(index, swarm_origins).map_err(refused)?;
        let address = meta
            .record(index)
            .and_then(|record| record.get("address").and_then(value_address_bytes));
        // The record removed in memory, and the file that leaves measured,
        // before any cleanup: a file past what a load reads is refused with
        // the grants, the Safe's approvals and its pending entry as they
        // were (#697). The cleanup still precedes the write.
        let changed = meta.remove(index, swarm_origins).map_err(refused)?;
        if changed.wrote && !fits_the_file(&meta) {
            return Err(file_too_large());
        }
        let mut durable = true;
        if removal.safe {
            match address {
                Some(safe) => {
                    approvals.end_safe_approvals(&safe);
                }
                // No Safe approval names an address of more than 20 bytes
                // (an ICAP past 2^160): there is none to end, as the
                // reference's lookup by address finds none.
                None => crate::log::warn(
                    "a removed Safe's address isn't one of 20 bytes: no approval ended",
                    json!({}),
                ),
            }
            durable &= clear_pending(pending, index)?;
        }
        // The grants before the record (`accounts-remove-forget-first`): a
        // forget that didn't reach the file refuses the removal, so no
        // grant outlives its account to be the next one's at that index. A
        // later failed write leaves the account there, disconnected. An
        // index past `u32` is none a grant can name (`approval.connect`'s
        // account), and has nothing to forget.
        durable &= match account_index(index) {
            Some(account) => approvals.forget_removed_account(account)?,
            None => true,
        };
        if changed.wrote {
            durable &= self.save(&meta)?;
        }
        let mut answer = JsValue::Object(Vec::new());
        if !durable {
            answer.set("durable", JsValue::Bool(false));
        }
        Ok(answer)
    }
}

/// What the core's own record says account `index` is (G20), for the
/// checks that took main's word on it while main owned `vault-meta.json`:
/// the reference's `getSigner` and `paymentDevice` read the same record.
/// The kind is the record's `type` alone, as theirs is.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Account {
    /// A mnemonic record, or no record below the hardware range: the
    /// vault's key at the index, as `getSigner` falls through to it.
    Vault,
    /// A Ledger's record, and its address as ethers' `getAddress` gives it
    /// ([`fc_wallet_state::normalize_address`]); none if it isn't one, and
    /// then no claimed address agrees with it.
    Ledger(Option<String>),
    /// A phone's (`remote`) record, and its address, as a Ledger's.
    Phone(Option<String>),
    /// A Safe's record: it has no key of its own.
    Safe,
    /// None the core can name: no record at a hardware index (a deleted
    /// device's, where the vault would derive a key the user never saw), or
    /// a type the core doesn't know. Every check refuses it.
    Unknown,
}

impl Account {
    /// `approval.check`'s `account_kind` for it (main's `ACCOUNT_KINDS`),
    /// or none.
    pub fn kind(&self) -> Option<AccountKind> {
        match self {
            Account::Vault => Some(AccountKind::Vault),
            Account::Ledger(_) => Some(AccountKind::Ledger),
            Account::Phone(_) => Some(AccountKind::Phone),
            Account::Safe => Some(AccountKind::Safe),
            Account::Unknown => None,
        }
    }
}

/// Account `index` as `meta` records it (`getWalletRecord(index)`,
/// normalized: index 0's address falls back to `addresses.userWallet`).
pub fn account_of(meta: &VaultMeta, index: u32) -> Account {
    let index = f64::from(index);
    let Some(record) = meta.record(index) else {
        return if index >= vault_meta::HARDWARE_INDEX_BASE {
            Account::Unknown
        } else {
            Account::Vault
        };
    };
    // Any form `isAddress` took when the record was added, as `getAddress`
    // reads it.
    let address = || {
        record
            .get("address")
            .and_then(fc_wallet_state::value_normalize_address)
    };
    match record.get("type").and_then(JsValue::as_str) {
        Some("mnemonic") => Account::Vault,
        Some("ledger") => Account::Ledger(address()),
        Some("remote") => Account::Phone(address()),
        Some("safe") => Account::Safe,
        _ => Account::Unknown,
    }
}

/// `vault-meta.json`'s records for the core's own checks (G20), once
/// `vault_meta` is moved: a snapshot the event loop takes where the files
/// and the vault state the checks run against change together, never read
/// at check time. A vault create or import installs the vault, then the
/// metadata, on the worker, and the loop installs its new state only at the
/// job's end: a check must see the records of the vault it signs with, the
/// old pair until then and the new pair after, never one of each. So the
/// loop takes it when the hello names the store, when startup recovery has
/// settled (before a pending hello is answered), at the end of every vault
/// job (after the state it installs), and after every `accounts.*` request,
/// each at a point where no vault job is running.
#[derive(Debug, Clone)]
pub enum Records {
    /// A vault journal remained when it was taken, or on a phone the file is
    /// another vault's: the records may be a
    /// replaced vault's. Every check answers `storage`, as the vault's
    /// reads do, until recovery finishes it and the next snapshot is taken.
    Pending,
    /// The OS failed the file's read, or the look for a vault journal
    /// beside it. Every check answers `storage`, and
    /// the loop takes the snapshot again before the next request while no
    /// vault job runs. It says nothing about the accounts, so what the core
    /// holds for a Safe stays ([`crate::safe::methods::Safes::records_changed`]).
    Unread,
    /// The file as it stood. A damaged one reads as no file and stays
    /// where it is: the store's next request sets it aside.
    Read(VaultMeta),
}

impl Records {
    /// `getWalletRecord(index)` as the snapshot holds it, normalized
    /// ([`VaultMeta::record`]): the Safe methods' records (design 0016,
    /// SAFE-2).
    pub fn record(&self, index: f64) -> Result<Option<JsValue>, ErrorBody> {
        match self {
            Records::Pending | Records::Unread => Err(storage("other")),
            Records::Read(meta) => Ok(meta.record(index)),
        }
    }

    /// Account `index` as the snapshot records it: [`shared_index`]'s
    /// refusal where more than one record names it.
    pub fn account(&self, index: u32) -> Result<Account, ErrorBody> {
        self.sole(f64::from(index))
            .map(|meta| account_of(meta, index))
    }

    /// The file, where at most one record names `index`: `accounts.resolve
    /// { index }`'s `ambiguous` is [`shared_index`]'s refusal here, so every
    /// path that picks an account by index to sign, pay or approve as
    /// refuses it as `accounts.resolve` reports it, rather than take the
    /// first record (design 0013, "`accounts.resolve`"). `storage` while
    /// the snapshot can't be read.
    pub fn sole(&self, index: f64) -> Result<&VaultMeta, ErrorBody> {
        let meta = self.meta()?;
        if records_at(meta, index) > 1 {
            return Err(shared_index(index));
        }
        Ok(meta)
    }

    /// `getWalletRecord(index)` where it is the only record at `index`
    /// ([`sole_record`]): the record a Safe step signs for, or with.
    pub fn sole_record(&self, index: f64) -> Result<Option<JsValue>, ErrorBody> {
        sole_record(self.meta()?, index)
    }

    /// The account the core signs or pays as at `index`, as
    /// `accounts.resolve { index }` answers it ([`by_index`]): for `ok`, an
    /// account that signs, one only the lock stops (its address then
    /// unknown: the unlock is offered first), or a Safe, which signs
    /// through its owners; otherwise why not, `ambiguous`, `absent` or the
    /// account's `reason`. A snapshot that can't be read is
    /// [`Refused::Unread`]. With no `state` (a caller that never uses the
    /// vault's key) a vault account's address is unknown, as while locked.
    pub fn signer(&self, state: Option<&VaultState>, index: u32) -> Result<Signer, Refused> {
        let Records::Read(meta) = self else {
            return Err(Refused::Unread);
        };
        let (status, resolved) = by_index(meta, state, index);
        match status {
            Status::Ambiguous => return Err(Refused::Ambiguous),
            Status::Absent => return Err(Refused::Absent),
            Status::Ok => {}
        }
        let address = match resolved.signs {
            Ok(()) | Err(Unsigned::Safe) => resolved
                .address
                .as_deref()
                .and_then(fc_wallet_state::address_bytes),
            Err(Unsigned::Locked) => None,
            Err(reason) => return Err(Refused::Reason(reason)),
        };
        let kind = SignerKind::of(resolved.kind).ok_or(Refused::Reason(Unsigned::UnknownType))?;
        Ok(Signer { kind, address })
    }

    /// The account that signs again a held payment of `address`, as
    /// `accounts.resolve { address, prefer_index }` answers it
    /// (`intent-ipc.js` `replacementAccountOf`; design 0025, "Held payments
    /// on desktop"): the payment's recorded index `prefer` while the account
    /// there signs for the address, else the one account that does, an
    /// account removed and added again at another index included. Its
    /// index and kind, only for an `ok` answer whose account signs, or only
    /// the lock stops it, as `signingRefusal` lets it: none where the core
    /// can't name one (two records claim it, the vault is locked and a
    /// record only it could give an address to may be it, a record signing
    /// refuses, or a snapshot it can't read), and none where no record holds
    /// the address.
    pub fn resolve_signer(
        &self,
        state: &VaultState,
        address: &[u8; 20],
        prefer: Option<u32>,
    ) -> Option<(u32, SignerKind)> {
        let Records::Read(meta) = self else {
            return None;
        };
        let address = fc_wallet_state::normalize_address(&fc_evm::to_hex(address))?;
        let answer = resolve(meta, state, &Query::Address { address, prefer });
        if answer.get("status").and_then(JsValue::as_str) != Some("ok") {
            return None;
        }
        let account = answer.get("account")?;
        let signs = matches!(account.get("can_sign"), Some(JsValue::Bool(true)))
            || account.get("reason").and_then(JsValue::as_str) == Some("locked");
        let index = match account.get("index") {
            Some(JsValue::Number(index)) => account_index(*index)?,
            _ => return None,
        };
        let kind = SignerKind::of(account.get("kind")?.as_str()?)?;
        signs.then_some((index, kind))
    }

    /// The wallet index of the one Safe whose record holds `address`, at an
    /// index no other record names (`intent-ipc.js` `safeActivationOf` and
    /// `takeSafeStep`; design 0025, "Held payments on desktop"). None where
    /// no Safe does, two records claim it, or the snapshot can't be read.
    pub fn safe_at(&self, address: &[u8; 20]) -> Option<u32> {
        let Records::Read(meta) = self else {
            return None;
        };
        let wanted = checksum_address(address);
        let records = meta.records();
        let mut safes = records.iter().filter(|record| {
            kind_of(record) == "safe" && stored_address(Some(record)).as_deref() == Some(&wanted)
        });
        let (Some(safe), None) = (safes.next(), safes.next()) else {
            return None;
        };
        let index = index_of(safe)?;
        (records_at(meta, index) == 1)
            .then(|| account_index(index))
            .flatten()
    }

    /// The wallet list and active index a page request's world reads once
    /// `vault_meta` is moved (G20b), as main would send them:
    /// `getDerivedWallets()`, which is `accounts.list` read only (the
    /// first list's default answered, not written), its mnemonic accounts'
    /// addresses derived against `state`, the vault state this snapshot
    /// belongs to (the stored ones while locked); and `getActiveWalletIndex()`
    /// (`meta?.activeWalletIndex ?? 0`). A list that fails, or one a vault
    /// journal holds back ([`Records::Pending`]), is empty with no active
    /// index, as main's `walletList` reads a list that throws.
    pub fn wallets(&self, state: &VaultState) -> (Vec<JsValue>, Option<JsValue>) {
        let Records::Read(meta) = self else {
            return (Vec::new(), None);
        };
        let listed = meta
            .listed(|accounts| derive_all(state, accounts))
            .unwrap_or_default();
        // The codec loads no file whose `activeWalletIndex` isn't an
        // integer, so `?? 0` is `active_index`'s number.
        (listed, Some(JsValue::Number(meta.active_index())))
    }

    /// The wallet list a page request's world reads ([`Records::wallets`]),
    /// less each hidden account (design 0021), and less every record at an index another record names too (design
    /// 0013, "The expected signer"): the file doesn't say which account a
    /// grant at such an index is, so a page sees none there, never the
    /// first. `eth_accounts` and a connected key's `eth_requestAccounts`
    /// answer `[]` for its grant, a connect neither offers nor takes it,
    /// and a signature or a send finds its account gone; nothing of either
    /// record is shown. The active index stays the file's: a connect
    /// offers the first account it does show as its default then.
    pub fn page_wallets(&self, state: &VaultState) -> (Vec<JsValue>, Option<JsValue>) {
        let (listed, active) = self.wallets(state);
        let Records::Read(meta) = self else {
            return (listed, active);
        };
        let mut counts: std::collections::HashMap<u64, usize> = std::collections::HashMap::new();
        for at in meta.records().iter().filter_map(index_of) {
            *counts.entry(index_key(at)).or_default() += 1;
        }
        let alone = |wallet: &JsValue| {
            index_of(wallet).is_none_or(|at| counts.get(&index_key(at)).copied().unwrap_or(0) <= 1)
        };
        let shown = |wallet: &JsValue| !vault_meta::is_hidden(wallet) && alone(wallet);
        (listed.into_iter().filter(shown).collect(), active)
    }

    /// The file as the snapshot holds it: `storage` while a vault journal
    /// holds it back or its read failed.
    pub fn meta(&self) -> Result<&VaultMeta, ErrorBody> {
        match self {
            Records::Pending | Records::Unread => Err(storage("other")),
            Records::Read(meta) => Ok(meta),
        }
    }

    /// The Ledger records discovery's check reads (design 0016, D1):
    /// `storage` while a vault journal holds the records back.
    pub fn ledger_checks(&self) -> Result<Vec<LedgerCheck>, ErrorBody> {
        match self {
            Records::Pending | Records::Unread => Err(storage("other")),
            Records::Read(meta) => Ok(ledger_checks(meta)),
        }
    }

    /// The key the vault signs for account `index` with ([`vault_key`]):
    /// [`shared_index`]'s refusal where more than one record names the
    /// index, else the reference's refusal, `invalid_argument` with its
    /// message, if it doesn't.
    pub fn vault_key(&self, index: u32) -> Result<VaultKey, ErrorBody> {
        vault_key(self.sole(f64::from(index))?, index)
            .map_err(|message| ErrorBody::new(ErrorCode::InvalidArgument, message))
    }

    /// A Ledger key's record ([`ledger_account`]): [`shared_index`]'s
    /// refusal where more than one record names the index, else
    /// `invalid_argument` with its message if account `index` has none a
    /// Ledger signs for.
    pub fn ledger_account(&self, index: u32) -> Result<fc_ledger::Account, ErrorBody> {
        ledger_account(self.sole(f64::from(index))?, index)
            .map_err(|message| ErrorBody::new(ErrorCode::InvalidArgument, message))
    }
}

/// The addresses Freedom's own keys sign as, as identity-manager.js's
/// `getFreedomSigningAddresses` lists them (freedom-browser #1181): each
/// lowercased, without `0x`; and whether the list is complete.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct SigningAddresses {
    addresses: Vec<String>,
    pub complete: bool,
}

impl SigningAddresses {
    /// `add(address)`, for a value that names an address: 40 hex digits,
    /// with or without `0x`, in any case. Whether it did: a value that
    /// names none, malformed or not a string, adds nothing, and its caller
    /// counts the list incomplete rather than read it as someone else's
    /// (freedom-core #666's review).
    fn add(&mut self, address: Option<&JsValue>) -> bool {
        let Some(text) = address.and_then(JsValue::as_str) else {
            return false;
        };
        let bare = text
            .strip_prefix("0x")
            .or_else(|| text.strip_prefix("0X"))
            .unwrap_or(text);
        if bare.len() != 40 || !bare.bytes().all(|b| b.is_ascii_hexdigit()) {
            return false;
        }
        self.addresses.push(bare.to_lowercase());
        true
    }

    /// Whether `owner` is one of them.
    pub fn holds(&self, owner: &[u8; 20]) -> bool {
        let owner = fc_evm::to_hex(owner);
        let owner = owner.strip_prefix("0x").unwrap_or(&owner);
        self.addresses.iter().any(|address| address == owner)
    }
}

/// `getFreedomSigningAddresses`: the Bee wallet's address (`bee_wallet`,
/// the vault's while it is unlocked); with no `vault-meta.json`, a list
/// that is complete only if there is no vault (`has_vault`); else the
/// file's `addresses.beeWallet` and `addresses.userWallet`, and every
/// account's address `accounts.list` gives of it against `state` (the
/// stored ones while locked). The list isn't complete if neither gave the
/// Bee wallet's, if the stored user wallet's is there but names no
/// address, or if an account has none, or one that names no address.
pub fn signing_addresses(
    meta: &VaultMeta,
    state: &VaultState,
    bee_wallet: Option<[u8; 20]>,
    has_vault: impl FnOnce() -> Result<bool, ErrorBody>,
) -> Result<SigningAddresses, ErrorBody> {
    let mut out = SigningAddresses::default();
    let bee = bee_wallet.map(|address| JsValue::string(fc_evm::to_hex(&address)));
    let bee_known = out.add(bee.as_ref());
    let Some(file) = meta.value() else {
        // No vault holds no identity. A vault whose meta is missing or
        // unreadable lists accounts nowhere else.
        out.complete = !has_vault()?;
        return Ok(out);
    };
    out.complete = true;
    let addresses = file.get("addresses");
    let stored_bee_known = out.add(addresses.and_then(|a| a.get("beeWallet")));
    let user = addresses.and_then(|a| a.get("userWallet"));
    if !(bee_known || stored_bee_known) || (user.is_some_and(JsValue::truthy) && !out.add(user)) {
        out.complete = false;
    }
    for wallet in meta.listed(|indices| derive_all(state, indices))? {
        if !out.add(wallet.get("address")) {
            out.complete = false;
        }
    }
    Ok(out)
}

/// A Ledger key's refusal: account `index` has no Ledger record.
pub const NOT_LEDGER: &str = "This account isn't a Ledger's (vault-meta.json)";
/// A Ledger key's refusal: the record's path isn't one of the two schemes'
/// forms (deviation `path-strict`), so no Ledger signs at it.
pub const LEDGER_PATH: &str = "The Ledger account's path isn't one a Ledger signs at";
/// A Ledger key's refusal: the record's address names no 20 bytes.
pub const LEDGER_ADDRESS: &str = "The Ledger account's address can't be read";

/// The record a Ledger key signs with (design 0016, "Accounts", D9):
/// account `index`'s, whose `type` is `ledger`, its path one of the
/// schemes' texts exactly ([`LedgerPath::parse`], deviation `path-strict`)
/// and its address any form `isAddress` took when it was added, as
/// `getAddress` reads it. The device's address at that path must be this
/// one (`LEDGER_WRONG_DEVICE`), and every signature recovers to it.
pub fn ledger_account(meta: &VaultMeta, index: u32) -> Result<fc_ledger::Account, &'static str> {
    let record = meta.record(f64::from(index)).ok_or(NOT_LEDGER)?;
    if record.get("type").and_then(JsValue::as_str) != Some("ledger") {
        return Err(NOT_LEDGER);
    }
    let path = match record.get("path").and_then(JsValue::as_js_string) {
        Some(text) if text.is_well_formed() => {
            LedgerPath::parse(text.as_str()).map_err(|_| LEDGER_PATH)?
        }
        _ => return Err(LEDGER_PATH),
    };
    let address = record
        .get("address")
        .and_then(value_address_bytes)
        .ok_or(LEDGER_ADDRESS)?;
    Ok(fc_ledger::Account { path, address })
}

/// `getSigner`'s refusal of no record at a hardware index: a deleted
/// device's (a phone's too).
pub const DEVICE_GONE: &str = "Device account no longer exists; reconnect the device";
/// `getSigner`'s refusal of a Safe: it has no key of its own.
pub const SAFE_SIGNS: &str = "Safe accounts cannot sign directly — execute through the Safe flow";
/// `withVaultAccount`'s refusal of a device's index, or any hardware index.
pub const ON_DEVICE: &str =
    "This account keeps its key on another device; sign via its device signer";

/// Which of the vault's keys an account's is. It says where the key is, and
/// holds none of it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VaultKey {
    /// Freedom's own scheme, `m/44'/60'/{index}'/0/0`.
    Index(u32),
    /// The record's `path` (freedom-browser #1095).
    Path(WalletPath),
}

impl VaultKey {
    /// The key, derived now; it wipes on drop.
    pub fn derive(&self, state: &VaultState) -> Result<Secp256k1Key, fc_vault::Error> {
        match self {
            VaultKey::Index(index) => state.user_wallet(*index),
            VaultKey::Path(path) => state.wallet_at(path),
        }
    }

    /// A mnemonic account's, its `path` checked again: the file it comes
    /// from is outside the encrypted vault.
    fn of(account: &MnemonicAccount, index: u32) -> Result<Self, WalletPathError> {
        account
            .path
            .as_ref()
            .map_or(Ok(VaultKey::Index(index)), |path| {
                wallet_path(path).map(VaultKey::Path)
            })
    }
}

/// A path as given: the refusal of malformed text for any other value.
fn wallet_path(path: &JsValue) -> Result<WalletPath, WalletPathError> {
    path.as_js_string()
        .filter(|text| text.is_well_formed())
        .ok_or(WalletPathError::Malformed)?
        .as_str()
        .parse()
}

/// The key the vault signs for account `index` with, as `meta` records it
/// (G20b), or why it doesn't, as the reference decides before its vault
/// backend touches the key: `getSigner` refuses no record at a hardware
/// index ([`DEVICE_GONE`]) and a Safe ([`SAFE_SIGNS`]), sends a Ledger or a
/// phone to its device, and `withVaultAccount` refuses any other hardware
/// index or a `type` other than `mnemonic` ([`ON_DEVICE`]). So the vault
/// signs for an index below the hardware range with a mnemonic record or
/// none, and for any index whose mnemonic record names its path, which is
/// where the key is then; the core refuses a device's index with
/// `withVaultAccount`'s text, the vault's refusal of it.
///
/// The path is what makes a hardware index sign: a stale reference to a
/// deleted device's index would otherwise derive a key the user never saw.
pub fn vault_key(meta: &VaultMeta, index: u32) -> Result<VaultKey, &'static str> {
    let at = f64::from(index);
    let hardware = at >= vault_meta::HARDWARE_INDEX_BASE;
    let Some(record) = meta.record(at) else {
        return if hardware {
            Err(DEVICE_GONE)
        } else {
            Ok(VaultKey::Index(index))
        };
    };
    // The type normalized (`record.type || 'mnemonic'`), compared with
    // `===`: a type that isn't a string is none of the named ones.
    if record.get("type").and_then(JsValue::as_str) == Some("safe") {
        return Err(SAFE_SIGNS);
    }
    let account = MnemonicAccount::of(&record).ok_or(ON_DEVICE)?;
    if hardware && account.path.is_none() {
        return Err(ON_DEVICE);
    }
    VaultKey::of(&account, index).map_err(WalletPathError::message)
}

/// A removed Safe's `safe-pending.json` entry, cleared once `safe_pending`
/// is moved (0013, "`accounts.remove`"): whether the clear was durable.
/// Before the move main writes the file and clears the entry after the
/// answer. A clear that fails refuses the removal, the record still there,
/// as a failed forget does (`accounts-remove-forget-first`): a later
/// account given the index must not inherit the entry. An index no key
/// of the file can name (not an integer from 0 to 2^53 − 1) has none.
fn clear_pending(pending: &SafePending, index: f64) -> Result<bool, ErrorBody> {
    let max = fc_wallet_state::safe_pending::MAX_INDEX as f64;
    if index.fract() != 0.0 || !(0.0..=max).contains(&index) {
        return Ok(true);
    }
    match pending.clear(index as u64) {
        Ok(cleared) => Ok(cleared.durable),
        Err(safe_pending::Failure::NotMoved) => Ok(true),
        Err(failure) => Err(failure.error()),
    }
}

/// An index as an account number: a non-negative integer that fits.
pub(crate) fn account_index(index: f64) -> Option<u32> {
    (index.fract() == 0.0 && (0.0..=f64::from(u32::MAX)).contains(&index)).then_some(index as u32)
}

/// The address of an account's key, as `keys.addresses` answers one.
fn address_of(state: &VaultState, key: &VaultKey) -> Result<String, ErrorBody> {
    let key = key.derive(state).map_err(|_| crate::vault::internal())?;
    Ok(key.address().to_string())
}

/// `deriveAddresses({ accounts })`, each account's at its path when its
/// record names one: none while the vault is locked, and none for a path
/// it refuses (a file edited by hand), which is logged and doesn't take the
/// rest of the list down with it.
fn derive_all(
    state: &VaultState,
    accounts: &[MnemonicAccount],
) -> Result<Option<Vec<Option<String>>>, ErrorBody> {
    if !state.is_unlocked() {
        return Ok(None);
    }
    accounts
        .iter()
        .map(|account| {
            // An index `keys.addresses` wouldn't take is its
            // `invalid_argument`.
            let index = account_index(account.index).ok_or_else(invalid)?;
            match VaultKey::of(account, index) {
                Ok(key) => address_of(state, &key).map(Some),
                Err(refused) => {
                    crate::log::warn(
                        "a wallet account's path is refused",
                        json!({ "index": index, "reason": refused.message() }),
                    );
                    Ok(None)
                }
            }
        })
        .collect::<Result<Vec<_>, _>>()
        .map(Some)
}

/// One index's address, or none while the vault is locked.
pub(crate) fn derive_one(state: &VaultState, index: f64) -> Result<Option<String>, ErrorBody> {
    if !state.is_unlocked() {
        return Ok(None);
    }
    let index = account_index(index).ok_or_else(invalid)?;
    address_of(state, &VaultKey::Index(index)).map(Some)
}

/// What the unlocked vault has at a path the user chose.
struct AtPath {
    /// Canonical.
    path: String,
    address: String,
    /// The wallet list, for an account already at that address.
    listed: Vec<JsValue>,
}

/// `previewWalletAtPath`'s and `addWalletAtPath`'s checks, in their order:
/// `locked` while the vault is, no file, a path no account may sit on.
fn at_path(
    meta: &VaultMeta,
    state: &VaultState,
    path: &JsValue,
    locked: &str,
) -> Result<AtPath, ErrorBody> {
    let refused = |message: &str| ErrorBody::new(ErrorCode::InvalidArgument, message);
    if !state.is_unlocked() {
        return Err(refused(locked));
    }
    if !meta.exists() {
        return Err(refused("No vault found"));
    }
    let path = wallet_path(path).map_err(|error| refused(error.message()))?;
    let listed = meta.listed(|accounts| derive_all(state, accounts))?;
    let text = path.to_string();
    Ok(AtPath {
        address: address_of(state, &VaultKey::Path(path))?,
        path: text,
        listed,
    })
}

/// An account list's path, canonical (`normalizeWalletPath`), where an
/// account may sit on it.
fn list_path(text: &str) -> Result<String, PathError> {
    match text.parse::<WalletPath>() {
        Ok(path) => Ok(path.to_string()),
        Err(WalletPathError::Malformed) => Err(PathError::Malformed),
        Err(WalletPathError::SwarmNode | WalletPathError::Reserved) => Err(PathError::Reserved),
    }
}

/// What an account list's import asks of the vault, and of a Safe's
/// parameters.
struct Importer<'a>(&'a VaultState);

impl account_list::Vault for Importer<'_> {
    type Error = ErrorBody;

    fn unlocked(&self) -> bool {
        self.0.is_unlocked()
    }

    fn address_at(&self, path: &str) -> Result<String, ErrorBody> {
        let path = path.parse().map_err(|_| crate::vault::internal())?;
        address_of(self.0, &VaultKey::Path(path))
    }

    fn safe_address(&self, safe: &account_list::Safe) -> Option<String> {
        let owners = safe
            .owners
            .iter()
            .map(|owner| fc_wallet_state::address_bytes(owner))
            .collect::<Option<Vec<_>>>()?;
        let salt = parse_salt(&safe.salt_nonce).ok()?;
        let setup = Setup::new(owners, safe.threshold).ok()?;
        Some(checksum_address(&setup.address(&salt)))
    }
}

/// The response around an answer: `message::write_result` writes
/// `{"type":"response","id":` + the id + `,"result":` + the answer + `}`.
const RESPONSE_ENVELOPE: &str = r#"{"type":"response","id":,"result":}"#;

/// What a write may add to an answer once it is measured.
const DURABLE_FALSE: &str = r#","durable":false"#;

/// The length of request `id`'s reply carrying an answer of `answer` bytes.
fn reply_len(id: u64, answer: usize) -> usize {
    RESPONSE_ENVELOPE.len() + id.to_string().len() + answer
}

/// The refusal of an answer whose reply won't fit one frame.
fn too_large(reason: &str) -> ErrorBody {
    ErrorBody::new(ErrorCode::TooLarge, "The answer is too large to send")
        .with_data(json!({ "reason": reason }))
}

/// The refusal of a write that would leave `vault-meta.json` past what a
/// load reads.
fn file_too_large() -> ErrorBody {
    ErrorBody::new(
        ErrorCode::TooLarge,
        "vault-meta.json would be past its size limit",
    )
    .with_data(json!({ "reason": "file_too_large", "file": STORE }))
}

/// Whether `meta`'s text is within what a load reads.
fn fits_the_file(meta: &VaultMeta) -> bool {
    meta.text()
        .is_some_and(|text| text.len() <= vault_meta::MAX_FILE_BYTES)
}

/// `accounts.resolve`'s question (freedom-browser #1566): one account by
/// its index, the account that signs for an address, or every record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Query {
    /// `{ index }`.
    Index(u32),
    /// `{ address, prefer_index? }`: the address as
    /// [`fc_wallet_state::normalize_address`] gives it.
    Address {
        address: String,
        prefer: Option<u32>,
    },
    /// `{}`.
    All,
}

impl Query {
    /// The request's question: `index` alone, `address` with an optional
    /// `prefer_index`, or nothing. An index is any record's (an integer
    /// from 0 to 2^32 − 1), past the signing limit too, so such a record
    /// can be looked at; an address any form a record may hold
    /// ([`fc_wallet_state::normalize_address`]) that names 20 bytes.
    fn of(params: &JsValue) -> Result<Self, ErrorBody> {
        let index = |key| -> Result<Option<u32>, ErrorBody> {
            match params.get(key) {
                None => Ok(None),
                Some(JsValue::Number(n)) => account_index(*n).map(Some).ok_or_else(invalid),
                Some(_) => Err(invalid()),
            }
        };
        let at = index("index")?;
        let prefer = index("prefer_index")?;
        let address = match params.get("address") {
            None => None,
            Some(value) => Some(
                fc_wallet_state::value_normalize_address(value)
                    .filter(|address| fc_wallet_state::normalized_bytes(address).is_some())
                    .ok_or_else(invalid)?,
            ),
        };
        match (at, address, prefer) {
            (Some(index), None, None) => Ok(Query::Index(index)),
            (None, Some(address), prefer) => Ok(Query::Address { address, prefer }),
            (None, None, None) => Ok(Query::All),
            _ => Err(invalid()),
        }
    }
}

/// Why the core doesn't sign as an account directly now:
/// `accounts.resolve`'s `reason`, each the refusal signing would answer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Unsigned {
    /// A key of the vault's, and the vault is locked.
    Locked,
    /// No record at a hardware index ([`DEVICE_GONE`]).
    DeviceGone,
    /// A Safe has no key of its own ([`SAFE_SIGNS`]).
    Safe,
    /// A record the vault doesn't sign for: a mnemonic one in the hardware
    /// range without a path, or a `type` the vault refuses ([`ON_DEVICE`]).
    OnDevice,
    /// A mnemonic record whose `path` the vault refuses
    /// ([`WalletPathError`]).
    Path,
    /// A Ledger record whose path or address no Ledger signs with
    /// ([`LEDGER_PATH`], [`LEDGER_ADDRESS`]).
    LedgerRecord,
    /// A phone record whose address names no key.
    Address,
    /// A record whose `type` the core doesn't know.
    UnknownType,
    /// An index past the signing limit ([`fc_approval::MAX_ACCOUNT`]),
    /// negative, or past 2^32 − 1: nothing signs, approves or pays at it.
    Index,
    /// A later record at an index an earlier one names: the first is read
    /// for the answer's diagnosis, and signing refuses the index whichever
    /// record it is, so this one is never the account.
    Shadowed,
}

impl Unsigned {
    fn name(self) -> &'static str {
        match self {
            Unsigned::Locked => "locked",
            Unsigned::DeviceGone => "device_gone",
            Unsigned::Safe => "safe",
            Unsigned::OnDevice => "on_device",
            Unsigned::Path => "path",
            Unsigned::LedgerRecord => "ledger_record",
            Unsigned::Address => "address",
            Unsigned::UnknownType => "unknown_type",
            Unsigned::Index => "index",
            Unsigned::Shadowed => "shadowed",
        }
    }

    /// [`vault_key`]'s refusal, named.
    fn of_vault(message: &str) -> Self {
        match message {
            DEVICE_GONE => Unsigned::DeviceGone,
            SAFE_SIGNS => Unsigned::Safe,
            ON_DEVICE => Unsigned::OnDevice,
            _ => Unsigned::Path,
        }
    }
}

/// One account as the core signs as it: the record at its index (the
/// first there, [`VaultMeta::record`]; where another names the index too
/// it is diagnostic only, as nothing signs there), or none below the
/// hardware range, where the vault's key at the index signs.
#[derive(Debug, Clone, PartialEq)]
struct Resolved {
    index: f64,
    kind: &'static str,
    /// The record's name if it is a string (as stored, lone surrogates
    /// kept), else none.
    name: Option<JsValue>,
    /// Checksummed: the key's while the vault derives it, else the one the
    /// record holds (index 0's falling back to `addresses.userWallet`).
    address: Option<String>,
    /// The record's own address, checksummed (index 0's falling back to
    /// `addresses.userWallet`): the one a Safe's owner is known by
    /// (`safe/methods.rs`), which an unlocked vault's key may differ from.
    recorded_address: Option<String>,
    recorded: bool,
    signs: Result<(), Unsigned>,
}

impl Resolved {
    fn value(&self) -> JsValue {
        let text = |value: &Option<String>| value.as_deref().map_or(JsValue::Null, JsValue::string);
        let mut out = JsValue::Object(Vec::new());
        out.set("index", JsValue::Number(self.index));
        out.set("kind", JsValue::string(self.kind));
        out.set("name", self.name.clone().unwrap_or(JsValue::Null));
        out.set("address", text(&self.address));
        out.set("recorded_address", text(&self.recorded_address));
        out.set("recorded", JsValue::Bool(self.recorded));
        out.set("can_sign", JsValue::Bool(self.signs.is_ok()));
        out.set(
            "reason",
            self.signs
                .err()
                .map_or(JsValue::Null, |reason| JsValue::string(reason.name())),
        );
        out
    }

    /// Whether it may be the signer for an address once the vault is
    /// unlocked: it signs, or only the lock stops it.
    fn may_sign(&self) -> bool {
        self.signs.is_ok() || self.signs == Err(Unsigned::Locked)
    }
}

/// A normalized address, checksummed; none for one of 41 digits.
fn checksummed(normalized: &str) -> Option<String> {
    fc_wallet_state::normalized_bytes(normalized).map(|bytes| checksum_address(&bytes))
}

/// A record's stored address, checksummed.
fn stored_address(record: Option<&JsValue>) -> Option<String> {
    record
        .and_then(|record| record.get("address"))
        .and_then(fc_wallet_state::value_normalize_address)
        .and_then(|address| checksummed(&address))
}

/// A record's name, if it is a string.
fn name_of(record: Option<&JsValue>) -> Option<JsValue> {
    record
        .and_then(|record| record.get("name"))
        .filter(|name| matches!(name, JsValue::String(_)))
        .cloned()
}

/// Account `index` as signing finds it in `meta`: [`account_of`],
/// [`vault_key`] and [`ledger_account`] decide, as they do for `sign.*`,
/// and the signing limit ([`fc_approval::MAX_ACCOUNT`]) is `sign.*`'s,
/// `approval.*`'s and `x402.authorize`'s. `meta` may hold the one record
/// ([`VaultMeta::alone`]): each of them reads only the first at the index.
/// `state` is the vault's, which gives a vault account's address while it
/// is unlocked; with none (a caller that never uses the vault's key) a
/// vault account reads as the lock alone stops it.
fn resolve_index(meta: &VaultMeta, state: Option<&VaultState>, index: u32) -> Resolved {
    let record = meta.record(f64::from(index));
    let recorded_address = stored_address(record.as_ref());
    let unlocked = state.filter(|state| state.is_unlocked());
    let (kind, address, signs) = match account_of(meta, index) {
        Account::Vault => match (vault_key(meta, index), unlocked) {
            (Ok(key), Some(state)) => match key.derive(state) {
                Ok(key) => (
                    "vault",
                    fc_wallet_state::normalize_address(&key.address().to_string())
                        .and_then(|address| checksummed(&address)),
                    Ok(()),
                ),
                // The derivation the vault refuses is the path's.
                Err(_) => ("vault", recorded_address.clone(), Err(Unsigned::Path)),
            },
            (Ok(_), None) => ("vault", recorded_address.clone(), Err(Unsigned::Locked)),
            (Err(message), _) => (
                "vault",
                recorded_address.clone(),
                Err(Unsigned::of_vault(message)),
            ),
        },
        Account::Ledger(address) => (
            "ledger",
            address.as_deref().and_then(checksummed),
            ledger_account(meta, index)
                .map(|_| ())
                .map_err(|_| Unsigned::LedgerRecord),
        ),
        Account::Phone(address) => {
            let address = address.as_deref().and_then(checksummed);
            let signs = if address.is_some() {
                Ok(())
            } else {
                Err(Unsigned::Address)
            };
            ("phone", address, signs)
        }
        Account::Safe => ("safe", recorded_address.clone(), Err(Unsigned::Safe)),
        Account::Unknown if record.is_none() => ("unknown", None, Err(Unsigned::DeviceGone)),
        Account::Unknown => (
            "unknown",
            recorded_address.clone(),
            Err(Unsigned::UnknownType),
        ),
    };
    // Past the signing limit nothing signs, approves or pays, whatever the
    // record: sign.*'s index check refuses it before any key is looked up,
    // the lock included. No record at all stays `device_gone` (`absent`).
    let signs = if index > fc_approval::MAX_ACCOUNT && record.is_some() {
        Err(Unsigned::Index)
    } else {
        signs
    };
    Resolved {
        index: f64::from(index),
        kind,
        name: name_of(record.as_ref()),
        address,
        recorded_address,
        recorded: record.is_some(),
        signs,
    }
}

/// A raw record's kind by its `type` (the mnemonic default applied).
fn kind_of(record: &JsValue) -> &'static str {
    match VaultMeta::record_type(record).as_deref() {
        Some("mnemonic") => "vault",
        Some("ledger") => "ledger",
        Some("remote") => "phone",
        Some("safe") => "safe",
        _ => "unknown",
    }
}

/// An index as a key, `0` and `-0` one (the numeric equality
/// [`VaultMeta::record`] reads an index by).
fn index_key(index: f64) -> u64 {
    if index == 0.0 { 0.0_f64 } else { index }.to_bits()
}

fn index_of(record: &JsValue) -> Option<f64> {
    match record.get("index") {
        Some(JsValue::Number(n)) => Some(*n),
        _ => None,
    }
}

/// Every record of the list, in its order, each read once: the account its
/// index resolves to where it is the first record there; a later one at
/// the same index is `shadowed`, and every record at an index more than
/// one names is `duplicate`. A `duplicate` record signs as no one: signing
/// refuses its index ([`Records::sole`]), so its `can_sign` describes the
/// record alone and means nothing without the flag. A record whose index
/// isn't an account number resolves to nothing that signs
/// ([`Unsigned::Index`]).
fn resolve_all(meta: &VaultMeta, state: &VaultState) -> Vec<(Resolved, bool, bool)> {
    let records = meta.records();
    let mut counts: std::collections::HashMap<u64, usize> = std::collections::HashMap::new();
    for at in records.iter().filter_map(index_of) {
        *counts.entry(index_key(at)).or_default() += 1;
    }
    let mut seen: std::collections::HashSet<u64> = std::collections::HashSet::new();
    records
        .iter()
        .filter_map(|record| {
            let at = index_of(record)?;
            let shadowed = !seen.insert(index_key(at));
            let duplicate = counts.get(&index_key(at)).copied().unwrap_or(0) > 1;
            let resolved = match account_index(at) {
                Some(index) if !shadowed => resolve_index(&meta.alone(record), Some(state), index),
                index => Resolved {
                    index: at,
                    kind: kind_of(record),
                    name: name_of(Some(record)),
                    address: stored_address(Some(record)),
                    recorded_address: stored_address(Some(record)),
                    recorded: true,
                    // Past the limit, or no account number: `index` first,
                    // as for every record.
                    signs: Err(match index {
                        Some(index) if index <= fc_approval::MAX_ACCOUNT => Unsigned::Shadowed,
                        _ => Unsigned::Index,
                    }),
                },
            };
            Some((resolved, shadowed, duplicate))
        })
        .collect()
}

/// How many records name `index`, in one pass. Indexes compare as numbers,
/// as [`VaultMeta::record`] reads them, so `0` and `-0` are one.
fn records_at(meta: &VaultMeta, index: f64) -> usize {
    meta.records()
        .iter()
        .filter(|record| index_of(record) == Some(index))
        .count()
}

/// `getWalletRecord(index)` where at most one record names `index`:
/// [`shared_index`]'s refusal otherwise, where the reference takes the
/// first (design 0013, "The expected signer").
pub fn sole_record(meta: &VaultMeta, index: f64) -> Result<Option<JsValue>, ErrorBody> {
    if records_at(meta, index) > 1 {
        return Err(shared_index(index));
    }
    Ok(meta.record(index))
}

/// The refusal of an index more than one record names, wherever the core
/// picks an account by index to sign, pay or approve as (`accounts.resolve
/// { index }`'s `ambiguous`; design 0013): the file doesn't say which of
/// them the user means, so none signs. `invalid_argument`, with
/// `accounts.remove`'s `data.code` for the same file
/// (`ACCOUNT_INDEX_SHARED`).
pub fn shared_index(index: f64) -> ErrorBody {
    ErrorBody::new(
        ErrorCode::InvalidArgument,
        format!(
            "More than one account has index {}; none signs",
            JsValue::Number(index).js_string().unwrap_or_default()
        ),
    )
    .with_data(json!({ "code": vault_meta::codes::ACCOUNT_INDEX_SHARED }))
}

/// An account's kind as `accounts.resolve` names it, and as `expect` gives
/// it: one the core signs or pays as.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SignerKind {
    Vault,
    Ledger,
    Phone,
    Safe,
}

impl SignerKind {
    fn of(name: &str) -> Option<SignerKind> {
        match name {
            "vault" => Some(SignerKind::Vault),
            "ledger" => Some(SignerKind::Ledger),
            "phone" => Some(SignerKind::Phone),
            "safe" => Some(SignerKind::Safe),
            _ => None,
        }
    }
}

/// The account the core signs or pays as at an index ([`Records::signer`]):
/// its kind, and its address, the key's for a vault account (none while
/// the vault is locked) and the record's for a device's or a Safe.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Signer {
    pub kind: SignerKind,
    pub address: Option<[u8; 20]>,
}

/// The signer a caller expects (design 0013, "The expected signer"): the
/// account it showed the user and the user approved, `expect: { address,
/// kind }` on a request that signs or pays as an account. The core
/// resolves the account again where it signs ([`expected`]) and refuses
/// [`signer_changed`] unless it is this one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Expect {
    pub address: [u8; 20],
    pub kind: SignerKind,
}

impl Expect {
    /// `expect` as a request gives it: exactly `{ address, kind }`, the
    /// address `0x` and 40 hex digits in any case (compared as bytes), the
    /// kind `vault`, `ledger`, `phone` or `safe`; `invalid_argument`
    /// otherwise.
    pub fn parse(value: &serde_json::Value) -> Result<Expect, ErrorBody> {
        let bad =
            |what: &str| ErrorBody::new(ErrorCode::InvalidArgument, format!("expect: {what}"));
        let fields = value
            .as_object()
            .filter(|fields| fields.len() == 2)
            .ok_or_else(|| bad("expected { address, kind }"))?;
        let address = fields
            .get("address")
            .and_then(serde_json::Value::as_str)
            .and_then(|text| text.strip_prefix("0x"))
            .filter(|hex| hex.len() == 40)
            .and_then(|hex| fc_evm::parse_bytes(&format!("0x{hex}"), "address").ok())
            .and_then(|bytes| <[u8; 20]>::try_from(bytes).ok())
            .ok_or_else(|| bad("address: expected 0x and 40 hex digits"))?;
        let kind = fields
            .get("kind")
            .and_then(serde_json::Value::as_str)
            .and_then(SignerKind::of)
            .ok_or_else(|| bad("kind: expected vault, ledger, phone or safe"))?;
        Ok(Expect { address, kind })
    }

    /// A request's optional `expect`, from its params object.
    pub fn of(
        params: &serde_json::Map<String, serde_json::Value>,
    ) -> Result<Option<Expect>, ErrorBody> {
        params.get("expect").map(Expect::parse).transpose()
    }
}

/// `signer_changed` (design 0013, "The expected signer"): the account the
/// core would sign or pay as at `index` isn't the one expected, or the
/// index names no one account it signs as. `data` is `{ index }` alone:
/// nothing of the account found, or of any other, is said.
pub fn signer_changed(index: u64) -> ErrorBody {
    ErrorBody::new(
        ErrorCode::SignerChanged,
        "The account that would sign isn't the one approved",
    )
    .with_data(json!({ "index": index }))
}

/// The account a handler has chosen to sign or pay as, by the request's
/// own form, which `expect` is checked against (design 0013, "The expected
/// signer"): the vault's key at the index (`sign.*`'s account key,
/// `x402.authorize` without a device, a Safe's executor); a Ledger key
/// (`sign.*`'s); a device main names with its address (`x402.authorize`'s
/// `device`, `phone.job`); or a Safe (its steps).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Route {
    Vault,
    Ledger,
    Device { kind: SignerKind, address: [u8; 20] },
    Safe,
}

impl Route {
    fn kind(&self) -> SignerKind {
        match self {
            Route::Vault => SignerKind::Vault,
            Route::Ledger => SignerKind::Ledger,
            Route::Device { kind, .. } => *kind,
            Route::Safe => SignerKind::Safe,
        }
    }
}

/// Checks `expect` against the account the core signs or pays as at
/// `index` now, by the route the handler chose (design 0013, "The expected
/// signer"). Kinds come first: the route's must be `expect`'s, and so must
/// the account's. Once `vault_meta` is moved the account is resolved as
/// `accounts.resolve { index }` resolves it ([`by_index`]): `ambiguous`,
/// `absent`, or a `reason` the core never signs for (a Safe's own `safe`
/// aside, which signs through its owners) is [`signer_changed`]. Then the
/// address: the key's, derived now, for a vault account, the record's for
/// a device's or a Safe; an expected vault account whose key's address
/// can't be told while the vault is locked is `vault_locked`, and nothing
/// signs. Before the move the core reads no records: a vault route's
/// address is the key's at the index, a device's the one main gave with
/// its kind, and a Ledger key or a Safe step answers its own `not_moved`
/// after. `state` is the vault's; a route that never uses the vault's key
/// (a phone's job) needs none.
pub fn expected(
    records: Option<&Records>,
    state: Option<&VaultState>,
    index: u64,
    route: &Route,
    expect: &Expect,
) -> Result<(), ErrorBody> {
    let changed = || signer_changed(index);
    if route.kind() != expect.kind {
        return Err(changed());
    }
    let at = u32::try_from(index).map_err(|_| changed())?;
    let address = match records {
        None => match route {
            Route::Vault => {
                if index > u64::from(fc_approval::MAX_ACCOUNT) {
                    return Err(changed());
                }
                let state = state.ok_or_else(crate::vault::locked)?;
                let key = VaultKey::Index(at)
                    .derive(state)
                    .map_err(crate::vault::locked_or_internal)?;
                fc_evm::address_of(key.signing_key())
            }
            Route::Device { address, .. } => *address,
            Route::Ledger | Route::Safe => return Ok(()),
        },
        Some(records) => {
            records.meta()?;
            let signer = records.signer(state, at).map_err(|_| changed())?;
            if signer.kind != expect.kind {
                return Err(changed());
            }
            match signer.address {
                Some(address) => address,
                None if signer.kind == SignerKind::Vault => return Err(crate::vault::locked()),
                None => return Err(changed()),
            }
        }
    };
    if address != expect.address {
        return Err(changed());
    }
    Ok(())
}

/// `accounts.resolve { index }`'s `status`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Status {
    Ok,
    /// More than one record names the index.
    Ambiguous,
    /// No record at a hardware index.
    Absent,
}

impl Status {
    fn name(self) -> &'static str {
        match self {
            Status::Ok => "ok",
            Status::Ambiguous => "ambiguous",
            Status::Absent => "absent",
        }
    }
}

/// Why the core signs as no account at an index, as `accounts.resolve {
/// index }` reports it ([`Records::signer`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refused {
    /// The snapshot can't be read now (`storage`): a vault journal holds it
    /// back, or the OS failed its read.
    Unread,
    /// `ambiguous`: more than one record names the index.
    Ambiguous,
    /// `absent`: no record at a hardware index.
    Absent,
    /// `ok`, with a `reason` other than `locked`.
    Reason(Unsigned),
}

/// Account `index` as `accounts.resolve { index }` answers it: its status
/// and the first record there's account. The one resolution by index:
/// `accounts.resolve` answers it, and [`Records::signer`] refuses what it
/// refuses for every signing path that picks an account by index. Where
/// the status is `ambiguous` the account is diagnostic only: nothing signs
/// at the index, whatever its `can_sign`.
fn by_index(meta: &VaultMeta, state: Option<&VaultState>, index: u32) -> (Status, Resolved) {
    let resolved = resolve_index(meta, state, index);
    let status = if records_at(meta, f64::from(index)) > 1 {
        Status::Ambiguous
    } else if resolved.signs == Err(Unsigned::DeviceGone) {
        Status::Absent
    } else {
        Status::Ok
    };
    (status, resolved)
}

/// `accounts.resolve`'s answer for `query` over `meta`, against the vault
/// state signing would use. An index's account is the first record there;
/// `status` says whether the question has one answer (design 0013,
/// "`accounts.resolve`"):
///
/// - **By index:** `ok`, or `ambiguous` where more than one record names
///   the index, or `absent` for no record at a hardware index (`account`
///   says so too). An `ambiguous` answer's `account` is the first record,
///   for diagnosis only: signing refuses the index whichever record it is
///   (design 0013, "The expected signer"), so its `can_sign` is never
///   enough without the status.
/// - **By address,** for choosing a signer: the records whose address is
///   it and that may sign (they do, or only the lock stops them) are the
///   candidates; one the core never signs with (its path refused, a Safe,
///   past the limit) doesn't hold the answer back. `prefer_index` picks the
///   candidate at that index if no other record names it, and is
///   `unavailable` while the vault is locked and that index's record has no
///   address only the vault could give. Otherwise one candidate at an index
///   no other record names is `ok`; more is `ambiguous`; none is `ok` with
///   the one record that holds the address and its reason, `ambiguous` for
///   several such, `unavailable` while the vault is locked and a record
///   only it could give an address to might be it, else `absent`. `account`
///   is `null` but for `ok`.
fn resolve(meta: &VaultMeta, state: &VaultState, query: &Query) -> JsValue {
    let mut answer = JsValue::Object(Vec::new());
    answer.set("unlocked", JsValue::Bool(state.is_unlocked()));
    let (status, account) = match query {
        Query::All => {
            answer.set(
                "accounts",
                JsValue::Array(
                    resolve_all(meta, state)
                        .iter()
                        .map(|(resolved, shadowed, duplicate)| {
                            let mut value = resolved.value();
                            value.set("shadowed", JsValue::Bool(*shadowed));
                            value.set("duplicate", JsValue::Bool(*duplicate));
                            value
                        })
                        .collect(),
                ),
            );
            answer.set("active_index", JsValue::Number(meta.active_index()));
            return answer;
        }
        Query::Index(index) => {
            let (status, resolved) = by_index(meta, Some(state), *index);
            (status.name(), Some(resolved))
        }
        Query::Address { address, prefer } => {
            let all = resolve_all(meta, state);
            let shared_keys: std::collections::HashSet<u64> = all
                .iter()
                .filter(|(_, _, duplicate)| *duplicate)
                .map(|(r, _, _)| index_key(r.index))
                .collect();
            let shared = |index: f64| shared_keys.contains(&index_key(index));
            let wanted = checksummed(address);
            let holding: Vec<&Resolved> = all
                .iter()
                .filter(|(r, _, _)| r.address.is_some() && r.address == wanted)
                .map(|(r, _, _)| r)
                .collect();
            let candidates: Vec<&Resolved> = holding
                .iter()
                .copied()
                .filter(|r| r.may_sign() && !shared(r.index))
                .collect();
            // A record holding the address at an index another record names
            // too, which may sign: the file doesn't say which signs, so
            // nothing does. One that never signs doesn't hold it back.
            let blocking = holding.iter().any(|r| shared(r.index) && r.may_sign());
            // A record the vault would sign for once unlocked, whose
            // address only the vault can tell.
            let unresolved = |r: &Resolved| r.address.is_none() && r.signs == Err(Unsigned::Locked);
            // The preferred record, locked, whose key may be this address
            // though it holds none or another: decided once unlocked.
            let preferred_undecided = prefer.is_some_and(|prefer| {
                all.iter().any(|(r, shadowed, _)| {
                    !shadowed
                        && r.index == f64::from(prefer)
                        && r.signs == Err(Unsigned::Locked)
                        && r.address != wanted
                })
            });
            let any_unresolved = all
                .iter()
                .any(|(r, shadowed, _)| !shadowed && unresolved(r));
            let preferred = prefer.and_then(|prefer| {
                candidates
                    .iter()
                    .find(|r| r.index == f64::from(prefer))
                    .copied()
            });
            match preferred {
                Some(found) => ("ok", Some(found.clone())),
                None if preferred_undecided => ("unavailable", None),
                None if candidates.len() == 1 && !blocking => ("ok", Some(candidates[0].clone())),
                None if !candidates.is_empty() || blocking => ("ambiguous", None),
                None if holding.len() == 1 && !any_unresolved => ("ok", Some(holding[0].clone())),
                None if holding.len() > 1 => ("ambiguous", None),
                None if any_unresolved => ("unavailable", None),
                None => ("absent", None),
            }
        }
    };
    answer.set("status", JsValue::string(status));
    answer.set(
        "account",
        account.map_or(JsValue::Null, |resolved| resolved.value()),
    );
    answer
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `getFreedomSigningAddresses` over a locked vault's `meta`.
    fn signers(meta: serde_json::Value, bee: Option<[u8; 20]>) -> SigningAddresses {
        let meta = VaultMeta::load(meta.to_string().as_bytes()).unwrap();
        signing_addresses(&meta, &VaultState::new(), bee, || Ok(true)).unwrap()
    }

    #[test]
    fn freedom_signs_as_its_bee_wallet_and_every_account() {
        let [bee, user, device, other] = [[0xb1; 20], [0xc2; 20], [0xd3; 20], [0xe4; 20]];
        let hex = |a: &[u8; 20]| fc_evm::to_hex(a);
        let all = signers(
            json!({
                "addresses": { "beeWallet": hex(&bee).to_uppercase(), "userWallet": hex(&user) },
                "derivedWallets": [
                    { "index": 0, "name": "Main", "address": hex(&user) },
                    { "index": 1_000_000, "name": "Ledger", "address": hex(&device)[2..].to_owned(), "type": "ledger" },
                ],
            }),
            None,
        );
        assert!(all.complete);
        assert!(all.holds(&bee) && all.holds(&user) && all.holds(&device));
        assert!(!all.holds(&other));
        // An account whose address isn't stored, while the vault is locked.
        let unknown = signers(
            json!({
                "addresses": { "beeWallet": hex(&bee), "userWallet": hex(&user) },
                "derivedWallets": [{ "index": 0, "name": "Main" }, { "index": 1, "name": "Second" }],
            }),
            None,
        );
        assert!(!unknown.complete && unknown.holds(&user));
        // The Bee wallet's: stored, or the unlocked vault's.
        let no_bee = json!({ "addresses": { "userWallet": hex(&user) } });
        assert!(!signers(no_bee.clone(), None).complete);
        let unlocked = signers(no_bee, Some(bee));
        assert!(unlocked.complete && unlocked.holds(&bee));
        // A value that names no address is no address: the list isn't
        // complete, so an owner it misses isn't read as someone else's
        // (#666's review).
        for bad in [
            json!("0x12"),
            json!(1),
            json!({}),
            json!(true),
            json!(format!("{}zz", &hex(&device)[..40])),
        ] {
            let account = signers(
                json!({
                    "addresses": { "beeWallet": hex(&bee), "userWallet": hex(&user) },
                    "derivedWallets": [{ "index": 1_000_000, "name": "Ledger", "type": "ledger", "address": bad }],
                }),
                None,
            );
            assert!(!account.complete, "{bad}");
            let stored_user = signers(
                json!({ "addresses": { "beeWallet": hex(&bee), "userWallet": bad } }),
                None,
            );
            assert!(!stored_user.complete, "{bad}");
            let stored_bee = signers(json!({ "addresses": { "beeWallet": bad } }), None);
            assert!(!stored_bee.complete, "{bad}");
            // The unlocked vault's Bee wallet stands for a damaged stored one.
            let damaged = json!({ "addresses": { "beeWallet": bad, "userWallet": hex(&user) } });
            assert!(signers(damaged, Some(bee)).complete, "{bad}");
        }
    }

    #[test]
    fn with_no_vault_meta_only_no_vault_is_complete() {
        let none = VaultMeta::none();
        let state = VaultState::new();
        let bee = Some([0xb1; 20]);
        let vault = signing_addresses(&none, &state, bee, || Ok(true)).unwrap();
        assert!(!vault.complete && vault.holds(&[0xb1; 20]));
        assert!(
            signing_addresses(&none, &state, None, || Ok(false))
                .unwrap()
                .complete
        );
        let unread = || Err(storage("other"));
        assert!(signing_addresses(&none, &state, None, unread).is_err());
        // Records a journal holds back are no list at all.
        assert!(Records::Pending.meta().is_err() && Records::Unread.meta().is_err());
    }

    /// A look for a vault journal the OS fails says nothing about one:
    /// the snapshot is unread, taken again while no vault job runs, never
    /// held back as a journal there is until a vault job ends.
    #[test]
    fn a_failed_look_for_a_journal_is_an_unread_snapshot() {
        let dir = tempfile::tempdir().unwrap();
        let mut store = Store::new(dir.path().to_path_buf());
        store.configure_moved();
        let failed = |_: &Path| Err(std::io::Error::from(std::io::ErrorKind::PermissionDenied));
        assert!(matches!(store.snapshot_with(failed), Some(Records::Unread)));
        assert!(matches!(
            store.snapshot_with(|_| Ok(true)),
            Some(Records::Pending)
        ));
        assert!(matches!(
            store.snapshot_with(|_| Ok(false)),
            Some(Records::Read(_))
        ));
    }

    #[test]
    fn an_index_is_an_account_only_when_it_fits() {
        assert_eq!(account_index(0.0), Some(0));
        assert_eq!(account_index(1_000_000.0), Some(1_000_000));
        assert_eq!(account_index(f64::from(u32::MAX)), Some(u32::MAX));
        assert_eq!(account_index(f64::from(u32::MAX) + 1.0), None);
        assert_eq!(account_index(-1.0), None);
        assert_eq!(account_index(0.5), None);
    }

    #[test]
    fn an_account_is_what_its_record_says() {
        let ledger = format!("0x{}", "a1".repeat(20));
        let phone = format!("0x{}", "b2".repeat(20));
        let main = format!("0x{}", "c3".repeat(20));
        let text = json!({
            "addresses": { "userWallet": main },
            "derivedWallets": [
                { "index": 0, "name": "Main" },
                { "index": 1, "name": "Spare", "address": phone },
                { "index": 1_000_000, "name": "Ledger", "address": ledger, "type": "ledger", "path": "m" },
                { "index": 1_000_001, "name": "Phone", "address": phone, "type": "remote" },
                { "index": 1_000_002, "name": "Safe", "address": ledger, "type": "safe", "owners": [0] },
                { "index": 1_000_003, "name": "Odd", "address": phone, "type": "other" },
                { "index": 1_000_004, "name": "Bad", "address": "0x12", "type": "remote" },
                { "index": 1_000_005, "name": "Typed", "address": phone, "type": "mnemonic" },
            ],
        })
        .to_string();
        let meta = VaultMeta::load(text.as_bytes()).unwrap();
        let norm = |text: &str| fc_wallet_state::normalize_address(text);
        // A mnemonic record is the vault's, whatever address it stores.
        assert_eq!(account_of(&meta, 0), Account::Vault);
        assert_eq!(account_of(&meta, 1), Account::Vault);
        assert_eq!(account_of(&meta, 1_000_005), Account::Vault);
        assert_eq!(account_of(&meta, 1_000_000), Account::Ledger(norm(&ledger)));
        assert_eq!(account_of(&meta, 1_000_001), Account::Phone(norm(&phone)));
        assert_eq!(account_of(&meta, 1_000_002), Account::Safe);
        assert_eq!(account_of(&meta, 1_000_003), Account::Unknown);
        // The kind is the type's alone: an address that isn't one leaves a
        // phone a phone, with no address any claim agrees with.
        assert_eq!(account_of(&meta, 1_000_004), Account::Phone(None));
        // No record: the vault's below the hardware range, none above.
        assert_eq!(account_of(&meta, 2), Account::Vault);
        assert_eq!(account_of(&meta, 999_999), Account::Vault);
        assert_eq!(account_of(&meta, 1_000_006), Account::Unknown);
        assert_eq!(account_of(&VaultMeta::none(), 0), Account::Vault);
        assert_eq!(account_of(&VaultMeta::none(), 1_000_000), Account::Unknown);
        assert_eq!(
            Account::Phone(norm(&phone)).kind(),
            Some(AccountKind::Phone)
        );
        assert_eq!(Account::Unknown.kind(), None);
    }

    /// A page request's wallets: `accounts.list`'s, the stored addresses
    /// while locked, the default list unwritten; the active index, 0 when
    /// none is stored; none while a journal remains.
    #[test]
    fn a_request_s_wallets_are_the_records_list() {
        let stored = format!("0x{}", "d4".repeat(20));
        let locked = VaultState::new();
        let records = |text: serde_json::Value| {
            Records::Read(VaultMeta::load(text.to_string().as_bytes()).unwrap())
        };
        let (wallets, active) = records(json!({
            "addresses": { "userWallet": stored },
            "derivedWallets": [{ "index": 0, "name": "Main" }, { "index": 1, "address": stored }],
            "activeWalletIndex": 1,
        }))
        .wallets(&locked);
        let addresses: Vec<_> = wallets.iter().map(|w| w.get("address")).collect();
        assert_eq!(addresses, [Some(&JsValue::string(&stored)); 2]);
        assert_eq!(active, Some(JsValue::Number(1.0)));
        let (wallets, active) = records(json!({ "addresses": {} })).wallets(&locked);
        assert_eq!(wallets.len(), 1, "the default list");
        assert_eq!(active, Some(JsValue::Number(0.0)));
        assert_eq!(
            Records::Read(VaultMeta::none()).wallets(&locked),
            (Vec::new(), Some(JsValue::Number(0.0)))
        );
        assert_eq!(Records::Pending.wallets(&locked), (Vec::new(), None));
    }

    /// A page's wallets leave out every record at an index another names
    /// too, whichever comes first, `0` and `-0` one; `accounts.list`'s keep
    /// them. The active index is the file's.
    #[test]
    fn a_page_sees_no_account_at_a_shared_index() {
        let locked = VaultState::new();
        let device = format!("0x{}", "a1".repeat(20));
        for raw in [
            r#"[{"index":0,"name":"Main"},{"index":3,"name":"First"},{"index":3,"name":"Second","address":"DEVICE","type":"remote"},{"index":4,"name":"Four"}]"#,
            r#"[{"index":0,"name":"Main"},{"index":3,"name":"Second","address":"DEVICE","type":"remote"},{"index":4,"name":"Four"},{"index":3,"name":"First"}]"#,
        ] {
            let text = format!(
                r#"{{"derivedWallets":{},"activeWalletIndex":3}}"#,
                raw.replace("DEVICE", &device)
            );
            let records = Records::Read(VaultMeta::load(text.as_bytes()).unwrap());
            let (all, _) = records.wallets(&locked);
            assert_eq!(all.len(), 4, "{raw}");
            let (page, active) = records.page_wallets(&locked);
            let indexes: Vec<_> = page.iter().map(|w| w.get("index").cloned()).collect();
            assert_eq!(
                indexes,
                [Some(JsValue::Number(0.0)), Some(JsValue::Number(4.0))],
                "{raw}"
            );
            assert!(
                !JsValue::Array(page).stringify().contains(&device[2..]),
                "{raw}"
            );
            assert_eq!(active, Some(JsValue::Number(3.0)));
        }
        let text = r#"{"derivedWallets":[{"index":0,"name":"Main"},{"index":-0,"name":"Zero"},{"index":1,"name":"One"}]}"#;
        let records = Records::Read(VaultMeta::load(text.as_bytes()).unwrap());
        let (page, _) = records.page_wallets(&locked);
        assert_eq!(page.len(), 1);
        assert_eq!(page[0].get("index"), Some(&JsValue::Number(1.0)));
        assert_eq!(Records::Pending.page_wallets(&locked), (Vec::new(), None));
    }

    /// The vault signs for an index below the hardware range with a
    /// mnemonic record or none, for a mnemonic record at a path no key of
    /// Freedom's own is at, and for nothing else.
    #[test]
    fn the_vault_signs_for_its_own_records_alone() {
        let device = format!("0x{}", "a1".repeat(20));
        let text = json!({
            "derivedWallets": [
                { "index": 0, "name": "Main" },
                { "index": 1, "name": "Typed", "type": "mnemonic" },
                { "index": 2, "name": "Empty type", "type": "" },
                { "index": 3, "name": "Odd", "type": "other" },
                { "index": 4, "name": "Numbered", "type": 7 },
                { "index": 5, "name": "Low Safe", "address": device, "type": "safe" },
                { "index": 1_000_000, "name": "Ledger", "address": device, "type": "ledger" },
                { "index": 1_000_001, "name": "Phone", "address": device, "type": "remote" },
                { "index": 1_000_002, "name": "Safe", "address": device, "type": "safe" },
                { "index": 1_000_003, "name": "High", "type": "mnemonic" },
                { "index": 1_000_004, "name": "High odd", "type": "other" },
                { "index": 1_000_005, "name": "Path", "type": "mnemonic", "path": "44'/060'/0'/0/2" },
                { "index": 1_000_006, "name": "Path, no type", "path": "m/1" },
                { "index": 1_000_007, "name": "Phone path", "type": "remote", "path": "m/1" },
                { "index": 1_000_008, "name": "Ledger path", "type": "ledger", "path": "m/1" },
                { "index": 1_000_009, "name": "Empty path", "type": "mnemonic", "path": "" },
                { "index": 1_000_010, "name": "Node", "type": "mnemonic", "path": "m/44'/60'/0'/0/1" },
                { "index": 1_000_011, "name": "Key", "type": "mnemonic", "path": "m/44'/73407'/1'" },
                { "index": 1_000_012, "name": "Number", "type": "mnemonic", "path": 7 },
                { "index": 8, "name": "Low path", "path": "m/2" },
                { "index": 9, "name": "Low node", "path": "m/44'/60'/0'/0/1" },
            ],
        })
        .to_string();
        let meta = VaultMeta::load(text.as_bytes()).unwrap();
        for index in [0, 1, 2, 6, 999_999] {
            assert_eq!(vault_key(&meta, index), Ok(VaultKey::Index(index)));
        }
        // Where the record says, whatever its index: the address listed for
        // it is that key's, so a signature is too.
        for (index, path) in [
            (1_000_005, "m/44'/60'/0'/0/2"),
            (1_000_006, "m/1"),
            (8, "m/2"),
        ] {
            assert_eq!(
                vault_key(&meta, index),
                Ok(VaultKey::Path(path.parse().unwrap())),
                "{index}"
            );
        }
        for (index, refusal) in [
            (3, ON_DEVICE),
            (4, ON_DEVICE),
            (5, SAFE_SIGNS),
            (1_000_000, ON_DEVICE),
            (1_000_001, ON_DEVICE),
            (1_000_002, SAFE_SIGNS),
            (1_000_003, ON_DEVICE),
            (1_000_004, ON_DEVICE),
            (1_000_007, ON_DEVICE),
            (1_000_008, ON_DEVICE),
            (1_000_009, ON_DEVICE),
            (1_000_010, WalletPathError::SwarmNode.message()),
            (1_000_011, WalletPathError::Reserved.message()),
            (1_000_012, WalletPathError::Malformed.message()),
            (9, WalletPathError::SwarmNode.message()),
            (1_000_013, DEVICE_GONE),
            (u32::MAX, DEVICE_GONE),
        ] {
            assert_eq!(vault_key(&meta, index), Err(refusal), "{index}");
        }
        // No file: the vault's below the hardware range, gone above.
        assert_eq!(vault_key(&VaultMeta::none(), 7), Ok(VaultKey::Index(7)));
        assert_eq!(vault_key(&VaultMeta::none(), 1_000_000), Err(DEVICE_GONE));
    }

    /// A device record in any form `isAddress` took (`stores.json`'s
    /// `vault_meta` forms among them) is its device at the address
    /// `getAddress` gives, an ICAP past 20 bytes included (41 digits); one
    /// that isn't an address is its device with none.
    #[test]
    fn a_device_record_in_any_accepted_form() {
        let checksummed = "0xA1A1a1a1A1A1A1A1A1a1a1a1a1a1A1A1a1A1a1a1";
        let expected = Some(checksummed.to_lowercase());
        let icap = "XE26QURMT0JTHRKRVCUYL99VJZODRSZWBMT";
        let icap_form = fc_wallet_state::normalize_address(icap);
        let overflow = "XE54ZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZ";
        let overflow_form = Some("0x1343093195196b9fcca7c68ce3fffffffffffffff".to_owned());
        let record = |address: &str| {
            let text = json!({ "derivedWallets": [
                { "index": 0, "name": "Main" },
                { "index": 1_000_000, "name": "Phone", "address": address, "type": "remote" },
                { "index": 1_000_001, "name": "Ledger", "address": address, "type": "ledger" },
            ] })
            .to_string();
            let meta = VaultMeta::load(text.as_bytes()).unwrap();
            (account_of(&meta, 1_000_000), account_of(&meta, 1_000_001))
        };
        for form in [
            checksummed.to_owned(),
            checksummed[2..].to_owned(),
            checksummed.to_lowercase(),
            checksummed[2..].to_lowercase(),
            format!("0x{}", checksummed[2..].to_uppercase()),
            checksummed[2..].to_uppercase(),
        ] {
            assert_eq!(
                record(&form),
                (
                    Account::Phone(expected.clone()),
                    Account::Ledger(expected.clone())
                ),
                "{form}"
            );
        }
        assert!(icap_form.is_some());
        assert_eq!(
            record(icap),
            (
                Account::Phone(icap_form.clone()),
                Account::Ledger(icap_form)
            )
        );
        assert_eq!(
            record(overflow),
            (
                Account::Phone(overflow_form.clone()),
                Account::Ledger(overflow_form)
            )
        );
        for bad in [
            "0xa1A1a1a1A1A1A1A1A1a1a1a1a1a1A1A1a1A1a1a1",
            "0Xa1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1",
            "XE27QURMT0JTHRKRVCUYL99VJZODRSZWBMT",
        ] {
            assert_eq!(
                record(bad),
                (Account::Phone(None), Account::Ledger(None)),
                "{bad}"
            );
        }
    }

    fn resolve_locked(meta: serde_json::Value, query: Query) -> JsValue {
        let meta = VaultMeta::load(meta.to_string().as_bytes()).unwrap();
        resolve(&meta, &VaultState::new(), &query)
    }

    /// While the vault is locked, index 0 without an address of its own
    /// gives `addresses.userWallet`'s, as `getWalletRecord(0)` does, and an
    /// ICAP-held phone address resolves in its hex form.
    #[test]
    fn locked_the_records_say_who_signs() {
        let user = "0x9858EfFD232B4033E47d90003D41EC34EcaEda94";
        let icap = "XE26QURMT0JTHRKRVCUYL99VJZODRSZWBMT";
        let icap_hex = fc_wallet_state::normalize_address(icap).unwrap();
        let meta = json!({
            "addresses": { "userWallet": user.to_lowercase() },
            "derivedWallets": [
                { "index": 0, "name": "Main" },
                { "index": 1_000_000, "name": "Phone", "type": "remote", "address": icap },
            ],
        });
        let main = resolve_locked(meta.clone(), Query::Index(0));
        assert_eq!(main.get("status").unwrap().as_str(), Some("ok"));
        let account = main.get("account").unwrap();
        assert_eq!(account.get("address").unwrap().as_str(), Some(user));
        assert_eq!(account.get("reason").unwrap().as_str(), Some("locked"));
        let phone = resolve_locked(
            meta,
            Query::Address {
                address: icap_hex,
                prefer: None,
            },
        );
        assert_eq!(phone.get("status").unwrap().as_str(), Some("ok"));
        let account = phone.get("account").unwrap();
        assert_eq!(account.get("index").unwrap(), &JsValue::Number(1_000_000.0));
        assert_eq!(account.get("can_sign").unwrap(), &JsValue::Bool(true));
    }

    /// A Safe and an owner at an index two records name: ambiguous, and the
    /// Safe never signs.
    #[test]
    fn a_shared_safe_index_is_ambiguous() {
        let safe = "0x1111111111111111111111111111111111111111";
        let meta = json!({ "derivedWallets": [
            { "index": 0, "name": "Main" },
            { "index": 1_000_000, "name": "Safe", "type": "safe", "address": safe, "owners": [0], "threshold": 1 },
            { "index": 1_000_000, "name": "Phone", "type": "remote", "address": safe },
        ] });
        let answer = resolve_locked(meta.clone(), Query::Index(1_000_000));
        assert_eq!(answer.get("status").unwrap().as_str(), Some("ambiguous"));
        let account = answer.get("account").unwrap();
        assert_eq!(account.get("kind").unwrap().as_str(), Some("safe"));
        assert_eq!(account.get("reason").unwrap().as_str(), Some("safe"));
        let by_address = resolve_locked(
            meta,
            Query::Address {
                address: safe.to_owned(),
                prefer: Some(1_000_000),
            },
        );
        assert_eq!(
            by_address.get("status").unwrap().as_str(),
            Some("ambiguous")
        );
    }

    const ABANDON: &str = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
    /// The `abandon` vault's account 0 and 1 at Freedom's own scheme, and
    /// `m/44'/60'/0'/0/2`'s key.
    const MAIN: &str = "0x9858EfFD232B4033E47d90003D41EC34EcaEda94";
    const SECOND: &str = "0x78839F6054d7ed13918bAe0473BA31b1Ca9D7265";
    const METAMASK: &str = "0xb6716976A3ebe8D39aCEB04372f22Ff8e6802D7A";
    const DEVICE: &str = "0xA1A1a1a1A1A1A1A1A1a1a1a1a1a1A1A1a1A1a1a1";
    const SAFE: &str = "0x1111111111111111111111111111111111111111";

    fn unlocked() -> VaultState {
        let mut state = VaultState::new();
        let ticket = state.ticket();
        let prepared = fc_vault::state::Prepared::new(fc_keys::Mnemonic::parse(ABANDON).unwrap());
        state.install(ticket, prepared, 0, 0).unwrap();
        state
    }

    fn records(wallets: serde_json::Value) -> Records {
        let meta = json!({ "derivedWallets": wallets });
        Records::Read(VaultMeta::load(meta.to_string().as_bytes()).unwrap())
    }

    fn bytes(text: &str) -> [u8; 20] {
        fc_wallet_state::address_bytes(text).unwrap()
    }

    /// The signer by index is `accounts.resolve { index }`'s: `ambiguous`,
    /// `absent` and any `reason` but `locked` refuse it; a Safe signs
    /// through its owners, at its own address; a vault account's address is
    /// its key's while unlocked, none while locked. Every accessor that
    /// picks a key or a record by index refuses a shared one.
    #[test]
    fn the_signer_by_index_is_the_one_accounts_resolve_gives() {
        let wallets = json!([
            { "index": 0, "name": "Main", "address": MAIN },
            { "index": 1, "name": "Stale", "address": SECOND, "path": "m/44'/60'/0'/0/2" },
            { "index": 3, "name": "First" },
            { "index": 3, "name": "Second", "address": DEVICE, "type": "remote" },
            { "index": 5, "name": "Node path", "path": "m/44'/60'/0'/0/1" },
            { "index": 1_000_000, "name": "Ledger", "address": DEVICE, "type": "ledger", "path": "44'/60'/0'/0/0" },
            { "index": 1_000_002, "name": "Safe", "address": SAFE, "type": "safe", "owners": [0], "threshold": 1 },
        ]);
        let records = records(wallets);
        let state = unlocked();
        let vault = |address: &str| {
            Ok(Signer {
                kind: SignerKind::Vault,
                address: Some(bytes(address)),
            })
        };
        assert_eq!(records.signer(Some(&state), 0), vault(MAIN));
        // The key at the record's path, not its stored address.
        assert_eq!(records.signer(Some(&state), 1), vault(METAMASK));
        assert_eq!(records.signer(Some(&state), 3), Err(Refused::Ambiguous));
        assert_eq!(
            records.signer(Some(&state), 4).map(|s| s.kind),
            Ok(SignerKind::Vault)
        );
        assert_eq!(
            records.signer(Some(&state), 5),
            Err(Refused::Reason(Unsigned::Path))
        );
        assert_eq!(
            records.signer(Some(&state), 1_000_000),
            Ok(Signer {
                kind: SignerKind::Ledger,
                address: Some(bytes(DEVICE)),
            })
        );
        assert_eq!(
            records.signer(Some(&state), 1_000_001),
            Err(Refused::Absent)
        );
        assert_eq!(
            records.signer(Some(&state), 1_000_002),
            Ok(Signer {
                kind: SignerKind::Safe,
                address: Some(bytes(SAFE)),
            })
        );
        // Locked: the vault's address isn't known.
        assert_eq!(
            records.signer(Some(&VaultState::new()), 0),
            Ok(Signer {
                kind: SignerKind::Vault,
                address: None,
            })
        );
        assert_eq!(
            Records::Pending.signer(Some(&state), 0),
            Err(Refused::Unread)
        );
        // Each accessor by index refuses the shared one.
        let shared = |body: ErrorBody| {
            assert_eq!(body.code, ErrorCode::InvalidArgument);
            assert_eq!(body.data, Some(json!({ "code": "ACCOUNT_INDEX_SHARED" })));
        };
        shared(records.vault_key(3).unwrap_err());
        shared(records.ledger_account(3).unwrap_err());
        shared(records.account(3).unwrap_err());
        shared(records.sole_record(3.0).unwrap_err());
        assert!(records.vault_key(0).is_ok());
        assert!(records.sole_record(0.0).unwrap().is_some());
    }

    /// `expect` against the signer: its kind and address, compared as
    /// bytes; `signer_changed` with the index alone for any difference or
    /// an index that names no one account; `vault_locked` for a vault
    /// account while locked. Before the move the vault's key at the index
    /// is compared, and a device's account is main's word.
    #[test]
    fn an_expected_signer_is_the_one_found_or_signer_changed() {
        let records = records(json!([
            { "index": 0, "name": "Main", "address": MAIN },
            { "index": 1, "name": "Stale", "address": SECOND, "path": "m/44'/60'/0'/0/2" },
            { "index": 3, "name": "First" },
            { "index": 3, "name": "Second" },
            { "index": 1_000_000, "name": "Ledger", "address": DEVICE, "type": "ledger", "path": "44'/60'/0'/0/0" },
            { "index": 1_000_002, "name": "Safe", "address": SAFE, "type": "safe", "owners": [0], "threshold": 1 },
        ]));
        let state = unlocked();
        let expect = |address: &str, kind: &str| {
            Expect::parse(&json!({ "address": address, "kind": kind })).unwrap()
        };
        // The route the handler takes, as its request's form chose it: the
        // expected kind's here, unless a case names another.
        let route_of = |e: &Expect| match e.kind {
            SignerKind::Vault => Route::Vault,
            SignerKind::Ledger => Route::Ledger,
            SignerKind::Safe => Route::Safe,
            SignerKind::Phone => Route::Device {
                kind: SignerKind::Phone,
                address: e.address,
            },
        };
        let check = |records: Option<&Records>, state: &VaultState, index: u64, e: Expect| {
            expected(records, Some(state), index, &route_of(&e), &e)
        };
        let changed = |result: Result<(), ErrorBody>, index: u64| {
            let body = result.unwrap_err();
            assert_eq!(body.code, ErrorCode::SignerChanged, "{index}");
            assert_eq!(body.data, Some(json!({ "index": index })));
        };
        assert!(check(Some(&records), &state, 0, expect(MAIN, "vault")).is_ok());
        assert!(
            check(
                Some(&records),
                &state,
                0,
                expect(&MAIN.to_lowercase(), "vault")
            )
            .is_ok()
        );
        changed(check(Some(&records), &state, 0, expect(MAIN, "ledger")), 0);
        changed(check(Some(&records), &state, 0, expect(SECOND, "vault")), 0);
        // The stored address isn't the key's: only the key's is the signer.
        changed(check(Some(&records), &state, 1, expect(SECOND, "vault")), 1);
        assert!(check(Some(&records), &state, 1, expect(METAMASK, "vault")).is_ok());
        changed(check(Some(&records), &state, 3, expect(MAIN, "vault")), 3);
        changed(
            check(Some(&records), &state, 1_000_001, expect(DEVICE, "ledger")),
            1_000_001,
        );
        assert!(check(Some(&records), &state, 1_000_000, expect(DEVICE, "ledger")).is_ok());
        assert!(check(Some(&records), &state, 1_000_002, expect(SAFE, "safe")).is_ok());
        changed(
            check(Some(&records), &state, 1_000_002, expect(SAFE, "vault")),
            1_000_002,
        );
        changed(
            check(
                Some(&records),
                &state,
                u64::from(u32::MAX) + 1,
                expect(MAIN, "vault"),
            ),
            u64::from(u32::MAX) + 1,
        );
        let locked = check(Some(&records), &VaultState::new(), 0, expect(MAIN, "vault"));
        assert_eq!(locked.unwrap_err().code, ErrorCode::VaultLocked);
        // Kinds come before the lock: a vault account expected as another
        // kind, or a device's expected as a vault account, is a change,
        // locked or not, and with no vault state at all.
        let locked_state = VaultState::new();
        for state in [Some(&state), Some(&locked_state), None] {
            let phone = expect(MAIN, "phone");
            let route = route_of(&phone);
            changed(expected(Some(&records), state, 0, &route, &phone), 0);
            let ledger = expect(DEVICE, "ledger");
            changed(
                expected(Some(&records), state, 0, &Route::Ledger, &ledger),
                0,
            );
            let vault = expect(DEVICE, "vault");
            changed(
                expected(Some(&records), state, 1_000_000, &Route::Vault, &vault),
                1_000_000,
            );
        }
        // The route the handler took must be the expected kind's, whatever
        // the record: a vault key's request expecting a Ledger is a change.
        let ledger = expect(DEVICE, "ledger");
        changed(
            expected(
                Some(&records),
                Some(&state),
                1_000_000,
                &Route::Vault,
                &ledger,
            ),
            1_000_000,
        );
        // A device's needs no key.
        assert!(
            check(
                Some(&records),
                &VaultState::new(),
                1_000_000,
                expect(DEVICE, "ledger")
            )
            .is_ok()
        );
        // Before the move: the vault's key at the index for the vault's
        // route; main's word on a device, its kind and address; a Ledger
        // key or a Safe step answers its own `not_moved` after.
        assert!(check(None, &state, 0, expect(MAIN, "vault")).is_ok());
        changed(check(None, &state, 1, expect(METAMASK, "vault")), 1);
        changed(
            expected(
                None,
                Some(&state),
                0,
                &Route::Vault,
                &expect(MAIN, "ledger"),
            ),
            0,
        );
        let device = Route::Device {
            kind: SignerKind::Phone,
            address: bytes(DEVICE),
        };
        assert!(expected(None, None, 1_000_001, &device, &expect(DEVICE, "phone")).is_ok());
        changed(
            expected(None, None, 1_000_001, &device, &expect(MAIN, "phone")),
            1_000_001,
        );
        changed(
            expected(None, None, 1_000_001, &device, &expect(DEVICE, "ledger")),
            1_000_001,
        );
        let locked = expected(
            None,
            Some(&locked_state),
            0,
            &Route::Vault,
            &expect(MAIN, "vault"),
        );
        assert_eq!(locked.unwrap_err().code, ErrorCode::VaultLocked);
        // Its shape.
        for bad in [
            json!({ "address": MAIN }),
            json!({ "address": MAIN, "kind": "vault", "index": 0 }),
            json!({ "address": MAIN, "kind": "unknown" }),
            json!({ "address": &MAIN[2..], "kind": "vault" }),
            json!({ "address": format!("0X{}", &MAIN[2..]), "kind": "vault" }),
            json!({ "address": "0x12", "kind": "vault" }),
            json!({ "address": 7, "kind": "vault" }),
            json!("vault"),
        ] {
            let body = Expect::parse(&bad).unwrap_err();
            assert_eq!(body.code, ErrorCode::InvalidArgument, "{bad}");
        }
    }
}
