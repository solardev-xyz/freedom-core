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
//! - **A Ledger's methods** (design 0016, "Accounts"; LDG-2's L3), once
//!   moved: `ledger.accounts`' check reads the records no device has
//!   matched from that snapshot ([`Records::ledger_checks`]), and keeps
//!   what the device answered on each ([`Op::LedgerChecked`]); `ledger.add`
//!   writes the record of the address the device showed
//!   ([`Op::LedgerAdd`]). Each end queues here like an `accounts.*` request,
//!   behind the vault's jobs, so no write meets a vault create's or
//!   import's.

use std::path::PathBuf;

use fc_approval::standing::AccountKind;
use fc_evm::checksum_address;
use fc_json::JsValue;
use fc_keys::{Secp256k1Key, WalletPath, WalletPathError};
use fc_ledger::LedgerPath;
use fc_protocol::error::{ErrorBody, ErrorCode};
use fc_safe::{Setup, parse_salt};
use fc_store::file::{Read, read_file, set_aside, write_file};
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
    "accounts.remove",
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
    Remove {
        index: f64,
        /// The origins of the Swarm feeds main found naming the account.
        swarm_origins: Vec<String>,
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
        Store { dir, moved: false }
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
        if !self.moved {
            return None;
        }
        // While a vault journal remains the file may be a replaced vault's.
        if !matches!(crate::vault_meta_journal::remaining(&self.dir), Ok(false)) {
            return Some(Records::Pending);
        }
        let meta = match read_file(&self.path(), vault_meta::MAX_FILE_BYTES) {
            Read::Bytes(bytes) => VaultMeta::load(&bytes).unwrap_or_else(|_| VaultMeta::none()),
            Read::Missing | Read::Unreadable => VaultMeta::none(),
            Read::Failed(_) => return Some(Records::Unread),
        };
        Some(Records::Read(meta))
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
        Ok(match read_file(&self.path(), vault_meta::MAX_FILE_BYTES) {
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
            "accounts.remove" => {
                let p = members(raw, &["index", "swarm_references"])?;
                Op::Remove {
                    index: number(&p, "index")?,
                    swarm_origins: origins(&p)?,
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

    /// The file as it stands. A damaged one reads as no file; once moved it
    /// is renamed aside first, and a failed rename fails the request. So
    /// does a read the OS failed: the file may be whole, so it stays, no
    /// write replaces it, and the next request reads it again.
    fn load(&self) -> Result<VaultMeta, ErrorBody> {
        let reason = match read_file(&self.path(), vault_meta::MAX_FILE_BYTES) {
            Read::Missing => return Ok(VaultMeta::none()),
            Read::Bytes(bytes) => match VaultMeta::load(&bytes) {
                Ok(meta) => return Ok(meta),
                Err(unreadable) => unreadable.reason(),
            },
            Read::Unreadable => "unreadable_file",
            Read::Failed(_) if !self.moved => return Ok(VaultMeta::none()),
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
            return Ok(VaultMeta::none());
        }
        let renamed = set_aside(&self.dir, vault_meta::FILE_NAME);
        crate::log::warn(
            "vault-meta.json can't be read: renamed aside",
            json!({ "reason": reason, "renamed": renamed.is_ok() }),
        );
        match renamed {
            Ok(_) => Ok(VaultMeta::none()),
            Err(e) => Err(storage(crate::secrets::io_kind(&e))),
        }
    }

    /// Writes the file: whether the change is durable.
    fn save(&self, meta: &VaultMeta) -> Result<bool, ErrorBody> {
        if !self.moved {
            return Err(not_moved());
        }
        let text = meta.text().ok_or_else(crate::vault::internal)?;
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
        op: Op,
        state: &VaultState,
        approvals: &mut Approvals,
        pending: &SafePending,
    ) -> Result<JsValue, ErrorBody> {
        let op = match op {
            Op::LedgerChecked { accounts, checks } => {
                return Ok(self.ledger_checked(accounts, &checks));
            }
            op => op,
        };
        if op.writes() && !self.moved {
            return Err(not_moved());
        }
        let mut meta = self.load()?;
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
            Op::List => {
                let listed = meta.list(|accounts| derive_all(state, accounts))?;
                answer.set("wallets", JsValue::Array(listed.value));
                // Before the move the default is answered, not written.
                listed.wrote && self.moved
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
    /// the store not moved) is a failed check: logged, `mismatched` empty.
    fn ledger_checked(&self, accounts: JsValue, checks: &[(LedgerCheck, [u8; 20])]) -> JsValue {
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
        let mut durable = true;
        if removal.safe {
            let address = meta
                .record(index)
                .and_then(|record| record.get("address").and_then(value_address_bytes));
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
        let changed = meta.remove(index, swarm_origins).map_err(refused)?;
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
    /// A vault journal remained when it was taken: the files may be a
    /// replaced vault's. Every check answers `storage`, as the vault's
    /// reads do, until recovery finishes it and the next snapshot is taken.
    Pending,
    /// The OS failed the file's read. Every check answers `storage`, and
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

    /// Account `index` as the snapshot records it.
    pub fn account(&self, index: u32) -> Result<Account, ErrorBody> {
        match self {
            Records::Pending | Records::Unread => Err(storage("other")),
            Records::Read(meta) => Ok(account_of(meta, index)),
        }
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
    /// the reference's refusal, `invalid_argument` with its message, if it
    /// doesn't.
    pub fn vault_key(&self, index: u32) -> Result<VaultKey, ErrorBody> {
        match self {
            Records::Pending | Records::Unread => Err(storage("other")),
            Records::Read(meta) => vault_key(meta, index)
                .map_err(|message| ErrorBody::new(ErrorCode::InvalidArgument, message)),
        }
    }

    /// A Ledger key's record ([`ledger_account`]): `invalid_argument` with
    /// its message if account `index` has none a Ledger signs for.
    pub fn ledger_account(&self, index: u32) -> Result<fc_ledger::Account, ErrorBody> {
        match self {
            Records::Pending | Records::Unread => Err(storage("other")),
            Records::Read(meta) => ledger_account(meta, index)
                .map_err(|message| ErrorBody::new(ErrorCode::InvalidArgument, message)),
        }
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
fn account_index(index: f64) -> Option<u32> {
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
fn derive_one(state: &VaultState, index: f64) -> Result<Option<String>, ErrorBody> {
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
}
