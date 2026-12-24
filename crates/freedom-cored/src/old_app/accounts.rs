//! The accounts of the app before this core, taken into `vault-meta.json`
//! (design 0021, "Accounts"). Its list doesn't say which phrase it goes with,
//! and under another one each name would stand for another key. So the wallet
//! has to be open, and the old one has to have its address.

use std::path::Path;

use fc_store::file::{Read, read_file, write_file};
use fc_store::fsx::Done;
use fc_vault::state::VaultState;
use fc_wallet_state::vault_meta::{self, OldAccount, VaultMeta};
use serde::Deserialize;
use serde_json::value::RawValue;

use crate::accounts::{self, STORE};
use crate::old_wallet::{self, OldApp};
use crate::secrets::io_kind;
use crate::testhooks::GrantWrite;
use crate::vault::{OpError, invalid_parameters, locked};
use fc_protocol::error::ErrorBody;

/// Far more than anyone has: each one's address is derived.
const MOST: usize = 1000;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Row {
    index: u32,
    name: String,
    hidden: bool,
    active: bool,
}

pub struct Accounts {
    rows: Vec<OldAccount>,
    /// The user's word that the wallet is the one the list goes with, where
    /// there is no old one to say so.
    same_phrase: bool,
}

impl Accounts {
    /// Each row has to have its form: one that was left out would give its
    /// address to a new account.
    pub fn new(rows: &[Box<RawValue>], same_phrase: bool) -> Result<Accounts, ErrorBody> {
        if rows.len() > MOST {
            return Err(invalid_parameters());
        }
        let account = |row: &RawValue| -> Result<OldAccount, ErrorBody> {
            let row: Row = serde_json::from_str(row.get()).map_err(|_| invalid_parameters())?;
            Ok(OldAccount {
                index: row.index,
                name: row.name,
                hidden: row.hidden,
                active: row.active,
                address: String::new(),
            })
        };
        Ok(Accounts {
            rows: rows
                .iter()
                .map(|row| account(row))
                .collect::<Result<_, _>>()?,
            same_phrase,
        })
    }

    /// Gives each account the address the open wallet has for it.
    pub fn open(&mut self, state: &VaultState) -> Result<(), ErrorBody> {
        for account in &mut self.rows {
            let address = accounts::derive_one(state, account.index.into())?;
            account.address = address.ok_or_else(locked)?;
        }
        Ok(())
    }

    pub fn len(&self) -> usize {
        self.rows.len()
    }

    /// Writes them, for the vault of `wallet`. `may` is asked once, right
    /// before.
    pub fn take(
        &self,
        dir: &Path,
        mut meta: VaultMeta,
        old: &OldApp,
        may: &dyn Fn() -> Result<(), OpError>,
    ) -> Result<(), OpError> {
        meta.take_old(&self.rows)
            .map_err(|_| OpError::Invalid("Not a list of accounts"))?;
        // The main one is there, and comes first.
        let main = self.rows.first().map(|main| main.address.as_str());
        if main != meta.user_wallet() {
            return Err(OpError::OtherWallet);
        }
        old_wallet::is_it(old, main.unwrap_or_default(), self.same_phrase)?;
        let text = meta.text().ok_or(OpError::Internal)?;
        if text.len() > vault_meta::MAX_FILE_BYTES {
            return Err(OpError::Invalid("More than the file holds"));
        }
        may()?;
        let path = dir.join(vault_meta::FILE_NAME);
        match write_file(&path, text.as_bytes(), &GrantWrite(STORE)) {
            Ok(Done::Durable) => {}
            Ok(Done::NotDurable) => return Err(OpError::Storage("not_durable")),
            Err(error) => return Err(OpError::Storage(io_kind(&error))),
        }
        match read(dir) {
            Some(there) if there == meta => Ok(()),
            _ => Err(OpError::Storage("changed")),
        }
    }
}

/// The file, where it can be read. What can't be stays where it is.
pub fn read(dir: &Path) -> Option<VaultMeta> {
    match read_file(&dir.join(vault_meta::FILE_NAME), vault_meta::MAX_FILE_BYTES) {
        Read::Bytes(bytes) => VaultMeta::load(&bytes).ok(),
        _ => None,
    }
}
