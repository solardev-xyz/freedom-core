//! The feeds of the app before this core, and the key each site signs them
//! with (design 0021, "`feeds`"). Under another key a feed has another owner,
//! and its readers never see an update again, without anyone noticing. So the
//! wallet has to be open: each feed is compared with the owner its site's key
//! gives it.

use std::collections::{HashMap, HashSet};
use std::path::Path;

use fc_protocol::error::ErrorBody;
use fc_store::file::{Read, read_file};
use fc_swarm_provider::site_keys::SiteKey;
pub use fc_swarm_provider::stores::feeds::FILE_NAME;
use fc_swarm_provider::stores::feeds::{FeedStore, MAX_FILE_BYTES, OldFeed, OldIdentity, OldSite};
use fc_vault::state::VaultState;
use serde::Deserialize;
use serde_json::value::RawValue;

use super::sites::{FORM, Left, Ms, OfASite, Sorted, is_batch, numbered};
use super::write;
use crate::signing::{KeyRef, derive};
use crate::swarm::stores::FEEDS_HOOKS;
use crate::vault::{OpError, invalid_parameters};

/// Its site isn't there, or was left itself.
const SITE: &str = "site";
/// The wallet has another key for it: it is from an earlier one.
const OWNER: &str = "owner";

/// Far more than anyone has: each one's key is derived.
const MOST_SITES: usize = 10_000;

#[derive(Deserialize)]
#[serde(rename_all = "lowercase", deny_unknown_fields)]
enum Row {
    Site(Box<RawValue>),
    Feed(Box<RawValue>),
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Site {
    origin: String,
    /// The id the core has for it.
    key: Key,
    granted_at_ms: Ms,
    may_write: bool,
}

#[derive(Clone, Copy, Deserialize)]
#[serde(try_from = "String")]
struct Key(OldIdentity);

impl TryFrom<String> for Key {
    type Error = &'static str;
    fn try_from(id: String) -> Result<Key, Self::Error> {
        OldIdentity::of(&id).map(Key).ok_or("not a key's id")
    }
}

/// Of a site's row that may be wrong elsewhere.
#[derive(Deserialize)]
struct KeyOnly {
    key: Key,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Feed {
    origin: String,
    name: String,
    topic: String,
    owner: String,
    manifest: String,
    created_at_ms: Ms,
    updated_at_ms: Option<Ms>,
    reference: Option<String>,
}

impl OfASite for Site {
    fn origin(&self) -> &str {
        &self.origin
    }
}

impl Feed {
    /// Its topic is made of its site and its name, and a site is only ever
    /// asked for those two.
    fn is_one(&self) -> bool {
        let topic = fc_evm::keccak256(format!("{}/{}", self.origin, self.name).as_bytes());
        let is_reference = |text: &str| is_reference(text);
        fc_swarm_provider::chunks::hex(&topic) == self.topic
            && is_reference(&self.manifest)
            && self.reference.as_deref().is_none_or(is_reference)
    }
}

/// 32 bytes, or 64 where it is encrypted, in lowercase hex.
pub(super) fn is_reference(text: &str) -> bool {
    match text.len() {
        128 => text.is_ascii() && is_batch(&text[..64]) && is_batch(&text[64..]),
        _ => is_batch(text),
    }
}

pub struct Feeds {
    sites: Vec<Site>,
    feeds: Vec<(usize, Feed)>,
    left: Vec<Left>,
    /// The counter's next index.
    next: u32,
    /// What the open wallet's keys own, by their site.
    owners: HashMap<String, [u8; 20]>,
}

impl Feeds {
    /// Two rows for one site, or for one name of a site, are the app's
    /// mistake.
    pub fn new(rows: &[Box<RawValue>]) -> Result<Feeds, ErrorBody> {
        let mut left = Vec::new();
        let (mut sites, mut feeds) = (Vec::new(), Vec::new());
        for (row, text) in numbered(rows) {
            match serde_json::from_str(text.get()) {
                Ok(Row::Site(site)) => sites.push((row, site)),
                Ok(Row::Feed(feed)) => feeds.push((row, feed)),
                Err(_) => left.push(Left { row, reason: FORM }),
            }
        }
        if sites.len() > MOST_SITES {
            return Err(invalid_parameters());
        }
        // Past every index that was ever given away, whatever became of its
        // row.
        let counted = sites.iter().filter_map(|(_, site)| {
            let site: KeyOnly = serde_json::from_str(site.get()).ok()?;
            match site.key.0 {
                OldIdentity::Counter(index) => Some(index + 1),
                OldIdentity::Node | OldIdentity::Site(_) => None,
            }
        });
        let next = counted.max().unwrap_or_default();
        let site_rows = sites.iter().map(|(row, site)| (*row, &**site));
        let sorted = Sorted::<Site>::new(site_rows)?;
        left.extend(sorted.left);
        let sites: Vec<Site> = sorted.rows.into_iter().map(|(_, site)| site).collect();

        let there: HashSet<&str> = sites.iter().map(|site| site.origin.as_str()).collect();
        let mut names = HashSet::new();
        let mut kept = Vec::new();
        for (row, feed) in feeds {
            let Ok(feed) = serde_json::from_str::<Feed>(feed.get()) else {
                left.push(Left { row, reason: FORM });
                continue;
            };
            if !names.insert((feed.origin.clone(), feed.name.clone())) {
                return Err(invalid_parameters());
            }
            let reason = match () {
                () if !feed.is_one() => FORM,
                () if !there.contains(feed.origin.as_str()) => SITE,
                () => {
                    kept.push((row, feed));
                    continue;
                }
            };
            left.push(Left { row, reason });
        }
        Ok(Feeds {
            sites,
            feeds: kept,
            left,
            next,
            owners: HashMap::new(),
        })
    }

    /// Derives the owner of each site's feeds.
    pub fn open(&mut self, state: &VaultState) -> Result<(), ErrorBody> {
        for site in &self.sites {
            let key = match site.key.0 {
                OldIdentity::Node => KeyRef::BeeWallet,
                OldIdentity::Counter(index) => KeyRef::Publisher(index),
                OldIdentity::Site(index) => {
                    KeyRef::SitePublisher(SiteKey::publisher(&site.origin, index.into()))
                }
            };
            let owner = *derive(state, key)?.address().as_bytes();
            self.owners.insert(site.origin.clone(), owner);
        }
        Ok(())
    }

    /// The store, how many rows are in it, and those that aren't.
    pub fn build(self) -> Result<(FeedStore, usize, Vec<Left>), OpError> {
        let mut left = self.left;
        let mut feeds: HashMap<String, Vec<OldFeed>> = HashMap::new();
        let mut taken = self.sites.len();
        for (row, feed) in self.feeds {
            let owner = fc_wallet_state::address_bytes(&feed.owner)
                .or_else(|| fc_wallet_state::address_bytes(&format!("0x{}", feed.owner)));
            let owner = match owner {
                None => {
                    left.push(Left { row, reason: FORM });
                    continue;
                }
                Some(owner) if self.owners.get(&feed.origin) != Some(&owner) => {
                    left.push(Left { row, reason: OWNER });
                    continue;
                }
                Some(owner) => owner,
            };
            taken += 1;
            feeds.entry(feed.origin).or_default().push(OldFeed {
                name: feed.name,
                topic: feed.topic,
                owner: fc_evm::checksum_address(&owner),
                manifest_reference: feed.manifest,
                created_at: feed.created_at_ms.0,
                last_updated: feed.updated_at_ms.map(|at| at.0),
                last_reference: feed.reference,
            });
        }
        let sites = self.sites.into_iter().map(|site| OldSite {
            feeds: feeds.remove(&site.origin).unwrap_or_default(),
            key: site.origin,
            identity: site.key.0,
            granted_at: site.granted_at_ms.0,
            feed_granted: site.may_write,
        });
        let store = FeedStore::from_old_app(sites.collect(), self.next)
            .map_err(|_| OpError::Invalid("More than the file holds"))?;
        left.sort_by_key(|left| left.row);
        Ok((store, taken, left))
    }
}

/// The file, where it reads. What doesn't stays where it is.
pub fn read(root: &Path) -> Option<FeedStore> {
    match read_file(&root.join(FILE_NAME), MAX_FILE_BYTES) {
        Read::Bytes(bytes) => FeedStore::reads(&bytes),
        _ => None,
    }
}

/// Writes it whole, and reads it back. `may` is asked once, right before.
pub fn take(
    root: &Path,
    store: &FeedStore,
    may: &dyn Fn() -> Result<(), OpError>,
) -> Result<(), OpError> {
    let text = store
        .text()
        .map_err(|_| OpError::Invalid("More than the file holds"))?;
    may()?;
    write(&root.join(FILE_NAME), &text, FEEDS_HOOKS)?;
    match read(root).as_ref() == Some(store) {
        true => Ok(()),
        false => Err(OpError::Storage("changed")),
    }
}
