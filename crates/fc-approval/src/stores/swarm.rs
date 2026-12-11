//! `swarm-permissions.json` (the reference's `swarm/swarm-permissions.js`).
//!
//! Per key: `{ origin, connectedAt, lastUsed, autoApprove: { publish, feeds,
//! signing, messaging }, messaging?: { grantedAt }, act?: { [publisher]:
//! { grantedAt } } }`, times in wall-clock milliseconds. Q9's limits don't
//! cover it: its flags keep today's rules. `act` is freedom-browser main's
//! #1187: the publishers whose ACT shares the site may open without a
//! prompt, each by its compressed key in lowercase ([`act_publisher`]).

use super::{
    Applied, Effect, JsValue, Refused, ToPrimitiveError, Unreadable, assign, number, object,
    parse_sites, props, records_by_last_used, remove, set_auto_approve, text_of, truthy,
};

/// A Swarm rule ("Always allow" for one kind of request).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SwarmFlag {
    Publish,
    Feeds,
    Signing,
    Messaging,
}

impl SwarmFlag {
    pub const ALL: [SwarmFlag; 4] = [
        SwarmFlag::Publish,
        SwarmFlag::Feeds,
        SwarmFlag::Signing,
        SwarmFlag::Messaging,
    ];

    /// Its field in `autoApprove`.
    pub fn name(self) -> &'static str {
        match self {
            SwarmFlag::Publish => "publish",
            SwarmFlag::Feeds => "feeds",
            SwarmFlag::Signing => "signing",
            SwarmFlag::Messaging => "messaging",
        }
    }

    /// The flag a name gives; none for another name (the reference's
    /// `VALID_AUTO_APPROVE_TYPES`, which answers `false` for one).
    pub fn from_name(name: &str) -> Option<SwarmFlag> {
        SwarmFlag::ALL.into_iter().find(|flag| flag.name() == name)
    }
}

/// An ACT publisher's key as main's `normalizeActPublisher` (#1187,
/// `act-publisher.js`) gives it: a secp256k1 public key, compressed
/// (`02`/`03`, 33 bytes) or whole (`04`, 65 bytes), in hex of either case
/// with or without a lowercase `0x`, and a point on the curve, as its
/// compressed key's 66 lowercase hex characters. `None` for anything else,
/// a hybrid key (`06`/`07`) among them.
pub fn act_publisher(text: &str) -> Option<String> {
    use k256::elliptic_curve::sec1::ToSec1Point;
    let hex = text.strip_prefix("0x").unwrap_or(text);
    let prefix = hex.get(..2)?;
    match (prefix, hex.len()) {
        ("02" | "03", 66) | ("04", 130) => {}
        _ => return None,
    }
    let bytes: Vec<u8> = (0..hex.len())
        .step_by(2)
        .map(|at| {
            let pair = hex.get(at..at + 2)?;
            // `[0-9a-fA-F]` only: no sign, no space.
            if !pair.bytes().all(|b| b.is_ascii_hexdigit()) {
                return None;
            }
            u8::from_str_radix(pair, 16).ok()
        })
        .collect::<Option<_>>()?;
    let key = k256::PublicKey::from_sec1_bytes(&bytes).ok()?;
    let point = key.as_affine().to_sec1_point(true);
    Some(
        point
            .as_bytes()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect(),
    )
}

/// The reference's `DEFAULT_AUTO_APPROVE`.
fn default_auto_approve() -> JsValue {
    let mut rules = object();
    for flag in SwarmFlag::ALL {
        rules.set(flag.name(), JsValue::Bool(false));
    }
    rules
}

/// The Swarm store.
#[derive(Debug, Clone, PartialEq)]
pub struct SwarmStore {
    entries: JsValue,
}

impl Default for SwarmStore {
    fn default() -> Self {
        SwarmStore { entries: object() }
    }
}

impl SwarmStore {
    pub fn new() -> Self {
        SwarmStore::default()
    }

    pub fn load(bytes: &[u8]) -> Result<Self, Unreadable> {
        Ok(SwarmStore {
            entries: parse_sites(bytes)?,
        })
    }

    pub fn text(&self) -> Result<String, Refused> {
        text_of(&self.entries)
    }

    /// The key's entry (`getPermission`): the site is connected.
    pub fn entry(&self, key: &str) -> Option<&JsValue> {
        self.entries.get(key)
    }

    /// Every entry, most recently used first (`getAllPermissions`), or the
    /// reference's throw.
    pub fn records(&self) -> Result<Vec<&JsValue>, ToPrimitiveError> {
        records_by_last_used(&self.entries)
    }

    /// A connect (`grantPermission`): the key's entry, new or replaced where
    /// it stands, with no rule and no messaging grant.
    pub fn connect(&mut self, key: &str, now_ms: u64) -> Applied<JsValue> {
        let mut entry = object();
        entry.set("origin", JsValue::string(key));
        entry.set("connectedAt", number(now_ms));
        entry.set("lastUsed", number(now_ms));
        entry.set("autoApprove", default_auto_approve());
        self.entries.set(key, entry.clone());
        Applied::new(entry, Effect::Widening)
    }

    /// A disconnect (`revokePermission`): whether the key had an entry.
    pub fn revoke(&mut self, key: &str) -> Applied<bool> {
        if remove(&mut self.entries, key).is_some() {
            Applied::new(true, Effect::Narrowing)
        } else {
            Applied::new(false, Effect::Unchanged)
        }
    }

    /// A use (`updateLastUsed`). Whether the key has an entry.
    pub fn touch(&mut self, key: &str, now_ms: u64) -> Applied<bool> {
        let Some(entry) = self.entries.get_mut(key) else {
            return Applied::new(false, Effect::Unchanged);
        };
        assign(entry, "lastUsed", number(now_ms));
        Applied::new(true, Effect::Neutral)
    }

    /// Whether the flag is on (`getAutoApprove`: `=== true`).
    pub fn flag(&self, key: &str, flag: SwarmFlag) -> bool {
        self.entries
            .get(key)
            .and_then(|entry| entry.get("autoApprove"))
            .and_then(|rules| rules.get(flag.name()))
            == Some(&JsValue::Bool(true))
    }

    /// A flag turned on or off (`setAutoApprove`). Whether the key has an
    /// entry.
    pub fn set_flag(&mut self, key: &str, flag: SwarmFlag, enabled: bool) -> Applied<bool> {
        let Some(entry) = self.entries.get_mut(key) else {
            return Applied::new(false, Effect::Unchanged);
        };
        set_auto_approve(entry, default_auto_approve, flag.name(), enabled);
        let effect = if enabled {
            Effect::Widening
        } else {
            Effect::Narrowing
        };
        Applied::new(true, effect)
    }

    /// Whether the key holds the messaging grant (`hasMessagingGrant`:
    /// `!!permission.messaging`).
    pub fn has_messaging(&self, key: &str) -> bool {
        truthy(
            self.entries
                .get(key)
                .and_then(|entry| entry.get("messaging")),
        )
    }

    /// The messaging grant (`grantMessaging`), for a connected site.
    pub fn grant_messaging(&mut self, key: &str, now_ms: u64) -> Applied<bool> {
        let Some(entry) = self.entries.get_mut(key) else {
            return Applied::new(false, Effect::Unchanged);
        };
        let mut grant = object();
        grant.set("grantedAt", number(now_ms));
        assign(entry, "messaging", grant);
        Applied::new(true, Effect::Widening)
    }

    /// Whether the key may open `publisher`'s ACT shares without a prompt
    /// (#1187's `hasActGrant`): its `act` an object holding the key's
    /// compressed form. False for anything [`act_publisher`] refuses.
    pub fn has_act(&self, key: &str, publisher: &str) -> bool {
        let Some(publisher) = act_publisher(publisher) else {
            return false;
        };
        matches!(
            self.entries.get(key).and_then(|entry| entry.get("act")),
            Some(grants @ JsValue::Object(_)) if grants.get(&publisher).is_some()
        )
    }

    /// An ACT grant for one publisher (#1187's `grantActPublisher`), for a
    /// connected site: `act[publisher] = { grantedAt }`, its `act` made an
    /// object first unless it is one (or an array, which keeps nothing
    /// JSON writes, as the reference's does). Whether it was written: not
    /// for a key [`act_publisher`] refuses, nor without a connection.
    pub fn grant_act(&mut self, key: &str, publisher: &str, now_ms: u64) -> Applied<bool> {
        let Some(publisher) = act_publisher(publisher) else {
            return Applied::new(false, Effect::Unchanged);
        };
        let Some(entry) = self.entries.get_mut(key) else {
            return Applied::new(false, Effect::Unchanged);
        };
        // `if (!act || typeof act !== 'object') act = {}`.
        let keeps = matches!(
            entry.get("act"),
            Some(JsValue::Object(_) | JsValue::Array(_))
        );
        if !keeps {
            assign(entry, "act", object());
        }
        if let Some(grants) = entry.get_mut("act") {
            let mut grant = object();
            grant.set("grantedAt", number(now_ms));
            // An array's named property is no JSON: a no-op here.
            grants.set(publisher, grant);
        }
        Applied::new(true, Effect::Widening)
    }

    /// An ACT grant revoked (#1187's `revokeActPublisher`): the
    /// publisher's entry out of `act`, and `act` out once it holds no key.
    /// Whether the key held it.
    pub fn revoke_act(&mut self, key: &str, publisher: &str) -> Applied<bool> {
        let Some(publisher) = act_publisher(publisher) else {
            return Applied::new(false, Effect::Unchanged);
        };
        let Some(entry) = self.entries.get_mut(key) else {
            return Applied::new(false, Effect::Unchanged);
        };
        let Some(grants @ JsValue::Object(_)) = entry.get_mut("act") else {
            return Applied::new(false, Effect::Unchanged);
        };
        if remove(grants, &publisher).is_none() {
            return Applied::new(false, Effect::Unchanged);
        }
        if props(grants).is_empty() {
            remove(entry, "act");
        }
        Applied::new(true, Effect::Narrowing)
    }

    /// The messaging grant revoked (`revokeMessaging`), and its rule turned
    /// off. Whether the key held it.
    pub fn revoke_messaging(&mut self, key: &str) -> Applied<bool> {
        let Some(entry) = self.entries.get_mut(key) else {
            return Applied::new(false, Effect::Unchanged);
        };
        if !truthy(entry.get("messaging")) {
            return Applied::new(false, Effect::Unchanged);
        }
        remove(entry, "messaging");
        if truthy(entry.get("autoApprove"))
            && let Some(rules) = entry.get_mut("autoApprove")
        {
            assign(rules, SwarmFlag::Messaging.name(), JsValue::Bool(false));
        }
        Applied::new(true, Effect::Narrowing)
    }
}
