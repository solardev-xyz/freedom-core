//! The relaunched child's read-back of its two tokens, as pure checks over
//! what was read (the module's "The call"; T4 and T7): every property is
//! compared here, on every OS, so each has a unit test that breaks it alone.
//! `child.rs` reads the tokens on Windows into [`Facts`].
//!
//! - **The primary token** ([`primary`]), T4's shape for the set: restricted
//!   with exactly the set's SIDs (each grant's G, Users, Everyone under S1,
//!   W); at the level asked for; `SeChangeNotifyPrivilege`, once and
//!   enabled, and no other privilege; Everyone and Users present and enabled;
//!   every other group deny-only; a default DACL of the user, SYSTEM and the
//!   process's G alone.
//! - **B's initial token** ([`initial`]), the same access as the broker's
//!   own: restricted with every SID of the source token (its user, and each
//!   of its groups but the integrity label) and the process's G and W, and
//!   no other; each group as the source has it (enabled, deny-only or
//!   disabled: the marker carries the source's groups that aren't enabled,
//!   and the rest are); the same user and groups as the primary token, which
//!   was made from the same source; `SeChangeNotifyPrivilege` alone and
//!   enabled; Medium; T4's default DACL. Its impersonation level is read with
//!   it, in `child.rs`.

use std::collections::BTreeSet;

/// A group's attributes (`SE_GROUP_*`): enabled, and deny-only.
pub(super) const ENABLED: u32 = 0x0000_0004;
pub(super) const DENY_ONLY: u32 = 0x0000_0010;

/// `SeChangeNotifyPrivilege`'s LUID: bypass traverse checking, the one
/// privilege `DISABLE_MAX_PRIVILEGE` leaves.
pub(super) const CHANGE_NOTIFY: u64 = 23;

/// A privilege's attribute (`SE_PRIVILEGE_ENABLED`): held and in force.
/// `DISABLE_MAX_PRIVILEGE` keeps bypass traverse but doesn't enable it, and a
/// source token can carry it disabled.
pub(super) const PRIVILEGE_ENABLED: u32 = 0x0000_0002;

/// `ACCESS_ALLOWED_ACE_TYPE`, and `GENERIC_ALL`: T4's default DACL's
/// entries.
pub(super) const ALLOWED: u8 = 0;
pub(super) const GENERIC_ALL: u32 = 0x1000_0000;

/// A group's state, as a token holds it, and as the marker carries the
/// source's.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum State {
    Enabled,
    DenyOnly,
    /// Neither enabled nor deny-only.
    Disabled,
}

impl State {
    pub(super) fn of(attributes: u32) -> State {
        if attributes & DENY_ONLY != 0 {
            State::DenyOnly
        } else if attributes & ENABLED != 0 {
            State::Enabled
        } else {
            State::Disabled
        }
    }

    /// Its letter in the marker: `d` or `x` (an enabled group isn't listed).
    pub(super) fn letter(self) -> Option<char> {
        match self {
            State::Enabled => None,
            State::DenyOnly => Some('d'),
            State::Disabled => Some('x'),
        }
    }

    pub(super) fn from_letter(letter: char) -> Option<State> {
        match letter {
            'd' => Some(State::DenyOnly),
            'x' => Some(State::Disabled),
            _ => None,
        }
    }
}

/// A default DACL entry as read back: its type, mask and SID.
pub(super) type Ace = (u8, u32, Option<Vec<u8>>);

/// A token as read back, each SID in its binary form.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub(super) struct Facts {
    pub(super) user: Vec<u8>,
    /// Its groups but the integrity label: each SID and its attributes.
    pub(super) groups: Vec<(Vec<u8>, u32)>,
    pub(super) restricted: bool,
    pub(super) restricting: Vec<Vec<u8>>,
    /// Its privileges: each LUID and its attributes.
    pub(super) privileges: Vec<(u64, u32)>,
    /// Its integrity level's label SID.
    pub(super) level: Vec<u8>,
    /// Its default DACL's entries, each its type, mask and SID; `None` for
    /// none.
    pub(super) default_dacl: Option<Vec<Ace>>,
}

/// The well-known SIDs the checks name, in their binary form.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Known {
    pub(super) everyone: Vec<u8>,
    pub(super) users: Vec<u8>,
    pub(super) system: Vec<u8>,
}

/// What the primary token must read back as.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Want {
    /// Its restricting SIDs, exactly: the set's.
    pub(super) restricting: Vec<Vec<u8>>,
    pub(super) level: Vec<u8>,
    /// The process's G, its default DACL's third entry.
    pub(super) own: Vec<u8>,
}

fn set(sids: &[Vec<u8>]) -> BTreeSet<&[u8]> {
    sids.iter().map(Vec::as_slice).collect()
}

/// `SeChangeNotifyPrivilege`, once and enabled, and nothing else.
fn privileges(facts: &Facts, which: &str) -> Result<(), String> {
    match facts.privileges.as_slice() {
        [(CHANGE_NOTIFY, attributes)] if attributes & PRIVILEGE_ENABLED != 0 => Ok(()),
        held => Err(format!(
            "its {which} token's privileges aren't bypass traverse alone and enabled: {held:?}"
        )),
    }
}

/// T4's default DACL: the user, SYSTEM and `own`, each allowed
/// `GENERIC_ALL`, and nothing else.
fn default_dacl(facts: &Facts, own: &[u8], known: &Known, which: &str) -> Result<(), String> {
    let entries = facts
        .default_dacl
        .as_ref()
        .ok_or_else(|| format!("its {which} token has no default DACL"))?;
    let mut got: Vec<&[u8]> = Vec::with_capacity(entries.len());
    for (kind, mask, sid) in entries {
        match sid {
            Some(sid) if *kind == ALLOWED && *mask == GENERIC_ALL => got.push(sid),
            _ => {
                return Err(format!(
                    "its {which} token's default DACL holds an entry T4's doesn't"
                ));
            }
        }
    }
    got.sort_unstable();
    let mut wanted = vec![facts.user.as_slice(), known.system.as_slice(), own];
    wanted.sort_unstable();
    if got != wanted {
        return Err(format!(
            "its {which} token's default DACL isn't the user, SYSTEM and its G"
        ));
    }
    Ok(())
}

/// The primary token against T4's shape for its set (the module's).
pub(super) fn primary(facts: &Facts, want: &Want, known: &Known) -> Result<(), String> {
    if !facts.restricted {
        return Err("its token isn't restricted".to_owned());
    }
    if set(&facts.restricting) != set(&want.restricting) {
        return Err("its token's restricting SIDs aren't the set it asks for".to_owned());
    }
    if facts.level != want.level {
        return Err("its token isn't at the integrity level asked for".to_owned());
    }
    privileges(facts, "primary")?;
    for wanted in [&known.everyone, &known.users] {
        match facts.groups.iter().find(|(sid, _)| sid == wanted) {
            Some((_, attributes)) if State::of(*attributes) == State::Enabled => {}
            Some(_) => return Err("its token's Everyone or Users isn't enabled".to_owned()),
            None => return Err("its token lacks Everyone or Users".to_owned()),
        }
    }
    let others_deny_only = facts
        .groups
        .iter()
        .filter(|(sid, _)| sid != &known.everyone && sid != &known.users)
        .all(|(_, attributes)| State::of(*attributes) == State::DenyOnly);
    if !others_deny_only {
        return Err("its token has a group but Everyone and Users that isn't deny-only".to_owned());
    }
    default_dacl(facts, &want.own, known, "primary")
}

/// B's initial token against the source's same access (the module's):
/// `primary` is the primary token, read back, made from the same source;
/// `not_enabled` the source's groups that aren't enabled, from the marker;
/// `extra` the process's G and W; `medium` Medium's label.
pub(super) fn initial(
    facts: &Facts,
    primary: &Facts,
    not_enabled: &[(State, Vec<u8>)],
    extra: &[Vec<u8>],
    medium: &[u8],
    own: &[u8],
    known: &Known,
) -> Result<(), String> {
    if !facts.restricted {
        return Err("its initial token isn't restricted".to_owned());
    }
    if facts.user != primary.user {
        return Err("its initial token's user isn't its token's".to_owned());
    }
    let groups: Vec<Vec<u8>> = facts.groups.iter().map(|(sid, _)| sid.clone()).collect();
    let source: Vec<Vec<u8>> = primary.groups.iter().map(|(sid, _)| sid.clone()).collect();
    if set(&groups) != set(&source) {
        return Err("its initial token's groups aren't its token's".to_owned());
    }
    for (sid, attributes) in &facts.groups {
        let wanted = not_enabled
            .iter()
            .find(|(_, listed)| listed == sid)
            .map_or(State::Enabled, |(state, _)| *state);
        if State::of(*attributes) != wanted {
            return Err(format!(
                "its initial token has a group {:?}, which the source has {wanted:?}",
                State::of(*attributes)
            ));
        }
    }
    let mut every = groups;
    every.push(facts.user.clone());
    every.extend(extra.iter().cloned());
    if set(&facts.restricting) != set(&every) {
        return Err(
            "its initial token isn't restricted with every SID of its source, its G and W"
                .to_owned(),
        );
    }
    privileges(facts, "initial")?;
    if facts.level != medium {
        return Err("its initial token isn't at Medium".to_owned());
    }
    default_dacl(facts, own, known, "initial")
}

#[cfg(test)]
mod tests {
    use super::*;

    /// One way to break a token's facts.
    type Breaker = Box<dyn Fn(&mut Facts)>;

    fn sid(byte: u8) -> Vec<u8> {
        vec![1, 1, 0, 0, 0, 0, 0, 5, byte, 0, 0, 0]
    }

    fn known() -> Known {
        Known {
            everyone: sid(1),
            users: sid(2),
            system: sid(3),
        }
    }

    const USER: u8 = 10;
    const LOGON: u8 = 11;
    const ADMINS: u8 = 12;
    const OPTIONAL: u8 = 13;
    const G: u8 = 20;
    const W: u8 = 21;
    const MEDIUM: u8 = 30;
    const LOW: u8 = 31;

    fn dacl() -> Option<Vec<Ace>> {
        Some(vec![
            (ALLOWED, GENERIC_ALL, Some(sid(USER))),
            (ALLOWED, GENERIC_ALL, Some(sid(3))),
            (ALLOWED, GENERIC_ALL, Some(sid(G))),
        ])
    }

    /// An S0 primary token at Low, as T4 shapes it: the source's logon SID,
    /// Administrators (deny-only in a filtered token) and an optional group
    /// (disabled) all deny-only, Everyone and Users enabled.
    fn primary_facts() -> Facts {
        Facts {
            user: sid(USER),
            groups: vec![
                (sid(1), ENABLED),
                (sid(2), ENABLED),
                (sid(LOGON), DENY_ONLY),
                (sid(ADMINS), DENY_ONLY),
                (sid(OPTIONAL), DENY_ONLY),
            ],
            restricted: true,
            restricting: vec![sid(G), sid(2), sid(W)],
            privileges: vec![(CHANGE_NOTIFY, 3)],
            level: sid(LOW),
            default_dacl: dacl(),
        }
    }

    fn want() -> Want {
        Want {
            restricting: vec![sid(G), sid(2), sid(W)],
            level: sid(LOW),
            own: sid(G),
        }
    }

    /// B's initial token from the same source: each group as the source has
    /// it, restricted with every SID, G and W.
    fn initial_facts() -> Facts {
        Facts {
            user: sid(USER),
            groups: vec![
                (sid(1), ENABLED),
                (sid(2), ENABLED),
                (sid(LOGON), ENABLED),
                (sid(ADMINS), DENY_ONLY),
                (sid(OPTIONAL), 0),
            ],
            restricted: true,
            restricting: vec![
                sid(USER),
                sid(1),
                sid(2),
                sid(LOGON),
                sid(ADMINS),
                sid(OPTIONAL),
                sid(G),
                sid(W),
            ],
            privileges: vec![(CHANGE_NOTIFY, 3)],
            level: sid(MEDIUM),
            default_dacl: dacl(),
        }
    }

    fn not_enabled() -> Vec<(State, Vec<u8>)> {
        vec![
            (State::DenyOnly, sid(ADMINS)),
            (State::Disabled, sid(OPTIONAL)),
        ]
    }

    fn check_initial(facts: &Facts) -> Result<(), String> {
        initial(
            facts,
            &primary_facts(),
            &not_enabled(),
            &[sid(G), sid(W)],
            &sid(MEDIUM),
            &sid(G),
            &known(),
        )
    }

    #[test]
    fn t4_s_primary_token_and_b_s_initial_token_pass() {
        assert_eq!(primary(&primary_facts(), &want(), &known()), Ok(()));
        assert_eq!(check_initial(&initial_facts()), Ok(()));
    }

    /// Each property of the primary token, broken alone, is refused.
    #[test]
    fn each_primary_property_broken_alone_is_refused() {
        let broken: Vec<(&str, Breaker)> = vec![
            (
                "unrestricted",
                Box::new(|f: &mut Facts| f.restricted = false),
            ),
            (
                "a restricting SID more",
                Box::new(|f: &mut Facts| f.restricting.push(sid(1))),
            ),
            (
                "a restricting SID less",
                Box::new(|f: &mut Facts| {
                    f.restricting.pop();
                }),
            ),
            ("Medium", Box::new(|f: &mut Facts| f.level = sid(MEDIUM))),
            (
                "no bypass traverse",
                Box::new(|f: &mut Facts| f.privileges.clear()),
            ),
            (
                "bypass traverse disabled",
                Box::new(|f: &mut Facts| f.privileges[0].1 = 0),
            ),
            (
                "bypass traverse twice",
                Box::new(|f: &mut Facts| f.privileges.push((CHANGE_NOTIFY, 3))),
            ),
            (
                "another privilege",
                Box::new(|f: &mut Facts| f.privileges.push((19, 0))),
            ),
            (
                "Users deny-only",
                Box::new(|f: &mut Facts| f.groups[1].1 = DENY_ONLY),
            ),
            (
                "Users disabled",
                Box::new(|f: &mut Facts| f.groups[1].1 = 0),
            ),
            (
                "no Users",
                Box::new(|f: &mut Facts| {
                    f.groups.remove(1);
                }),
            ),
            (
                "no Everyone",
                Box::new(|f: &mut Facts| {
                    f.groups.remove(0);
                }),
            ),
            (
                "the logon SID enabled",
                Box::new(|f: &mut Facts| f.groups[2].1 = ENABLED),
            ),
            (
                "a group disabled, not deny-only",
                Box::new(|f: &mut Facts| f.groups[4].1 = 0),
            ),
            (
                "no default DACL",
                Box::new(|f: &mut Facts| f.default_dacl = None),
            ),
            (
                "a default DACL entry more",
                Box::new(|f: &mut Facts| {
                    if let Some(dacl) = &mut f.default_dacl {
                        dacl.push((ALLOWED, GENERIC_ALL, Some(sid(1))));
                    }
                }),
            ),
            (
                "a default DACL entry of another mask",
                Box::new(|f: &mut Facts| {
                    if let Some(dacl) = &mut f.default_dacl {
                        dacl[2].1 = 0x1F_01FF;
                    }
                }),
            ),
        ];
        for (what, mut_) in broken {
            let mut facts = primary_facts();
            mut_(&mut facts);
            assert!(primary(&facts, &want(), &known()).is_err(), "{what}");
        }
    }

    /// Each property of the initial token, broken alone, is refused: the
    /// review's case first, the source's enabled groups made deny-only.
    #[test]
    fn each_initial_property_broken_alone_is_refused() {
        let broken: Vec<(&str, Breaker)> = vec![
            (
                "the logon SID deny-only",
                Box::new(|f: &mut Facts| f.groups[2].1 = DENY_ONLY),
            ),
            (
                "a deny-only group enabled",
                Box::new(|f: &mut Facts| f.groups[3].1 = ENABLED),
            ),
            (
                "a disabled group enabled",
                Box::new(|f: &mut Facts| f.groups[4].1 = ENABLED),
            ),
            (
                "unrestricted",
                Box::new(|f: &mut Facts| f.restricted = false),
            ),
            (
                "restricted with the set alone",
                Box::new(|f: &mut Facts| {
                    f.restricting = vec![sid(G), sid(2), sid(W)];
                }),
            ),
            (
                "without the user restricting",
                Box::new(|f: &mut Facts| {
                    f.restricting.remove(0);
                }),
            ),
            (
                "without W",
                Box::new(|f: &mut Facts| {
                    f.restricting.pop();
                }),
            ),
            (
                "a restricting SID from elsewhere",
                Box::new(|f: &mut Facts| f.restricting.push(sid(99))),
            ),
            ("another user", Box::new(|f: &mut Facts| f.user = sid(98))),
            (
                "a group more",
                Box::new(|f: &mut Facts| f.groups.push((sid(97), ENABLED))),
            ),
            (
                "a group less",
                Box::new(|f: &mut Facts| {
                    f.groups.remove(3);
                }),
            ),
            (
                "no bypass traverse",
                Box::new(|f: &mut Facts| f.privileges.clear()),
            ),
            (
                "bypass traverse disabled",
                Box::new(|f: &mut Facts| f.privileges[0].1 = 0),
            ),
            (
                "bypass traverse twice",
                Box::new(|f: &mut Facts| f.privileges.push((CHANGE_NOTIFY, 3))),
            ),
            (
                "another privilege",
                Box::new(|f: &mut Facts| f.privileges.push((20, 0))),
            ),
            ("Low", Box::new(|f: &mut Facts| f.level = sid(LOW))),
            (
                "no default DACL",
                Box::new(|f: &mut Facts| f.default_dacl = None),
            ),
        ];
        for (what, mut_) in broken {
            let mut facts = initial_facts();
            mut_(&mut facts);
            assert!(check_initial(&facts).is_err(), "{what}");
        }
    }

    #[test]
    fn a_state_is_read_from_its_attributes_and_letters() {
        assert_eq!(State::of(ENABLED | 0x3), State::Enabled);
        assert_eq!(State::of(DENY_ONLY | ENABLED), State::DenyOnly);
        assert_eq!(State::of(0x1), State::Disabled);
        for state in [State::DenyOnly, State::Disabled] {
            let letter = state.letter().unwrap();
            assert_eq!(State::from_letter(letter), Some(state));
        }
        assert_eq!(State::Enabled.letter(), None);
        assert_eq!(State::from_letter('e'), None);
    }
}
