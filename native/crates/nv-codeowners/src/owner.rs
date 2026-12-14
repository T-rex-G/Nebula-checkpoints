//! Whether a token names an owner: the reference's `OWNER` expression,
//! `^(@[A-Za-z0-9][A-Za-z0-9-]{0,38}(\/[A-Za-z0-9][A-Za-z0-9._-]{0,99})?|[^\s@]{1,64}@[^\s@]{1,253})$`,
//! decided on UTF-16 units without a regular expression.

use crate::units::{AT, SLASH, is_whitespace};

const MAX_USER_UNITS: usize = 39;
const MAX_TEAM_UNITS: usize = 100;
const MAX_LOCAL_UNITS: usize = 64;
const MAX_DOMAIN_UNITS: usize = 253;

fn is_alphanumeric(unit: u16) -> bool {
    matches!(unit, 0x30..=0x39 | 0x41..=0x5A | 0x61..=0x7A)
}

/// `[A-Za-z0-9]` followed by at most `max - 1` units each accepted by `rest`.
fn is_name(units: &[u16], max: usize, rest: fn(u16) -> bool) -> bool {
    match units.split_first() {
        Some((first, tail)) => {
            units.len() <= max && is_alphanumeric(*first) && tail.iter().all(|unit| rest(*unit))
        }
        None => false,
    }
}

/// `@user` or `@org/team`.
fn is_handle(units: &[u16]) -> bool {
    let Some((&AT, name)) = units.split_first() else {
        return false;
    };
    let mut parts = name.splitn(2, |unit| *unit == SLASH);
    let user = parts.next().unwrap_or_default();
    let user_ok = is_name(user, MAX_USER_UNITS, |unit| {
        is_alphanumeric(unit) || unit == 0x2D
    });
    match parts.next() {
        None => user_ok,
        Some(team) => {
            user_ok
                && is_name(team, MAX_TEAM_UNITS, |unit| {
                    is_alphanumeric(unit) || matches!(unit, 0x2D | 0x2E | 0x5F)
                })
        }
    }
}

/// `local@domain`, with exactly one `@` and no whitespace.
fn is_address(units: &[u16]) -> bool {
    if units.iter().any(|unit| is_whitespace(*unit)) {
        return false;
    }
    let mut parts = units.split(|unit| *unit == AT);
    match (parts.next(), parts.next(), parts.next()) {
        (Some(local), Some(domain), None) => {
            (1..=MAX_LOCAL_UNITS).contains(&local.len())
                && (1..=MAX_DOMAIN_UNITS).contains(&domain.len())
        }
        _ => false,
    }
}

pub(crate) fn is_owner(units: &[u16]) -> bool {
    is_handle(units) || is_address(units)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn owner(text: &str) -> bool {
        is_owner(&text.encode_utf16().collect::<Vec<_>>())
    }

    #[test]
    fn handles_and_teams() {
        assert!(owner("@octocat"));
        assert!(owner("@octo-org/octocats"));
        assert!(owner("@a/b.c_d-e"));
        assert!(owner(&format!("@{}", "a".repeat(39))));
        assert!(!owner(&format!("@{}", "a".repeat(40))));
        assert!(!owner("@-a"));
        assert!(!owner("@a/"));
        assert!(!owner("@a/b/c"));
        assert!(!owner("@a_b"));
        assert!(!owner("@"));
        assert!(!owner("@not-an-owner!"));
    }

    #[test]
    fn addresses() {
        assert!(owner("docs@example.com"));
        assert!(owner("\u{E9}@\u{1F600}"));
        assert!(!owner("a@b@c"));
        assert!(owner("@b"));
        assert!(!owner("@b@c"));
        assert!(!owner("a@"));
        assert!(!owner("a b@c"));
        assert!(owner(&format!("{}@b", "a".repeat(64))));
        assert!(!owner(&format!("{}@b", "a".repeat(65))));
        // An astral character is two units against the bound.
        assert!(!owner(&format!("{}@b", "\u{1F600}".repeat(33))));
        assert!(!owner(""));
    }
}
