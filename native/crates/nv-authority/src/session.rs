//! Authentication: the session a browser's value opens.
//!
//! Ported from `apps/api/src/modules/identity-access/persistence/account-sessions.ts`
//! (`session`) and `domain/account-binding.ts`. A value opens a session when
//! the row its digest names is live: its principal is active, in the epoch
//! the session was issued in, the session has not reached its end, and no
//! confirmation has replaced the value. A live session whose provider session
//! was not shown alive within the verification window asks to be confirmed
//! again rather than ending. A value a confirmation replaced asks the same,
//! while its logical session (its lineage) still lives; otherwise it opens
//! nothing.

use sha2::{Digest, Sha256};
use std::fmt;

/// An instant on the database's clock, in microseconds since the Unix epoch.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Instant(i64);

impl Instant {
    #[must_use]
    pub const fn from_micros(micros: i64) -> Self {
        Self(micros)
    }

    #[must_use]
    pub const fn micros(self) -> i64 {
        self.0
    }
}

/// The characters of a session value's random part: base64url without padding.
pub(crate) const fn is_base64url(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_'
}

const fn is_lower_hex(byte: u8) -> bool {
    byte.is_ascii_digit() || matches!(byte, b'a'..=b'f')
}

/// A 64-character lower-case hexadecimal string: a digest or a lineage.
#[must_use]
pub fn is_sha256_hex(value: &str) -> bool {
    value.len() == 64 && value.bytes().all(is_lower_hex)
}

/// `/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/`: a principal
/// or workspace id as the database writes it (`PRINCIPAL_ID` in account-identity.ts).
#[must_use]
pub fn is_lower_uuid(value: &str) -> bool {
    let bytes = value.as_bytes();
    bytes.len() == 36
        && bytes.iter().enumerate().all(|(at, byte)| {
            if matches!(at, 8 | 13 | 18 | 23) {
                *byte == b'-'
            } else {
                is_lower_hex(*byte)
            }
        })
}

/// A browser's session value, in the shape the server writes
/// (`ACCOUNT_SESSION_VALUE`): an optional 64-hex lineage and a dot, then 43
/// base64url characters. It is a credential: its `Debug` names only whether
/// it carries a lineage, and nothing here keeps it longer than the caller does.
#[derive(Clone, PartialEq, Eq)]
pub struct SessionValue {
    value: String,
    has_lineage: bool,
}

impl fmt::Debug for SessionValue {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("SessionValue")
            .field("has_lineage", &self.has_lineage)
            .finish_non_exhaustive()
    }
}

impl SessionValue {
    /// The value, when it has the shape the server writes; `None` otherwise.
    #[must_use]
    pub fn parse(raw: &str) -> Option<Self> {
        let (lineage, random) = match raw.split_once('.') {
            Some((lineage, random)) => (Some(lineage), random),
            None => (None, raw),
        };
        if lineage.is_some_and(|lineage| !is_sha256_hex(lineage)) {
            return None;
        }
        if random.len() != 43 || !random.bytes().all(is_base64url) {
            return None;
        }
        Some(Self {
            value: raw.to_owned(),
            has_lineage: lineage.is_some(),
        })
    }

    /// The digest the database keeps of the value (`accountSessionHash`).
    #[must_use]
    pub fn digest(&self) -> String {
        let mut hasher = Sha256::new();
        hasher.update(b"nv-account-session/v1\x1f");
        hasher.update(self.value.as_bytes());
        hasher
            .finalize()
            .iter()
            .fold(String::with_capacity(64), |mut text, byte| {
                text.push(hex_digit(byte >> 4));
                text.push(hex_digit(byte & 0x0f));
                text
            })
    }

    /// The lineage the value names (`accountSessionLineage`), when it names one.
    #[must_use]
    pub fn lineage(&self) -> Option<&str> {
        if self.has_lineage {
            self.value.split_once('.').map(|(lineage, _)| lineage)
        } else {
            None
        }
    }
}

/// The lower-case hexadecimal digit of a nibble.
pub(crate) fn hex_digit(nibble: u8) -> char {
    char::from_digit(u32::from(nibble), 16).unwrap_or('0')
}

/// What the directory says of a principal.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PrincipalStatus {
    Active,
    Suspended,
    Closed,
    /// A status this release does not know: never read as active.
    Unrecognised,
}

impl PrincipalStatus {
    #[must_use]
    pub fn from_text(status: &str) -> Self {
        match status {
            "active" => Self::Active,
            "suspended" => Self::Suspended,
            "closed" => Self::Closed,
            _ => Self::Unrecognised,
        }
    }
}

/// A principal's standing as the snapshot read it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Standing {
    pub status: PrincipalStatus,
    pub session_epoch: i64,
}

/// One session row, with its principal's standing, as the snapshot read it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionRow {
    pub principal_id: String,
    pub workspace_id: String,
    pub session_epoch: i64,
    /// `None` when the directory holds no row for the principal.
    pub standing: Option<Standing>,
    pub expires_at: Instant,
    /// `None` when a confirmation replaced this value (the database's `-infinity`).
    pub verified_until: Option<Instant>,
    /// The instants as the server writes them (`toISOString`), for the contract.
    pub expires_at_text: String,
    pub verified_until_text: String,
}

impl SessionRow {
    /// Whether the row is a live session at `now`: an active principal in the
    /// session's epoch, before its end, and not replaced.
    #[must_use]
    pub fn is_live(&self, now: Instant) -> bool {
        self.standing.is_some_and(|standing| {
            standing.status == PrincipalStatus::Active
                && standing.session_epoch == self.session_epoch
        }) && self.expires_at > now
            && self.verified_until.is_some()
    }
}

/// Everything one snapshot read for one well-formed value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionFacts {
    /// The database's clock when the snapshot was taken.
    pub now: Instant,
    /// The row the value's digest names, whatever its state.
    pub by_value: Option<SessionRow>,
    /// Rows of the logical session the value's lineage names, when it names one.
    pub by_lineage: Vec<SessionRow>,
}

/// A live, verified session.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AdmittedSession {
    pub principal_id: String,
    pub workspace_id: String,
    pub session_epoch: i64,
    pub expires_at_text: String,
    pub verified_until_text: String,
}

/// Why a session asks to be confirmed again.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReverifyReason {
    /// The provider session was not shown alive within the window.
    Unverified,
    /// A confirmation replaced the value; its logical session lives.
    Superseded,
}

/// Why a request opens no session.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SignedOutReason {
    /// No value was presented.
    NoValue,
    /// The value is not in the shape the server writes.
    Malformed,
    /// The value opens no live session and names no live logical session.
    NoLiveSession,
}

/// The answer to authentication.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Authentication {
    Admitted(AdmittedSession),
    Reverify(ReverifyReason),
    SignedOut(SignedOutReason),
}

/// Authentication of a well-formed value from what one snapshot read.
#[must_use]
pub fn authenticate(facts: &SessionFacts) -> Authentication {
    match &facts.by_value {
        Some(row) if row.is_live(facts.now) => {
            if row.verified_until.is_some_and(|until| until > facts.now) {
                Authentication::Admitted(AdmittedSession {
                    principal_id: row.principal_id.clone(),
                    workspace_id: row.workspace_id.clone(),
                    session_epoch: row.session_epoch,
                    expires_at_text: row.expires_at_text.clone(),
                    verified_until_text: row.verified_until_text.clone(),
                })
            } else {
                Authentication::Reverify(ReverifyReason::Unverified)
            }
        }
        _ if facts.by_lineage.iter().any(|row| row.is_live(facts.now)) => {
            Authentication::Reverify(ReverifyReason::Superseded)
        }
        _ => Authentication::SignedOut(SignedOutReason::NoLiveSession),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const LINEAGE: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    const RANDOM: &str = "AbCdEfGhIjKlMnOpQrStUvWxYz0123456789-_AbCdE";

    fn row(now: i64) -> SessionRow {
        SessionRow {
            principal_id: "6f1c2a40-9a0b-4c2e-8f3d-0c5b6a7e8f90".to_owned(),
            workspace_id: "7a1c2a40-9a0b-4c2e-8f3d-0c5b6a7e8f91".to_owned(),
            session_epoch: 3,
            standing: Some(Standing {
                status: PrincipalStatus::Active,
                session_epoch: 3,
            }),
            expires_at: Instant::from_micros(now.saturating_add(1_000_000)),
            verified_until: Some(Instant::from_micros(now.saturating_add(500_000))),
            expires_at_text: "2026-12-15T10:00:01.000Z".to_owned(),
            verified_until_text: "2026-12-15T10:00:00.500Z".to_owned(),
        }
    }

    fn facts(by_value: Option<SessionRow>, by_lineage: Vec<SessionRow>) -> SessionFacts {
        SessionFacts {
            now: Instant::from_micros(1_000),
            by_value,
            by_lineage,
        }
    }

    #[test]
    fn values_take_the_server_shape_only() {
        assert!(SessionValue::parse(RANDOM).is_some());
        assert!(SessionValue::parse(&format!("{LINEAGE}.{RANDOM}")).is_some());
        assert!(SessionValue::parse("").is_none());
        assert!(SessionValue::parse(&format!("{LINEAGE}.")).is_none());
        assert!(SessionValue::parse(&format!("{}.{RANDOM}", LINEAGE.to_uppercase())).is_none());
        assert!(SessionValue::parse(&format!("{RANDOM}=")).is_none());
        assert!(SessionValue::parse(&format!("{RANDOM} ")).is_none());
        assert!(SessionValue::parse(&format!("abc.{RANDOM}")).is_none());
        assert!(SessionValue::parse(&RANDOM.replace('A', "+")).is_none());
    }

    #[test]
    fn the_lineage_is_named_and_the_value_never_appears_in_debug() {
        let value = SessionValue::parse(RANDOM);
        assert_eq!(value.as_ref().and_then(SessionValue::lineage), None);
        let named = SessionValue::parse(&format!("{LINEAGE}.{RANDOM}"));
        assert_eq!(
            named.as_ref().and_then(SessionValue::lineage),
            Some(LINEAGE)
        );
        assert!(named.is_some_and(|value| is_sha256_hex(&value.digest())));
        assert!(!format!("{value:?}").contains(RANDOM));
    }

    #[test]
    fn a_live_verified_session_is_admitted() {
        let decided = authenticate(&facts(Some(row(1_000)), vec![]));
        assert!(
            matches!(decided, Authentication::Admitted(ref admitted) if admitted.session_epoch == 3)
        );
    }

    #[test]
    fn an_unverified_session_and_a_replaced_value_with_a_live_lineage_ask_again() {
        let mut lapsed = row(1_000);
        lapsed.verified_until = Some(Instant::from_micros(1_000));
        assert_eq!(
            authenticate(&facts(Some(lapsed), vec![])),
            Authentication::Reverify(ReverifyReason::Unverified)
        );
        let mut replaced = row(1_000);
        replaced.verified_until = None;
        assert_eq!(
            authenticate(&facts(Some(replaced.clone()), vec![row(1_000)])),
            Authentication::Reverify(ReverifyReason::Superseded)
        );
        assert_eq!(
            authenticate(&facts(Some(replaced), vec![])),
            Authentication::SignedOut(SignedOutReason::NoLiveSession)
        );
    }

    #[test]
    fn standing_epoch_and_end_each_refuse() {
        let cases: [fn(&mut SessionRow); 6] = [
            |row| row.standing = None,
            |row| {
                row.standing = Some(Standing {
                    status: PrincipalStatus::Suspended,
                    session_epoch: 3,
                });
            },
            |row| {
                row.standing = Some(Standing {
                    status: PrincipalStatus::Unrecognised,
                    session_epoch: 3,
                });
            },
            |row| {
                row.standing = Some(Standing {
                    status: PrincipalStatus::Active,
                    session_epoch: 4,
                });
            },
            |row| row.expires_at = Instant::from_micros(1_000),
            |row| row.session_epoch = 2,
        ];
        for change in cases {
            let mut refused = row(1_000);
            change(&mut refused);
            assert_eq!(
                authenticate(&facts(Some(refused.clone()), vec![refused])),
                Authentication::SignedOut(SignedOutReason::NoLiveSession)
            );
        }
    }

    #[test]
    fn statuses_this_release_does_not_know_are_never_active() {
        assert_eq!(
            PrincipalStatus::from_text("active"),
            PrincipalStatus::Active
        );
        assert_eq!(
            PrincipalStatus::from_text("Active"),
            PrincipalStatus::Unrecognised
        );
        assert_eq!(
            PrincipalStatus::from_text(""),
            PrincipalStatus::Unrecognised
        );
    }

    #[test]
    fn ids_take_the_database_shape_only() {
        assert!(is_lower_uuid("6f1c2a40-9a0b-4c2e-8f3d-0c5b6a7e8f90"));
        assert!(!is_lower_uuid("6F1C2A40-9A0B-4C2E-8F3D-0C5B6A7E8F90"));
        assert!(!is_lower_uuid("6f1c2a409a0b4c2e8f3d0c5b6a7e8f90"));
        assert!(!is_lower_uuid("6f1c2a40-9a0b-4c2e-8f3d-0c5b6a7e8f9"));
    }
}
