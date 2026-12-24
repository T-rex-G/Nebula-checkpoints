//! The workspace contract, from `packages/contracts/src/workspace-contract.ts`
//! (`WORKSPACE_CONTRACT_VERSION` 2).
//!
//! What the signed-in workspace may show for the account session's own
//! workspace: the facts the server holds, and each capability's state. A
//! workspace kind or role the contract does not recognise makes every
//! capability but the session unavailable, never available; malformed facts
//! are refused, naming the first field that is wrong, in the reference's order.
//!
//! The checks are written without a regular-expression engine and accept
//! exactly the strings the TypeScript patterns accept.

use serde::Serialize;

use crate::ids::is_record_id;

/// The TypeScript module's version this port follows.
pub const WORKSPACE_CONTRACT_VERSION: u32 = 2;

/// A capability's state. Version 1 produces `Available`, `Unavailable` and
/// `Denied`; the other two are part of the schema.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum CapabilityState {
    Available,
    NotConfigured,
    Unknown,
    Unavailable,
    Denied,
}

/// Why a capability is not available.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum CapabilityReason {
    NotOffered,
    OwnerOnly,
    UnrecognisedWorkspace,
}

/// The part of the workspace a capability belongs to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Family {
    Workspace,
    Security,
    Agents,
    Management,
    Account,
}

struct Entry {
    id: &'static str,
    family: Family,
    feature: Option<&'static str>,
    owner_only: bool,
}

const fn entry(
    id: &'static str,
    family: Family,
    feature: Option<&'static str>,
    owner_only: bool,
) -> Entry {
    Entry {
        id,
        family,
        feature,
        owner_only,
    }
}

/// Every capability, in the reference's order.
const CATALOGUE: [Entry; 18] = [
    entry("workspace.overview", Family::Workspace, None, false),
    entry("workspace.assets", Family::Workspace, Some("assets"), false),
    entry("workspace.sites", Family::Workspace, Some("sites"), false),
    entry(
        "workspace.findings",
        Family::Workspace,
        Some("findings"),
        false,
    ),
    entry(
        "workspace.activity",
        Family::Workspace,
        Some("activity"),
        false,
    ),
    entry(
        "workspace.reports",
        Family::Workspace,
        Some("reports"),
        false,
    ),
    entry("workspace.neural", Family::Workspace, Some("neural"), false),
    entry(
        "security.code",
        Family::Security,
        Some("code-security"),
        false,
    ),
    entry(
        "security.assessments",
        Family::Security,
        Some("assessments"),
        false,
    ),
    entry(
        "security.defense",
        Family::Security,
        Some("cyber-defense"),
        false,
    ),
    entry("agents.center", Family::Agents, Some("agent-center"), false),
    entry(
        "management.integrations",
        Family::Management,
        Some("integrations"),
        true,
    ),
    entry(
        "management.ai-providers",
        Family::Management,
        Some("ai-providers"),
        true,
    ),
    entry(
        "management.tools",
        Family::Management,
        Some("tools-and-skills"),
        true,
    ),
    entry(
        "management.policies",
        Family::Management,
        Some("policies"),
        true,
    ),
    entry("management.audit", Family::Management, Some("audit"), true),
    entry("account.session", Family::Account, None, false),
    entry(
        "account.settings",
        Family::Account,
        Some("account-settings"),
        false,
    ),
];

const KINDS: [&str; 1] = ["personal"];
const ROLES: [&str; 1] = ["owner"];

/// The facts the contract is built from.
#[derive(Debug, Clone, Copy)]
pub struct WorkspaceFacts<'a> {
    pub id: &'a str,
    pub kind: &'a str,
    pub role: &'a str,
    pub created_at: &'a str,
    pub expires_at: &'a str,
    pub verified_until: &'a str,
    pub offered: &'a [&'a str],
}

/// The first malformed fact, as the reference names it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InvalidFacts {
    WorkspaceId,
    CreatedAt,
    ExpiresAt,
    VerifiedUntil,
    Offered,
}

impl InvalidFacts {
    /// The field the reference's refusal names.
    #[must_use]
    pub const fn field(self) -> &'static str {
        match self {
            Self::WorkspaceId => "workspace.id",
            Self::CreatedAt => "workspace.createdAt",
            Self::ExpiresAt => "session.expiresAt",
            Self::VerifiedUntil => "session.verifiedUntil",
            Self::Offered => "offered",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ContractWorkspace {
    pub id: String,
    pub kind: String,
    pub role: String,
    pub created_at: String,
    pub recognised: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ContractSession {
    pub expires_at: String,
    pub verified_until: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct Capability {
    pub id: &'static str,
    pub family: Family,
    pub state: CapabilityState,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<CapabilityReason>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct WorkspaceContract {
    pub version: u32,
    pub workspace: ContractWorkspace,
    pub session: ContractSession,
    pub capabilities: Vec<Capability>,
}

/// `/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,6})?Z$/`: an instant as the server writes it.
#[must_use]
pub fn is_instant(value: &str) -> bool {
    let bytes = value.as_bytes();
    let digits = |range: core::ops::Range<usize>| {
        bytes
            .get(range)
            .is_some_and(|part| part.iter().all(u8::is_ascii_digit))
    };
    let at = |index: usize, byte: u8| bytes.get(index) == Some(&byte);
    if bytes.len() < 20
        || !digits(0..4)
        || !at(4, b'-')
        || !digits(5..7)
        || !at(7, b'-')
        || !digits(8..10)
        || !at(10, b'T')
    {
        return false;
    }
    if !digits(11..13) || !at(13, b':') || !digits(14..16) || !at(16, b':') || !digits(17..19) {
        return false;
    }
    match bytes.get(19..).unwrap_or_default() {
        [b'Z'] => true,
        [b'.', rest @ .., b'Z'] => {
            (1..=6).contains(&rest.len()) && rest.iter().all(u8::is_ascii_digit)
        }
        _ => false,
    }
}

/// `/^[a-z][a-z0-9-]{0,47}$/`: a feature the deployment names.
#[must_use]
pub fn is_feature(value: &str) -> bool {
    let bytes = value.as_bytes();
    matches!(bytes.first(), Some(first) if first.is_ascii_lowercase())
        && bytes.len() <= 48
        && bytes
            .iter()
            .all(|&b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

fn checked(facts: &WorkspaceFacts<'_>) -> Result<(), InvalidFacts> {
    if !is_record_id(facts.id) {
        return Err(InvalidFacts::WorkspaceId);
    }
    if !is_instant(facts.created_at) {
        return Err(InvalidFacts::CreatedAt);
    }
    if !is_instant(facts.expires_at) {
        return Err(InvalidFacts::ExpiresAt);
    }
    if !is_instant(facts.verified_until) {
        return Err(InvalidFacts::VerifiedUntil);
    }
    if !facts.offered.iter().all(|feature| is_feature(feature)) {
        return Err(InvalidFacts::Offered);
    }
    Ok(())
}

/// The contract for one workspace.
///
/// # Errors
///
/// The first malformed fact, in the reference's order.
pub fn workspace_contract(facts: &WorkspaceFacts<'_>) -> Result<WorkspaceContract, InvalidFacts> {
    checked(facts)?;
    let recognised = KINDS.contains(&facts.kind) && ROLES.contains(&facts.role);
    let state_of = |capability: &Entry| {
        let (state, reason) = if !recognised && capability.id != "account.session" {
            (
                CapabilityState::Unavailable,
                Some(CapabilityReason::UnrecognisedWorkspace),
            )
        } else if capability
            .feature
            .is_some_and(|feature| !facts.offered.contains(&feature))
        {
            (
                CapabilityState::Unavailable,
                Some(CapabilityReason::NotOffered),
            )
        } else if capability.owner_only && facts.role != "owner" {
            (CapabilityState::Denied, Some(CapabilityReason::OwnerOnly))
        } else {
            (CapabilityState::Available, None)
        };
        Capability {
            id: capability.id,
            family: capability.family,
            state,
            reason,
        }
    };
    Ok(WorkspaceContract {
        version: WORKSPACE_CONTRACT_VERSION,
        workspace: ContractWorkspace {
            id: facts.id.to_owned(),
            kind: facts.kind.to_owned(),
            role: facts.role.to_owned(),
            created_at: facts.created_at.to_owned(),
            recognised,
        },
        session: ContractSession {
            expires_at: facts.expires_at.to_owned(),
            verified_until: facts.verified_until.to_owned(),
        },
        capabilities: CATALOGUE.iter().map(state_of).collect(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const ID: &str = "6f1c2a40-9a0b-4c2e-8f3d-0c5b6a7e8f90";
    const AT: &str = "2026-12-14T22:10:14.123Z";

    fn facts<'a>(kind: &'a str, role: &'a str, offered: &'a [&'a str]) -> WorkspaceFacts<'a> {
        WorkspaceFacts {
            id: ID,
            kind,
            role,
            created_at: AT,
            expires_at: AT,
            verified_until: AT,
            offered,
        }
    }

    /// Whether the workspace is recognised, and the capabilities in a state.
    fn in_state(
        facts: &WorkspaceFacts<'_>,
        wanted: CapabilityState,
    ) -> Result<(bool, Vec<&'static str>), InvalidFacts> {
        workspace_contract(facts).map(|contract| {
            let ids = contract
                .capabilities
                .iter()
                .filter(|c| c.state == wanted)
                .map(|c| c.id)
                .collect();
            (contract.workspace.recognised, ids)
        })
    }

    #[test]
    fn only_what_is_offered_is_available() {
        assert_eq!(
            in_state(&facts("personal", "owner", &[]), CapabilityState::Available),
            Ok((true, vec!["workspace.overview", "account.session"]))
        );
        assert_eq!(
            in_state(
                &facts("personal", "owner", &["assets", "audit"]),
                CapabilityState::Available
            ),
            Ok((
                true,
                vec![
                    "workspace.overview",
                    "workspace.assets",
                    "management.audit",
                    "account.session"
                ]
            ))
        );
        // Sites without repositories: neither stands for the other.
        assert_eq!(
            in_state(
                &facts("personal", "owner", &["sites", "activity", "neural"]),
                CapabilityState::Available
            ),
            Ok((
                true,
                vec![
                    "workspace.overview",
                    "workspace.sites",
                    "workspace.activity",
                    "workspace.neural",
                    "account.session"
                ]
            ))
        );
    }

    #[test]
    fn an_unrecognised_workspace_has_only_its_session() {
        assert_eq!(
            in_state(
                &facts("team", "owner", &["assets"]),
                CapabilityState::Available
            ),
            Ok((false, vec!["account.session"]))
        );
        assert_eq!(
            in_state(
                &facts("personal", "viewer", &["assets"]),
                CapabilityState::Available
            ),
            Ok((false, vec!["account.session"]))
        );
    }

    #[test]
    fn malformed_facts_are_refused_in_order() {
        let bad_id = WorkspaceFacts {
            id: "x",
            ..facts("personal", "owner", &[])
        };
        assert_eq!(workspace_contract(&bad_id), Err(InvalidFacts::WorkspaceId));
        assert_eq!(
            workspace_contract(&facts("personal", "owner", &["Bad"])),
            Err(InvalidFacts::Offered)
        );
        assert!(is_instant("2026-12-14T22:10:14Z") && is_instant("2026-12-14T22:10:14.123456Z"));
        assert!(
            !is_instant("2026-12-14T22:10:14.1234567Z")
                && !is_instant("2026-12-14 22:10:14Z")
                && !is_instant("2026-12-14T22:10:14.Z")
        );
        assert!(
            is_feature("code-security")
                && !is_feature("Code")
                && !is_feature("")
                && !is_feature(&"a".repeat(49))
        );
    }
}
