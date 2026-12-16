//! Membership: the workspace an admitted session acts in.
//!
//! Ported from `workspaceContext` in
//! `apps/api/src/modules/identity-access/http/account-session-routes.ts`. The
//! session's own row names the workspace; nothing in the request chooses it.
//! The session's principal must be a member of that workspace, as one snapshot
//! read the membership: a membership of another principal, or of another
//! workspace, reads as a workspace that does not exist. A workspace kind or
//! role this release does not recognise is still admitted here, as the
//! reference admits it, and the contract then marks every capability but the
//! session unavailable (`nv_contracts::workspace`).

use crate::session::{Authentication, ReverifyReason, SignedOutReason, is_lower_uuid};

/// A membership row, as the snapshot read it for the session's principal and workspace.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Membership {
    pub workspace_id: String,
    pub principal_id: String,
    pub kind: String,
    pub role: String,
    /// The workspace's creation, as the server writes it.
    pub created_at_text: String,
}

/// The facts an admission rested on. A later step that acts on the admission
/// (a queued action, a publication) reads the facts again and holds them to
/// this stamp with [`recheck`]: a suspension, a sign-out everywhere, a session
/// moved to another workspace or a changed role between the two is seen.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Stamp {
    pub principal_id: String,
    pub session_epoch: i64,
    pub workspace_id: String,
    pub role: String,
}

/// An admitted request: the session's principal acting in its workspace.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WorkspaceGrant {
    pub stamp: Stamp,
    pub kind: String,
    pub created_at_text: String,
    pub expires_at_text: String,
    pub verified_until_text: String,
}

/// The answer to a request to act in the session's workspace.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WorkspaceDecision {
    Admitted(WorkspaceGrant),
    Reverify(ReverifyReason),
    SignedOut(SignedOutReason),
    /// The session's principal is no member of the workspace its session names.
    NotFound,
}

/// The workspace decision from authentication and the membership the same
/// snapshot read for the admitted session's principal and workspace.
#[must_use]
pub fn decide_workspace(
    authentication: &Authentication,
    membership: Option<&Membership>,
) -> WorkspaceDecision {
    let session = match authentication {
        Authentication::Admitted(session) => session,
        Authentication::Reverify(reason) => return WorkspaceDecision::Reverify(*reason),
        Authentication::SignedOut(reason) => return WorkspaceDecision::SignedOut(*reason),
    };
    let Some(member) = membership else {
        return WorkspaceDecision::NotFound;
    };
    if !is_lower_uuid(&session.workspace_id)
        || member.workspace_id != session.workspace_id
        || member.principal_id != session.principal_id
    {
        return WorkspaceDecision::NotFound;
    }
    WorkspaceDecision::Admitted(WorkspaceGrant {
        stamp: Stamp {
            principal_id: session.principal_id.clone(),
            session_epoch: session.session_epoch,
            workspace_id: member.workspace_id.clone(),
            role: member.role.clone(),
        },
        kind: member.kind.clone(),
        created_at_text: member.created_at_text.clone(),
        expires_at_text: session.expires_at_text.clone(),
        verified_until_text: session.verified_until_text.clone(),
    })
}

/// Why an earlier admission no longer holds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Revoked {
    /// The session no longer admits: signed out, ended, suspended, or asked to confirm.
    SessionEnded,
    /// The principal's session epoch moved: signed out everywhere.
    EpochMoved,
    /// The admission is for another principal or another workspace.
    ContextChanged,
    /// The principal's role in the workspace changed.
    RoleChanged,
}

/// Whether a later step may still rely on an admission.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Recheck {
    Holds,
    Revoked(Revoked),
}

/// Holds an earlier admission to a fresh decision on facts read again.
#[must_use]
pub fn recheck(stamp: &Stamp, fresh: &WorkspaceDecision) -> Recheck {
    let WorkspaceDecision::Admitted(now) = fresh else {
        return Recheck::Revoked(Revoked::SessionEnded);
    };
    if now.stamp.principal_id != stamp.principal_id || now.stamp.workspace_id != stamp.workspace_id
    {
        Recheck::Revoked(Revoked::ContextChanged)
    } else if now.stamp.session_epoch != stamp.session_epoch {
        Recheck::Revoked(Revoked::EpochMoved)
    } else if now.stamp.role != stamp.role {
        Recheck::Revoked(Revoked::RoleChanged)
    } else {
        Recheck::Holds
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::session::AdmittedSession;

    const PRINCIPAL: &str = "6f1c2a40-9a0b-4c2e-8f3d-0c5b6a7e8f90";
    const WORKSPACE: &str = "7a1c2a40-9a0b-4c2e-8f3d-0c5b6a7e8f91";
    const OTHER: &str = "8b1c2a40-9a0b-4c2e-8f3d-0c5b6a7e8f92";

    fn admitted() -> Authentication {
        Authentication::Admitted(AdmittedSession {
            principal_id: PRINCIPAL.to_owned(),
            workspace_id: WORKSPACE.to_owned(),
            session_epoch: 1,
            expires_at_text: "2026-12-15T22:00:00.000Z".to_owned(),
            verified_until_text: "2026-12-15T10:10:00.000Z".to_owned(),
        })
    }

    fn member(workspace: &str, principal: &str) -> Membership {
        Membership {
            workspace_id: workspace.to_owned(),
            principal_id: principal.to_owned(),
            kind: "personal".to_owned(),
            role: "owner".to_owned(),
            created_at_text: "2026-12-14T10:00:00.000Z".to_owned(),
        }
    }

    #[test]
    fn the_sessions_own_membership_admits() {
        let decided = decide_workspace(&admitted(), Some(&member(WORKSPACE, PRINCIPAL)));
        assert!(
            matches!(decided, WorkspaceDecision::Admitted(ref grant) if grant.stamp.role == "owner")
        );
    }

    #[test]
    fn no_membership_or_anothers_reads_as_not_found() {
        assert_eq!(
            decide_workspace(&admitted(), None),
            WorkspaceDecision::NotFound
        );
        assert_eq!(
            decide_workspace(&admitted(), Some(&member(OTHER, PRINCIPAL))),
            WorkspaceDecision::NotFound
        );
        assert_eq!(
            decide_workspace(&admitted(), Some(&member(WORKSPACE, OTHER))),
            WorkspaceDecision::NotFound
        );
    }

    #[test]
    fn a_session_that_does_not_admit_never_reaches_membership() {
        let member = member(WORKSPACE, PRINCIPAL);
        assert_eq!(
            decide_workspace(
                &Authentication::Reverify(ReverifyReason::Superseded),
                Some(&member)
            ),
            WorkspaceDecision::Reverify(ReverifyReason::Superseded)
        );
        assert_eq!(
            decide_workspace(
                &Authentication::SignedOut(SignedOutReason::NoLiveSession),
                Some(&member)
            ),
            WorkspaceDecision::SignedOut(SignedOutReason::NoLiveSession)
        );
    }

    #[test]
    fn unknown_kinds_and_roles_are_admitted_for_the_contract_to_mark() {
        let mut strange = member(WORKSPACE, PRINCIPAL);
        strange.kind = "team".to_owned();
        strange.role = "admin".to_owned();
        assert!(matches!(
            decide_workspace(&admitted(), Some(&strange)),
            WorkspaceDecision::Admitted(_)
        ));
    }

    #[test]
    fn a_recheck_sees_every_change_since_the_admission() {
        let WorkspaceDecision::Admitted(grant) =
            decide_workspace(&admitted(), Some(&member(WORKSPACE, PRINCIPAL)))
        else {
            unreachable!("the fixture admits");
        };
        let again = decide_workspace(&admitted(), Some(&member(WORKSPACE, PRINCIPAL)));
        assert_eq!(recheck(&grant.stamp, &again), Recheck::Holds);
        assert_eq!(
            recheck(&grant.stamp, &WorkspaceDecision::NotFound),
            Recheck::Revoked(Revoked::SessionEnded)
        );
        let mut moved = grant.stamp.clone();
        moved.session_epoch = 0;
        assert_eq!(
            recheck(&moved, &again),
            Recheck::Revoked(Revoked::EpochMoved)
        );
        let mut elsewhere = grant.stamp.clone();
        elsewhere.workspace_id = OTHER.to_owned();
        assert_eq!(
            recheck(&elsewhere, &again),
            Recheck::Revoked(Revoked::ContextChanged)
        );
        let mut role = grant.stamp;
        role.role = "viewer".to_owned();
        assert_eq!(
            recheck(&role, &again),
            Recheck::Revoked(Revoked::RoleChanged)
        );
    }
}
