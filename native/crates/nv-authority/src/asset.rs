//! Continuous asset authority (Genesis NX-3: designed now, activated from NX-4).
//!
//! Who may act on an asset, for what, and until when, as a versioned,
//! provider-neutral contract. An authority names one immutable asset and its
//! one canonical target in one workspace; how control was proven and by whom;
//! the principal and role it is granted to; the purposes and actions it
//! permits; when it was issued and when it ends; the epoch that fences it; and
//! whether it was revoked. Technical control (an installation, a DNS record, a
//! role), provider access and legal consent to assess are distinct: an active
//! assessment needs consent and a recorded approval besides control. An
//! account's sign-in, public reachability, or a URL or address someone typed
//! grants nothing.
//!
//! [`evaluate`] is the one check, made at admission, again before every action
//! and again before anything is published, each time on facts read again. It
//! is deterministic and denies by default: no authority, an unknown version,
//! state, kind, purpose or action, a malformed id, a target wider than the
//! canonical one, a moved epoch or a revocation each refuse, with the reason
//! named. Nothing grants an authority yet: no asset is connected before NX-4.

use crate::session::{Instant, is_lower_uuid};
use serde::{Deserialize, Serialize};

/// The contract's version.
pub const ASSET_AUTHORITY_VERSION: u32 = 1;

/// What kind of thing the asset is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum AssetKind {
    Repository,
    Domain,
    Host,
    CloudAccount,
    Collector,
}

/// The asset: an immutable id and the one target it covers, exactly.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct AssetRef {
    pub asset_id: String,
    pub kind: AssetKind,
    /// The canonical scoped target, as the connector normalised it (a
    /// provider's stable repository id, a registered domain). A request for any
    /// other target -- a sibling, a subdomain, a redirect's destination -- is a
    /// scope expansion and refused.
    pub canonical_target: String,
}

/// How authority over the asset arose.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum BasisKind {
    /// The workspace demonstrated control (an installation, a DNS record, an enrolled collector).
    TechnicalControl,
    /// A provider granted access (a selected-repository installation, a scoped role).
    ProviderAccess,
    /// Someone who holds authority delegated it, revocably and until a set end.
    Delegation,
}

/// How control was proven.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ProofMethod {
    ProviderInstallation,
    DnsTxt,
    HttpsWellKnown,
    CloudRole,
    CollectorEnrollment,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Proof {
    pub method: ProofMethod,
    /// Who vouches for the proof: the provider, the verifier that read the record.
    pub issuer: String,
    pub verified_at: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Delegation {
    pub from_principal_id: String,
    pub expires_at: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Basis {
    pub kind: BasisKind,
    pub proof: Proof,
    /// Present exactly when the basis is a delegation.
    pub delegation: Option<Delegation>,
}

/// To whom the authority is granted.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Grantee {
    pub principal_id: String,
    pub role: String,
}

/// Why the asset may be worked on.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Purpose {
    Inventory,
    StaticAnalysis,
    Monitoring,
    /// Anything that sends traffic to the asset or changes it: needs consent and approval.
    ActiveAssessment,
}

/// What may be done.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Action {
    ReadMetadata,
    ReadContent,
    RunAnalysis,
    /// Sends traffic to the asset: an active assessment's action.
    Probe,
    /// Makes findings or evidence visible beyond the job that produced them.
    Publish,
}

/// Where the authority stands. Only `Verified` permits anything.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum AuthorityState {
    Unknown,
    Unverified,
    Verified,
    Expired,
    Revoked,
}

/// A recorded human approval, for actions that need one.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Approval {
    pub approver_principal_id: String,
    pub approved_at: i64,
    pub reference: String,
}

/// Legal consent to assess, distinct from technical control.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Consent {
    pub granted_by: String,
    pub reference: String,
    pub expires_at: i64,
}

/// How far a revocation has got. A requested revocation already refuses every
/// new check; the later stages are the job layer's to report (NX-5).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum RevocationProgress {
    Requested,
    CancellationRequested,
    ExecutionStopped,
    CleanupConfirmed,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Revocation {
    pub requested_at: i64,
    pub progress: RevocationProgress,
}

impl Revocation {
    /// Whether nothing the authority started can still be running or leave traces.
    #[must_use]
    pub fn is_settled(&self) -> bool {
        self.progress == RevocationProgress::CleanupConfirmed
    }
}

/// One asset authority, version [`ASSET_AUTHORITY_VERSION`]. Instants are
/// microseconds since the Unix epoch on the authority store's clock.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct AssetAuthority {
    pub version: u32,
    pub authority_id: String,
    pub workspace_id: String,
    pub asset: AssetRef,
    pub basis: Basis,
    pub grantee: Grantee,
    pub purposes: Vec<Purpose>,
    pub actions: Vec<Action>,
    pub issued_at: i64,
    pub expires_at: i64,
    /// Fences the authority: a check made with another epoch refuses.
    pub epoch: u64,
    pub state: AuthorityState,
    pub approval: Option<Approval>,
    pub consent: Option<Consent>,
    pub revocation: Option<Revocation>,
}

/// When in a piece of work the check is made. Every stage makes the whole check.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Stage {
    Admission,
    PreAction,
    PrePublication,
}

/// A request to act on an asset, from server-held facts only.
#[derive(Debug, Clone, Copy)]
pub struct AssetRequest<'a> {
    pub stage: Stage,
    pub workspace_id: &'a str,
    pub principal_id: &'a str,
    pub role: &'a str,
    pub asset_id: &'a str,
    pub target: &'a str,
    pub purpose: Purpose,
    pub action: Action,
    pub now: Instant,
    /// The authority's epoch as the store holds it now.
    pub current_epoch: u64,
}

/// Why an asset request is refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AssetDenial {
    NoAuthority,
    VersionUnsupported,
    MalformedFacts,
    Revoked,
    NotVerified(AuthorityState),
    Fenced,
    NotYetValid,
    Expired,
    WorkspaceMismatch,
    AssetMismatch,
    ScopeExpansion,
    GranteeMismatch,
    PurposeNotGranted,
    ActionNotGranted,
    DelegationInvalid,
    ConsentRequired,
    ApprovalRequired,
}

/// The answer to an asset request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AssetDecision {
    Allow(Stage),
    Deny(AssetDenial),
}

const fn needs_consent(purpose: Purpose, action: Action) -> bool {
    matches!(purpose, Purpose::ActiveAssessment) || matches!(action, Action::Probe)
}

fn well_formed(authority: &AssetAuthority) -> bool {
    is_lower_uuid(&authority.authority_id)
        && is_lower_uuid(&authority.workspace_id)
        && is_lower_uuid(&authority.asset.asset_id)
        && is_lower_uuid(&authority.grantee.principal_id)
        && !authority.asset.canonical_target.is_empty()
        && !authority.basis.proof.issuer.is_empty()
        && authority.issued_at < authority.expires_at
        && authority
            .basis
            .delegation
            .as_ref()
            .is_none_or(|delegation| is_lower_uuid(&delegation.from_principal_id))
}

/// The one check: admission, before every action, and before publication.
#[must_use]
pub fn evaluate(authority: Option<&AssetAuthority>, request: &AssetRequest<'_>) -> AssetDecision {
    match refusal(authority, request) {
        Some(denial) => AssetDecision::Deny(denial),
        None => AssetDecision::Allow(request.stage),
    }
}

fn refusal(authority: Option<&AssetAuthority>, request: &AssetRequest<'_>) -> Option<AssetDenial> {
    let Some(authority) = authority else {
        return Some(AssetDenial::NoAuthority);
    };
    let now = request.now.micros();
    let checks: [(bool, AssetDenial); 13] = [
        (
            authority.version != ASSET_AUTHORITY_VERSION,
            AssetDenial::VersionUnsupported,
        ),
        (!well_formed(authority), AssetDenial::MalformedFacts),
        (
            authority.revocation.is_some() || authority.state == AuthorityState::Revoked,
            AssetDenial::Revoked,
        ),
        (
            authority.state != AuthorityState::Verified,
            AssetDenial::NotVerified(authority.state),
        ),
        (
            authority.epoch != request.current_epoch,
            AssetDenial::Fenced,
        ),
        (now < authority.issued_at, AssetDenial::NotYetValid),
        (now >= authority.expires_at, AssetDenial::Expired),
        (
            authority.workspace_id != request.workspace_id,
            AssetDenial::WorkspaceMismatch,
        ),
        (
            authority.asset.asset_id != request.asset_id,
            AssetDenial::AssetMismatch,
        ),
        (
            authority.asset.canonical_target != request.target,
            AssetDenial::ScopeExpansion,
        ),
        (
            authority.grantee.principal_id != request.principal_id
                || authority.grantee.role != request.role,
            AssetDenial::GranteeMismatch,
        ),
        (
            !authority.purposes.contains(&request.purpose),
            AssetDenial::PurposeNotGranted,
        ),
        (
            !authority.actions.contains(&request.action),
            AssetDenial::ActionNotGranted,
        ),
    ];
    if let Some((_, denial)) = checks.into_iter().find(|(refused, _)| *refused) {
        return Some(denial);
    }
    let delegation_valid = match (authority.basis.kind, &authority.basis.delegation) {
        (BasisKind::Delegation, Some(delegation)) => now < delegation.expires_at,
        (BasisKind::Delegation, None) | (_, Some(_)) => false,
        (_, None) => true,
    };
    if !delegation_valid {
        return Some(AssetDenial::DelegationInvalid);
    }
    if needs_consent(request.purpose, request.action) {
        if !authority
            .consent
            .as_ref()
            .is_some_and(|consent| now < consent.expires_at && !consent.reference.is_empty())
        {
            return Some(AssetDenial::ConsentRequired);
        }
        if !authority.approval.as_ref().is_some_and(|approval| {
            is_lower_uuid(&approval.approver_principal_id) && approval.approved_at <= now
        }) {
            return Some(AssetDenial::ApprovalRequired);
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    const WORKSPACE: &str = "7a1c2a40-9a0b-4c2e-8f3d-0c5b6a7e8f91";
    const PRINCIPAL: &str = "6f1c2a40-9a0b-4c2e-8f3d-0c5b6a7e8f90";
    const ASSET: &str = "9c1c2a40-9a0b-4c2e-8f3d-0c5b6a7e8f93";

    fn authority() -> AssetAuthority {
        AssetAuthority {
            version: 1,
            authority_id: "ad1c2a40-9a0b-4c2e-8f3d-0c5b6a7e8f94".to_owned(),
            workspace_id: WORKSPACE.to_owned(),
            asset: AssetRef {
                asset_id: ASSET.to_owned(),
                kind: AssetKind::Repository,
                canonical_target: "github:github.com/repositories/100".to_owned(),
            },
            basis: Basis {
                kind: BasisKind::ProviderAccess,
                proof: Proof {
                    method: ProofMethod::ProviderInstallation,
                    issuer: "github.com".to_owned(),
                    verified_at: 10,
                },
                delegation: None,
            },
            grantee: Grantee {
                principal_id: PRINCIPAL.to_owned(),
                role: "owner".to_owned(),
            },
            purposes: vec![Purpose::StaticAnalysis],
            actions: vec![Action::ReadContent, Action::RunAnalysis, Action::Publish],
            issued_at: 100,
            expires_at: 1_000,
            epoch: 2,
            state: AuthorityState::Verified,
            approval: None,
            consent: None,
            revocation: None,
        }
    }

    fn request(stage: Stage) -> AssetRequest<'static> {
        AssetRequest {
            stage,
            workspace_id: WORKSPACE,
            principal_id: PRINCIPAL,
            role: "owner",
            asset_id: ASSET,
            target: "github:github.com/repositories/100",
            purpose: Purpose::StaticAnalysis,
            action: Action::RunAnalysis,
            now: Instant::from_micros(500),
            current_epoch: 2,
        }
    }

    #[test]
    fn a_verified_authority_allows_its_own_purpose_at_every_stage() {
        for stage in [Stage::Admission, Stage::PreAction, Stage::PrePublication] {
            assert_eq!(
                evaluate(Some(&authority()), &request(stage)),
                AssetDecision::Allow(stage)
            );
        }
    }

    #[test]
    fn no_authority_is_a_refusal() {
        assert_eq!(
            evaluate(None, &request(Stage::Admission)),
            AssetDecision::Deny(AssetDenial::NoAuthority)
        );
    }

    #[test]
    fn every_fact_out_of_place_refuses_with_its_reason() {
        type Change = fn(&mut AssetAuthority);
        let cases: [(Change, AssetDenial); 14] = [
            (|a| a.version = 2, AssetDenial::VersionUnsupported),
            (
                |a| a.workspace_id = "not-a-uuid".to_owned(),
                AssetDenial::MalformedFacts,
            ),
            (|a| a.expires_at = a.issued_at, AssetDenial::MalformedFacts),
            (
                |a| {
                    a.revocation = Some(Revocation {
                        requested_at: 400,
                        progress: RevocationProgress::Requested,
                    });
                },
                AssetDenial::Revoked,
            ),
            (|a| a.state = AuthorityState::Revoked, AssetDenial::Revoked),
            (
                |a| a.state = AuthorityState::Unverified,
                AssetDenial::NotVerified(AuthorityState::Unverified),
            ),
            (
                |a| a.state = AuthorityState::Unknown,
                AssetDenial::NotVerified(AuthorityState::Unknown),
            ),
            (|a| a.epoch = 1, AssetDenial::Fenced),
            (|a| a.issued_at = 600, AssetDenial::NotYetValid),
            (|a| a.expires_at = 500, AssetDenial::Expired),
            (
                |a| a.asset.asset_id = "9d1c2a40-9a0b-4c2e-8f3d-0c5b6a7e8f95".to_owned(),
                AssetDenial::AssetMismatch,
            ),
            (
                |a| a.grantee.role = "viewer".to_owned(),
                AssetDenial::GranteeMismatch,
            ),
            (
                |a| a.purposes = vec![Purpose::Inventory],
                AssetDenial::PurposeNotGranted,
            ),
            (
                |a| a.actions = vec![Action::ReadMetadata],
                AssetDenial::ActionNotGranted,
            ),
        ];
        for (change, denial) in cases {
            let mut changed = authority();
            change(&mut changed);
            assert_eq!(
                evaluate(Some(&changed), &request(Stage::PreAction)),
                AssetDecision::Deny(denial),
                "{denial:?}"
            );
        }
    }

    #[test]
    fn a_wider_or_sibling_target_is_a_scope_expansion() {
        for target in [
            "github:github.com/repositories/1000",
            "github:github.com/repositories/10",
            "github:github.com/repositories/100/../101",
            "",
        ] {
            let mut asked = request(Stage::PreAction);
            asked.target = target;
            assert_eq!(
                evaluate(Some(&authority()), &asked),
                AssetDecision::Deny(AssetDenial::ScopeExpansion)
            );
        }
    }

    #[test]
    fn another_workspace_or_principal_is_refused() {
        let mut asked = request(Stage::Admission);
        asked.workspace_id = "8b1c2a40-9a0b-4c2e-8f3d-0c5b6a7e8f92";
        assert_eq!(
            evaluate(Some(&authority()), &asked),
            AssetDecision::Deny(AssetDenial::WorkspaceMismatch)
        );
        let mut other = request(Stage::Admission);
        other.principal_id = "8b1c2a40-9a0b-4c2e-8f3d-0c5b6a7e8f92";
        assert_eq!(
            evaluate(Some(&authority()), &other),
            AssetDecision::Deny(AssetDenial::GranteeMismatch)
        );
    }

    #[test]
    fn a_delegation_holds_only_until_its_end_and_only_as_a_delegation() {
        let mut delegated = authority();
        delegated.basis.kind = BasisKind::Delegation;
        assert_eq!(
            evaluate(Some(&delegated), &request(Stage::PreAction)),
            AssetDecision::Deny(AssetDenial::DelegationInvalid)
        );
        delegated.basis.delegation = Some(Delegation {
            from_principal_id: "8b1c2a40-9a0b-4c2e-8f3d-0c5b6a7e8f92".to_owned(),
            expires_at: 800,
        });
        assert_eq!(
            evaluate(Some(&delegated), &request(Stage::PreAction)),
            AssetDecision::Allow(Stage::PreAction)
        );
        let mut later = request(Stage::PrePublication);
        later.now = Instant::from_micros(800);
        assert_eq!(
            evaluate(Some(&delegated), &later),
            AssetDecision::Deny(AssetDenial::DelegationInvalid)
        );
        let mut stray = authority();
        stray.basis.delegation = delegated.basis.delegation;
        assert_eq!(
            evaluate(Some(&stray), &request(Stage::PreAction)),
            AssetDecision::Deny(AssetDenial::DelegationInvalid)
        );
    }

    #[test]
    fn an_active_assessment_needs_consent_and_approval_besides_control() {
        let mut active = authority();
        active.purposes.push(Purpose::ActiveAssessment);
        active.actions.push(Action::Probe);
        let mut asked = request(Stage::PreAction);
        asked.purpose = Purpose::ActiveAssessment;
        asked.action = Action::Probe;
        assert_eq!(
            evaluate(Some(&active), &asked),
            AssetDecision::Deny(AssetDenial::ConsentRequired)
        );
        active.consent = Some(Consent {
            granted_by: "Synthetic Owner Ltd".to_owned(),
            reference: "consent-0001".to_owned(),
            expires_at: 900,
        });
        assert_eq!(
            evaluate(Some(&active), &asked),
            AssetDecision::Deny(AssetDenial::ApprovalRequired)
        );
        active.approval = Some(Approval {
            approver_principal_id: PRINCIPAL.to_owned(),
            approved_at: 450,
            reference: "approval-0001".to_owned(),
        });
        assert_eq!(
            evaluate(Some(&active), &asked),
            AssetDecision::Allow(Stage::PreAction)
        );
        asked.now = Instant::from_micros(900);
        assert_eq!(
            evaluate(Some(&active), &asked),
            AssetDecision::Deny(AssetDenial::ConsentRequired)
        );
    }

    #[test]
    fn a_revocation_refuses_whatever_its_progress_and_settles_only_at_cleanup() {
        for progress in [
            RevocationProgress::Requested,
            RevocationProgress::CancellationRequested,
            RevocationProgress::ExecutionStopped,
            RevocationProgress::CleanupConfirmed,
        ] {
            let mut revoked = authority();
            revoked.revocation = Some(Revocation {
                requested_at: 300,
                progress,
            });
            assert_eq!(
                evaluate(Some(&revoked), &request(Stage::PrePublication)),
                AssetDecision::Deny(AssetDenial::Revoked)
            );
            assert_eq!(
                revoked
                    .revocation
                    .is_some_and(|revocation| revocation.is_settled()),
                progress == RevocationProgress::CleanupConfirmed
            );
        }
    }

    #[test]
    fn the_wire_form_refuses_unknown_fields_and_values() {
        let json = serde_json::to_value(authority());
        let Ok(mut json) = json else {
            unreachable!("the fixture serialises");
        };
        assert!(
            serde_json::from_value::<AssetAuthority>(json.clone())
                .is_ok_and(|back| back == authority())
        );
        if let Some(object) = json.as_object_mut() {
            object.insert("grantAll".to_owned(), serde_json::Value::Bool(true));
        }
        assert!(serde_json::from_value::<AssetAuthority>(json).is_err());
        let Ok(mut unknown) = serde_json::to_value(authority()) else {
            unreachable!("the fixture serialises");
        };
        if let Some(state) = unknown.get_mut("state") {
            *state = serde_json::Value::String("trusted".to_owned());
        }
        assert!(serde_json::from_value::<AssetAuthority>(unknown).is_err());
    }
}
