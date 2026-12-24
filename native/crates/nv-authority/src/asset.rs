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
//!
//! Version 2 also holds the proof to its method (the method must be able to
//! establish this basis over this kind of asset), to an issuer the deployment
//! trusts for that method, and to its age; an approval to someone other than
//! the grantee and the delegator, to this authority and its epoch, and to a
//! well-formed reference; and a delegation to the delegator's own authority,
//! checked in full on the same facts and never exceeded.

use crate::session::{Instant, is_lower_uuid};
use serde::{Deserialize, Serialize};

/// The contract's version.
pub const ASSET_AUTHORITY_VERSION: u32 = 2;

const HOUR_MICROS: i64 = 3_600_000_000;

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

/// How long a proof stands before its verifier must read it again.
#[must_use]
pub const fn max_proof_age_micros(method: ProofMethod) -> i64 {
    match method {
        ProofMethod::ProviderInstallation
        | ProofMethod::CloudRole
        | ProofMethod::CollectorEnrollment => 24 * HOUR_MICROS,
        ProofMethod::DnsTxt | ProofMethod::HttpsWellKnown => 7 * 24 * HOUR_MICROS,
    }
}

/// Whether a proof method can establish this basis over this kind of asset. A
/// delegation is held to its delegator's own authority instead.
///
/// A DNS record proves control of the name it is published under, a domain or
/// a host. A file served over HTTPS proves control of one host's web server
/// only: on a shared or CDN host it says nothing about the domain, so it
/// never proves one.
#[must_use]
pub const fn method_fits(method: ProofMethod, basis: BasisKind, asset: AssetKind) -> bool {
    let provider = matches!(
        (method, asset),
        (ProofMethod::ProviderInstallation, AssetKind::Repository)
            | (ProofMethod::CloudRole, AssetKind::CloudAccount)
    );
    match basis {
        BasisKind::Delegation => true,
        BasisKind::ProviderAccess => provider,
        BasisKind::TechnicalControl => {
            provider
                || matches!(
                    (method, asset),
                    (ProofMethod::DnsTxt, AssetKind::Domain | AssetKind::Host)
                        | (ProofMethod::HttpsWellKnown, AssetKind::Host)
                        | (
                            ProofMethod::CollectorEnrollment,
                            AssetKind::Collector | AssetKind::Host
                        )
                )
        }
    }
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
    /// For a delegation, the delegator's own proof, unchanged.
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

/// A recorded human approval, for actions that need one. It names the
/// authority and the epoch it approved, so a moved epoch voids it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Approval {
    pub authority_id: String,
    pub epoch: u64,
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

/// An issuer the deployment trusts to vouch for one proof method: server-held
/// configuration, never a value a request carries.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TrustedIssuer<'a> {
    pub method: ProofMethod,
    pub issuer: &'a str,
}

/// The delegator's own authority over the same asset, read in the same
/// snapshot as the delegation, and its epoch as the store holds it now.
#[derive(Debug, Clone, Copy)]
pub struct Delegator<'a> {
    pub authority: &'a AssetAuthority,
    pub current_epoch: u64,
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
    pub trusted_issuers: &'a [TrustedIssuer<'a>],
    /// Present when the authority is a delegation.
    pub delegator: Option<Delegator<'a>>,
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
    /// The proof's method cannot establish this basis over this kind of asset.
    ProofMethodMismatch,
    /// No issuer the deployment trusts for the method vouched for the proof.
    IssuerNotTrusted,
    /// The proof is older than its method allows; it must be read again.
    ProofStale,
    DelegationInvalid,
    /// The delegator's own authority is missing, or would itself be refused.
    DelegatorRefused,
    /// The delegation grants more than the delegator holds.
    DelegationExceedsDelegator,
    ConsentRequired,
    ApprovalRequired,
    /// The grantee, or the delegator, approved its own use of the authority.
    SelfApproval,
    /// The approval names another authority or epoch, a malformed reference,
    /// or a time outside the authority's life so far.
    ApprovalInvalid,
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

/// A recorded reference: 1 to 128 of `A-Z a-z 0-9 . _ : -`.
fn is_reference(value: &str) -> bool {
    (1..=128).contains(&value.len())
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b':' | b'-'))
}

fn well_formed(authority: &AssetAuthority) -> bool {
    is_lower_uuid(&authority.authority_id)
        && is_lower_uuid(&authority.workspace_id)
        && is_lower_uuid(&authority.asset.asset_id)
        && is_lower_uuid(&authority.grantee.principal_id)
        && !authority.asset.canonical_target.is_empty()
        && !authority.basis.proof.issuer.is_empty()
        && authority.basis.proof.verified_at <= authority.issued_at
        && authority.issued_at < authority.expires_at
        && authority
            .basis
            .delegation
            .as_ref()
            .is_none_or(|delegation| is_lower_uuid(&delegation.from_principal_id))
}

/// The one check: admission, before every action, and before publication.
#[must_use]
pub fn evaluate<'a>(
    authority: Option<&'a AssetAuthority>,
    request: &AssetRequest<'a>,
) -> AssetDecision {
    match refusal(authority, request) {
        Some(denial) => AssetDecision::Deny(denial),
        None => AssetDecision::Allow(request.stage),
    }
}

fn refusal<'a>(
    authority: Option<&'a AssetAuthority>,
    request: &AssetRequest<'a>,
) -> Option<AssetDenial> {
    let Some(authority) = authority else {
        return Some(AssetDenial::NoAuthority);
    };
    standing_refusal(authority, request)
        .or_else(|| proof_refusal(authority, request))
        .or_else(|| delegation_refusal(authority, request))
        .or_else(|| consent_refusal(authority, request))
}

/// The authority itself: version, facts, state, fence, time, scope and grant.
fn standing_refusal(authority: &AssetAuthority, request: &AssetRequest<'_>) -> Option<AssetDenial> {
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
    checks
        .into_iter()
        .find(|(refused, _)| *refused)
        .map(|(_, denial)| denial)
}

/// The proof: a method that fits, an issuer trusted for it, and still fresh.
fn proof_refusal(authority: &AssetAuthority, request: &AssetRequest<'_>) -> Option<AssetDenial> {
    let proof = &authority.basis.proof;
    if !method_fits(proof.method, authority.basis.kind, authority.asset.kind) {
        return Some(AssetDenial::ProofMethodMismatch);
    }
    if !request
        .trusted_issuers
        .iter()
        .any(|trusted| trusted.method == proof.method && trusted.issuer == proof.issuer)
    {
        return Some(AssetDenial::IssuerNotTrusted);
    }
    if request.now.micros().saturating_sub(proof.verified_at) > max_proof_age_micros(proof.method) {
        return Some(AssetDenial::ProofStale);
    }
    None
}

/// A delegation holds only within the delegator's own authority, which must
/// pass this same check now, for this same request, on the same proof.
fn delegation_refusal<'a>(
    authority: &'a AssetAuthority,
    request: &AssetRequest<'a>,
) -> Option<AssetDenial> {
    let delegation = match (authority.basis.kind, &authority.basis.delegation) {
        (BasisKind::Delegation, Some(delegation)) => delegation,
        (BasisKind::Delegation, None) | (_, Some(_)) => {
            return Some(AssetDenial::DelegationInvalid);
        }
        (_, None) => return None,
    };
    if request.now.micros() >= delegation.expires_at || delegation.expires_at > authority.expires_at
    {
        return Some(AssetDenial::DelegationInvalid);
    }
    let Some(delegator) = request.delegator else {
        return Some(AssetDenial::DelegatorRefused);
    };
    let source = delegator.authority;
    if source.basis.kind == BasisKind::Delegation
        || source.grantee.principal_id != delegation.from_principal_id
        || source.basis.proof != authority.basis.proof
    {
        return Some(AssetDenial::DelegatorRefused);
    }
    let as_delegator = AssetRequest {
        principal_id: &delegation.from_principal_id,
        role: &source.grantee.role,
        current_epoch: delegator.current_epoch,
        delegator: None,
        ..*request
    };
    if refusal(Some(source), &as_delegator).is_some() {
        return Some(AssetDenial::DelegatorRefused);
    }
    let within = authority
        .purposes
        .iter()
        .all(|purpose| source.purposes.contains(purpose))
        && authority
            .actions
            .iter()
            .all(|action| source.actions.contains(action))
        && source.issued_at <= authority.issued_at
        && authority.expires_at <= source.expires_at;
    (!within).then_some(AssetDenial::DelegationExceedsDelegator)
}

/// Active work: consent to assess, and an independent, bound approval.
fn consent_refusal(authority: &AssetAuthority, request: &AssetRequest<'_>) -> Option<AssetDenial> {
    if !needs_consent(request.purpose, request.action) {
        return None;
    }
    let now = request.now.micros();
    if !authority
        .consent
        .as_ref()
        .is_some_and(|consent| now < consent.expires_at && is_reference(&consent.reference))
    {
        return Some(AssetDenial::ConsentRequired);
    }
    let Some(approval) = &authority.approval else {
        return Some(AssetDenial::ApprovalRequired);
    };
    let approver = approval.approver_principal_id.as_str();
    if approver == authority.grantee.principal_id
        || authority
            .basis
            .delegation
            .as_ref()
            .is_some_and(|delegation| delegation.from_principal_id == approver)
    {
        return Some(AssetDenial::SelfApproval);
    }
    let bound = is_lower_uuid(approver)
        && is_reference(&approval.reference)
        && approval.authority_id == authority.authority_id
        && approval.epoch == authority.epoch
        && authority.issued_at <= approval.approved_at
        && approval.approved_at <= now;
    (!bound).then_some(AssetDenial::ApprovalInvalid)
}

#[cfg(test)]
mod tests;
