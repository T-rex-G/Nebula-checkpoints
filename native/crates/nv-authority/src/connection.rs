//! Provider connections (NX-4, ADR-112): what a provider's answer must say
//! before an installation backs a workspace's assets, what a scoped token the
//! provider mints must be, how a provider event moves a connection, and the
//! [`asset`](crate::asset) authority a selected repository carries.
//!
//! Like the rest of the crate it decides over facts handed in. The facts come
//! from the provider's own API, read by the native adapter with the
//! deployment's credentials, never from a request: an installation id a
//! browser carries is only a claim, checked against what the provider says the
//! signed-in provider user can reach and what it says the installation is.
//!
//! It is also where any provider's answers become the product's facts
//! (ADR-117): a [`RepositoryIdentity`] (provider, issuer, installation, the
//! repository's stable id), a [`PinnedRevision`], a [`SourceTree`], a
//! normalised [`Delivery`] and a [`ProviderFailure`]. GitHub is the first
//! provider, not the model: its permission names, account kinds and events
//! are its adapter's to map, and one provider's facts never stand for another's.

use std::collections::BTreeMap;

use crate::asset::{
    ASSET_AUTHORITY_VERSION, Action, AssetAuthority, AssetDecision, AssetDenial, AssetKind,
    AssetRef, AssetRequest, AuthorityState, Basis, BasisKind, Grantee, Proof, ProofMethod, Purpose,
    Stage, TrustedIssuer, evaluate, max_proof_age_micros,
};
use crate::session::Instant;

/// The permissions a connected installation holds: reading repository contents
/// and metadata, nothing else.
pub const REQUIRED_PERMISSIONS: [(&str, &str); 2] = [("contents", "read"), ("metadata", "read")];

/// The permissions of a token that only lists what the installation reaches.
pub const LISTING_PERMISSIONS: [(&str, &str); 1] = [("metadata", "read")];

/// How long an issued authority stands before it must be issued again. Its
/// proof goes stale sooner (a day): this bounds an authority nobody refreshes.
pub const AUTHORITY_LIFETIME_MICROS: i64 = 30 * 24 * 3_600_000_000;

/// A provider token is used only while it has at least this long left.
pub const TOKEN_MARGIN_MICROS: i64 = 60_000_000;

/// The longest life GitHub gives an installation token (one hour), with
/// five minutes for the two clocks to disagree.
const TOKEN_MAX_LIFE_MICROS: i64 = 65 * 60_000_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AccountKind {
    User,
    Organization,
}

impl AccountKind {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::User => "user",
            Self::Organization => "organization",
        }
    }
}

/// Which repositories the installation was given.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Selection {
    Selected,
    All,
}

impl Selection {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Selected => "selected",
            Self::All => "all",
        }
    }
}

/// An installation as the provider describes it to the app.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Installation {
    pub installation_id: u64,
    pub app_id: u64,
    pub account_id: u64,
    pub account_login: String,
    pub account_kind: AccountKind,
    pub selection: Selection,
    pub permissions: BTreeMap<String, String>,
    pub suspended: bool,
}

/// What the deployment expects the installation to be: its own app, the
/// installation the flow named, (once bound) the account it was bound for,
/// and (when it is connected) the provider user who must administer that
/// account.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Expected {
    pub app_id: u64,
    pub installation_id: u64,
    pub account_id: Option<u64>,
    pub administrator: Option<u64>,
}

/// Why an installation cannot back a verified connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refusal {
    /// The signed-in provider user cannot reach the installation.
    NotUsersInstallation,
    AppMismatch,
    InstallationMismatch,
    /// The installation now belongs to another account than it was bound for.
    AccountChanged,
    /// The connecting user does not administer the installation's account.
    /// GitHub lists an installation to any user with access to one of its
    /// repositories, a collaborator's read included, so reaching it proves
    /// nothing about who may connect it. A user administers only their own
    /// account here; an organization's is refused until the deployment can
    /// prove the user's role in that organization.
    AccountNotAdministered,
    Suspended,
    /// Every repository of the account, not a selection: held, not connected.
    AllRepositories,
    /// More than reading contents and metadata.
    PermissionsExceed,
    PermissionsMissing,
}

impl Refusal {
    /// The reason as the store and the audit record it.
    #[must_use]
    pub const fn reason(self) -> &'static str {
        match self {
            Self::NotUsersInstallation => "not_users_installation",
            Self::AppMismatch => "app_mismatch",
            Self::InstallationMismatch => "installation_mismatch",
            Self::AccountChanged => "account_changed",
            Self::AccountNotAdministered => "account_not_administered",
            Self::Suspended => "installation_suspended",
            Self::AllRepositories => "all_repositories",
            Self::PermissionsExceed => "permissions_exceed",
            Self::PermissionsMissing => "permissions_missing",
        }
    }
}

/// Whether `permissions` are exactly `wanted`: every one held at that level,
/// and nothing more.
fn exactly(permissions: &BTreeMap<String, String>, wanted: &[(&str, &str)]) -> Result<(), Refusal> {
    for (name, level) in permissions {
        if !wanted.iter().any(|(want, at)| want == name && at == level) {
            return Err(Refusal::PermissionsExceed);
        }
    }
    if wanted
        .iter()
        .all(|(want, at)| permissions.get(*want).is_some_and(|level| level == at))
    {
        Ok(())
    } else {
        Err(Refusal::PermissionsMissing)
    }
}

/// Whether the installation may back a verified connection, holding exactly
/// GitHub's [`REQUIRED_PERMISSIONS`].
///
/// # Errors
///
/// The first [`Refusal`] the installation meets.
pub fn judge(installation: &Installation, expected: &Expected) -> Result<(), Refusal> {
    judge_against(installation, expected, &REQUIRED_PERMISSIONS)
}

/// Whether the installation may back a verified connection, holding exactly
/// `required`: the permissions its own provider names, in that provider's
/// words. One provider's permissions never stand for another's: a set held
/// under another provider's names is more than `required`, or less.
///
/// # Errors
///
/// The first [`Refusal`] the installation meets.
pub fn judge_against(
    installation: &Installation,
    expected: &Expected,
    required: &[(&str, &str)],
) -> Result<(), Refusal> {
    if installation.app_id != expected.app_id {
        return Err(Refusal::AppMismatch);
    }
    if installation.installation_id != expected.installation_id {
        return Err(Refusal::InstallationMismatch);
    }
    if expected
        .account_id
        .is_some_and(|account| account != installation.account_id)
    {
        return Err(Refusal::AccountChanged);
    }
    if expected.administrator.is_some_and(|user| {
        installation.account_kind != AccountKind::User || installation.account_id != user
    }) {
        return Err(Refusal::AccountNotAdministered);
    }
    if installation.suspended {
        return Err(Refusal::Suspended);
    }
    if installation.selection == Selection::All {
        return Err(Refusal::AllRepositories);
    }
    exactly(&installation.permissions, required)
}

/// A token the provider minted, as it says it is.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MintedScope {
    pub permissions: BTreeMap<String, String>,
    /// The repositories the token reaches, when the provider names them.
    pub repositories: Option<Vec<u64>>,
    pub expires_at: Instant,
}

/// Whether a minted token is exactly what was asked for, and usable now: the
/// same permissions, the same repositories when some were named, and a life
/// that is neither nearly over nor longer than the provider gives.
#[must_use]
pub fn token_holds(
    asked_permissions: &[(&str, &str)],
    asked_repositories: Option<&[u64]>,
    minted: &MintedScope,
    now: Instant,
) -> bool {
    let repositories = match (asked_repositories, &minted.repositories) {
        (None, _) => true,
        (Some(asked), Some(given)) => {
            let mut asked = asked.to_vec();
            let mut given = given.clone();
            asked.sort_unstable();
            asked.dedup();
            given.sort_unstable();
            given.dedup();
            !asked.is_empty() && asked == given
        }
        (Some(_), None) => false,
    };
    let left = minted.expires_at.micros().saturating_sub(now.micros());
    repositories
        && exactly(&minted.permissions, asked_permissions).is_ok()
        && left > TOKEN_MARGIN_MICROS
        && left <= TOKEN_MAX_LIFE_MICROS
}

/// Where a connection stands.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConnectionState {
    /// Bound, not yet verified.
    Pending,
    /// The provider's last answer met every check.
    Verified,
    /// Something the provider said may have changed what it grants: verify again.
    Stale,
    /// Ended. A revoked connection never returns; a new flow binds anew.
    Revoked,
    /// The provider's answer failed a check; held until it is verified again.
    Failed,
}

impl ConnectionState {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Verified => "verified",
            Self::Stale => "stale",
            Self::Revoked => "revoked",
            Self::Failed => "failed",
        }
    }

    #[must_use]
    pub fn from_text(text: &str) -> Option<Self> {
        Some(match text {
            "pending" => Self::Pending,
            "verified" => Self::Verified,
            "stale" => Self::Stale,
            "revoked" => Self::Revoked,
            "failed" => Self::Failed,
            _ => return None,
        })
    }
}

/// What a provider event says happened.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProviderEvent {
    InstallationDeleted,
    InstallationSuspended,
    InstallationUnsuspended,
    /// The account accepted new permissions for the app.
    PermissionsAccepted,
    RepositoriesAdded,
    RepositoriesRemoved(Vec<u64>),
    /// The repository left the account or the provider (deleted, transferred,
    /// archived away): its access ends.
    RepositoryGone(u64),
    /// Renamed or otherwise changed: names are read again; the id's access is unchanged.
    RepositoryChanged,
    /// A branch's tip moved. It touches no access.
    BranchMoved(BranchMove),
    /// Anything else: recorded, no effect.
    Other,
}

/// A branch's tip moved, as a provider's signed delivery says it. That is a
/// reason to ask the provider where the branch is now, and never says what to
/// read: a delivery may come twice, late, or after a later one (ADR-123).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BranchMove {
    /// The repository's stable id at the provider, in the provider's own form.
    pub repository: String,
    /// The branch's name, without the provider's prefix.
    pub branch: String,
    /// The tips before and after; none where the branch was made, or deleted.
    pub before: Option<String>,
    pub after: Option<String>,
    /// The provider's own time of it: kept as said, and never relied on.
    pub occurred_at: Option<Instant>,
}

/// Which authorities an event ends.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Revoke {
    Nothing,
    Every,
    Repositories(Vec<u64>),
}

/// What an event does to a connection.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Effect {
    /// The connection's new state and its reason, when it moves.
    pub state: Option<(ConnectionState, &'static str)>,
    /// Whether the connection's epoch moves, fencing work admitted before.
    pub fence: bool,
    pub revoke: Revoke,
    /// Whether the connection must be verified again before anything relies on it.
    pub reverify: bool,
}

const NO_EFFECT: Effect = Effect {
    state: None,
    fence: false,
    revoke: Revoke::Nothing,
    reverify: false,
};

/// What `event` does to a connection that stands at `current`. Nothing moves
/// a revoked connection. An event only ever narrows what a connection grants;
/// widening it waits for a verification that reads the provider again.
#[must_use]
pub fn effect(current: ConnectionState, event: &ProviderEvent) -> Effect {
    if current == ConnectionState::Revoked {
        return NO_EFFECT;
    }
    match event {
        ProviderEvent::InstallationDeleted => Effect {
            state: Some((ConnectionState::Revoked, "installation_deleted")),
            fence: true,
            revoke: Revoke::Every,
            reverify: false,
        },
        ProviderEvent::InstallationSuspended => Effect {
            state: Some((ConnectionState::Stale, "installation_suspended")),
            fence: true,
            revoke: Revoke::Nothing,
            reverify: false,
        },
        ProviderEvent::PermissionsAccepted => Effect {
            state: Some((ConnectionState::Stale, "permissions_changed")),
            fence: true,
            revoke: Revoke::Nothing,
            reverify: true,
        },
        ProviderEvent::InstallationUnsuspended
        | ProviderEvent::RepositoriesAdded
        | ProviderEvent::RepositoryChanged => Effect {
            reverify: true,
            ..NO_EFFECT
        },
        ProviderEvent::RepositoriesRemoved(ids) => Effect {
            revoke: Revoke::Repositories(ids.clone()),
            ..NO_EFFECT
        },
        ProviderEvent::RepositoryGone(id) => Effect {
            revoke: Revoke::Repositories(vec![*id]),
            ..NO_EFFECT
        },
        ProviderEvent::BranchMoved(_) | ProviderEvent::Other => NO_EFFECT,
    }
}

/// Whether a proof read at `verified_at` still stands at `now`.
#[must_use]
pub fn proof_fresh(verified_at: Instant, now: Instant) -> bool {
    let age = now.micros().saturating_sub(verified_at.micros());
    (0..max_proof_age_micros(ProofMethod::ProviderInstallation)).contains(&age)
}

/// The asset a provider repository is: its stable id, never its name.
#[must_use]
pub fn canonical_target(provider_repository_id: u64) -> String {
    format!("github:repository:{provider_repository_id}")
}

/// The issuer a GitHub App is, as the deployment registers it.
#[must_use]
pub fn issuer_id(app_id: u64) -> String {
    format!("github-app:{app_id}")
}

/// Why a provider gave no answer, in terms no provider owns. Each is a
/// refusal to the caller; an adapter maps its own failures onto these.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProviderFailure {
    /// The configuration, or an argument, is not something the adapter sends.
    Configuration,
    Unauthorized,
    Forbidden,
    NotFound,
    /// The provider refused the request as made.
    Rejected,
    RateLimited,
    Timeout,
    /// The provider could not be reached, answered with a server error, or redirected.
    Unavailable,
    TooLarge,
    /// The answer is not what the provider documents, or not what was asked for.
    Malformed,
}

impl ProviderFailure {
    /// The code the control plane and the audit record.
    #[must_use]
    pub const fn code(self) -> &'static str {
        match self {
            Self::Configuration => "provider_configuration",
            Self::Unauthorized => "provider_unauthorized",
            Self::Forbidden => "provider_forbidden",
            Self::NotFound => "provider_not_found",
            Self::Rejected => "provider_rejected",
            Self::RateLimited => "provider_rate_limited",
            Self::Timeout => "provider_timeout",
            Self::Unavailable => "provider_unavailable",
            Self::TooLarge => "provider_too_large",
            Self::Malformed => "provider_malformed",
        }
    }
}

/// A provider's name: lowercase ASCII letters and digits only, so it ends
/// where the first `-` or `:` of an issuer or target begins.
fn is_provider_name(text: &str) -> bool {
    (1..=32).contains(&text.len())
        && text.bytes().next().is_some_and(|b| b.is_ascii_lowercase())
        && text
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
}

/// A provider's stable id for something: no separator a target or issuer uses.
fn is_external_id(text: &str) -> bool {
    (1..=128).contains(&text.len())
        && text
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

/// A repository as the product knows it, whichever provider hosts it: the
/// provider, the registration (issuer) whose installation proves access, that
/// installation, and the provider's stable id of the repository. Names are no
/// part of it: a rename or transfer changes nothing here. An issuer is
/// namespaced by its provider (`github-app:1` is GitHub's), so no identity of
/// one provider can carry another provider's issuer, and two providers'
/// identities never compare equal or share a canonical target.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct RepositoryIdentity {
    provider: String,
    issuer: String,
    installation: String,
    repository: String,
}

impl RepositoryIdentity {
    /// The identity, or `None` when a part is malformed or the issuer is not
    /// `provider`'s own (`<provider>-<kind>:<id>`).
    #[must_use]
    pub fn new(provider: &str, issuer: &str, installation: &str, repository: &str) -> Option<Self> {
        let issuer_holds = issuer.len() <= 128
            && issuer.split_once('-').is_some_and(|(owner, rest)| {
                owner == provider
                    && rest.split_once(':').is_some_and(|(kind, id)| {
                        !kind.is_empty()
                            && kind.bytes().all(|b| b.is_ascii_lowercase())
                            && is_external_id(id)
                    })
            });
        (is_provider_name(provider)
            && issuer_holds
            && is_external_id(installation)
            && is_external_id(repository))
        .then(|| Self {
            provider: provider.to_owned(),
            issuer: issuer.to_owned(),
            installation: installation.to_owned(),
            repository: repository.to_owned(),
        })
    }

    #[must_use]
    pub fn provider(&self) -> &str {
        &self.provider
    }

    #[must_use]
    pub fn issuer(&self) -> &str {
        &self.issuer
    }

    #[must_use]
    pub fn installation(&self) -> &str {
        &self.installation
    }

    #[must_use]
    pub fn repository(&self) -> &str {
        &self.repository
    }

    /// The asset the repository is: `<provider>:repository:<id>`. For GitHub
    /// it is [`canonical_target`]'s; no part holds a `:`, so two providers'
    /// targets never meet.
    #[must_use]
    pub fn canonical_target(&self) -> String {
        format!("{}:repository:{}", self.provider, self.repository)
    }
}

/// Whether `text` is an immutable object id: a git commit's SHA-1 or SHA-256,
/// lowercase hex. A branch or tag name moves, so it never pins anything.
#[must_use]
pub fn is_object_id(text: &str) -> bool {
    matches!(text.len(), 40 | 64)
        && text
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// Where a repository is now, as its provider describes it: names to ask by
/// and to show, which it may give to another repository at any time.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Located {
    /// The provider's current path to it.
    pub locator: String,
    /// Its default branch.
    pub branch: String,
}

/// One revision of one repository, fixed at admission: every read of a scan
/// is of this revision, and an answer of another is not taken.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct PinnedRevision {
    identity: RepositoryIdentity,
    revision: String,
}

impl PinnedRevision {
    /// The pin, or `None` when `revision` is not an immutable object id.
    #[must_use]
    pub fn new(identity: RepositoryIdentity, revision: &str) -> Option<Self> {
        is_object_id(revision).then(|| Self {
            identity,
            revision: revision.to_owned(),
        })
    }

    #[must_use]
    pub fn identity(&self) -> &RepositoryIdentity {
        &self.identity
    }

    #[must_use]
    pub fn revision(&self) -> &str {
        &self.revision
    }

    /// Whether `tree` is this revision's: a tree the adapter says is of
    /// another revision is not read.
    #[must_use]
    pub fn holds(&self, tree: &SourceTree) -> bool {
        tree.revision == self.revision
    }
}

/// What a tree entry is. Only a blob is ever read; the rest are listed as
/// skipped, never followed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EntryKind {
    Blob,
    Symlink,
    Submodule,
    Unsupported,
}

impl EntryKind {
    /// The kind as the store records it.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Blob => "blob",
            Self::Symlink => "symlink",
            Self::Submodule => "submodule",
            Self::Unsupported => "unsupported_entry",
        }
    }
}

/// A file of a pinned tree. A blob carries its content id and listed size;
/// nothing else carries either.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SourceEntry {
    pub path: String,
    pub kind: EntryKind,
    pub blob: Option<String>,
    pub size: Option<u64>,
}

/// A pinned revision's files as the provider listed them. `truncated` is the
/// provider's own word that the list was cut short.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SourceTree {
    pub revision: String,
    pub entries: Vec<SourceEntry>,
    pub truncated: bool,
}

/// A provider's signed delivery, verified and normalised by its adapter.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Delivery {
    /// The registration whose secret signed it.
    pub issuer: String,
    /// The provider's id of the delivery: with the issuer, the key it applies once under.
    pub key: String,
    /// The provider's own event name and action, recorded as said.
    pub kind: String,
    pub action: String,
    /// The installation the delivery names, when it names one. It acts only
    /// on a live connection of the same issuer and installation.
    pub installation: Option<String>,
    pub event: ProviderEvent,
    /// SHA-256 of the raw body, lowercase hex.
    pub digest: String,
}

/// Why a delivery is not taken.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeliveryRefusal {
    /// Its signature is missing or does not hold.
    Unsigned,
    /// It is signed but not the shape the provider documents.
    Malformed,
}

/// A stored authority over a repository, as the store read it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GrantRow {
    pub authority_id: String,
    pub workspace_id: String,
    pub asset_id: String,
    pub canonical_target: String,
    pub issuer: String,
    pub proof_verified_at: Instant,
    pub grantee_principal_id: String,
    pub grantee_role: String,
    pub issued_at: Instant,
    pub expires_at: Instant,
    pub epoch: u64,
    pub revoked: bool,
}

/// The purposes and actions a repository's static read carries.
pub const STATIC_PURPOSES: [Purpose; 2] = [Purpose::Inventory, Purpose::StaticAnalysis];
pub const STATIC_ACTIONS: [Action; 4] = [
    Action::ReadMetadata,
    Action::ReadContent,
    Action::RunAnalysis,
    Action::Publish,
];

/// The asset.rs authority a stored repository grant is: provider access,
/// proven by the installation, for static reading and analysis only.
#[must_use]
pub fn authority(row: &GrantRow) -> AssetAuthority {
    AssetAuthority {
        version: ASSET_AUTHORITY_VERSION,
        authority_id: row.authority_id.clone(),
        workspace_id: row.workspace_id.clone(),
        asset: AssetRef {
            asset_id: row.asset_id.clone(),
            kind: AssetKind::Repository,
            canonical_target: row.canonical_target.clone(),
        },
        basis: Basis {
            kind: BasisKind::ProviderAccess,
            proof: Proof {
                method: ProofMethod::ProviderInstallation,
                issuer: row.issuer.clone(),
                verified_at: row.proof_verified_at.micros(),
            },
            delegation: None,
        },
        grantee: Grantee {
            principal_id: row.grantee_principal_id.clone(),
            role: row.grantee_role.clone(),
        },
        purposes: STATIC_PURPOSES.to_vec(),
        actions: STATIC_ACTIONS.to_vec(),
        issued_at: row.issued_at.micros(),
        expires_at: row.expires_at.micros(),
        epoch: row.epoch,
        state: if row.revoked {
            AuthorityState::Revoked
        } else {
            AuthorityState::Verified
        },
        approval: None,
        consent: None,
        revocation: None,
    }
}

/// The reason an asset denial is recorded under.
#[must_use]
pub const fn denial_reason(denial: AssetDenial) -> &'static str {
    match denial {
        AssetDenial::NoAuthority => "no_authority",
        AssetDenial::VersionUnsupported => "version_unsupported",
        AssetDenial::MalformedFacts => "malformed_facts",
        AssetDenial::Revoked => "revoked",
        AssetDenial::NotVerified(_) => "not_verified",
        AssetDenial::Fenced => "fenced",
        AssetDenial::NotYetValid => "not_yet_valid",
        AssetDenial::Expired => "expired",
        AssetDenial::WorkspaceMismatch => "workspace_mismatch",
        AssetDenial::AssetMismatch => "asset_mismatch",
        AssetDenial::ScopeExpansion => "scope_expansion",
        AssetDenial::GranteeMismatch => "grantee_mismatch",
        AssetDenial::PurposeNotGranted => "purpose_not_granted",
        AssetDenial::ActionNotGranted => "action_not_granted",
        AssetDenial::ProofMethodMismatch => "proof_method_mismatch",
        AssetDenial::IssuerNotTrusted => "issuer_not_trusted",
        AssetDenial::ProofStale => "proof_stale",
        AssetDenial::DelegationInvalid => "delegation_invalid",
        AssetDenial::DelegatorRefused => "delegator_refused",
        AssetDenial::DelegationExceedsDelegator => "delegation_exceeds_delegator",
        AssetDenial::ConsentRequired => "consent_required",
        AssetDenial::ApprovalRequired => "approval_required",
        AssetDenial::SelfApproval => "self_approval",
        AssetDenial::ApprovalInvalid => "approval_invalid",
    }
}

/// What a scan's step stands on, read in one transaction.
#[derive(Debug, Clone, Copy)]
pub struct ScanFacts<'a> {
    pub stage: Stage,
    pub action: Action,
    pub workspace_id: &'a str,
    pub asset_id: &'a str,
    pub requester: &'a str,
    /// The requester's role now, when still an active member.
    pub role: Option<&'a str>,
    /// The asset's authority now, and the connection's epoch now.
    pub authority: Option<&'a GrantRow>,
    pub current_epoch: u64,
    /// The authority and epoch the scan was admitted under.
    pub admitted_authority: &'a str,
    pub admitted_epoch: u64,
    pub cancel_requested: bool,
    pub out_of_time: bool,
    pub issuer: &'a str,
    pub now: Instant,
}

/// Whether a scan's step may go on, and if not why it ends.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScanVerdict {
    Go,
    Cancelled,
    OutOfTime,
    /// The work no longer has the authority it was admitted under.
    Fenced(&'static str),
}

/// The check a scan meets at admission, before each read of source, and
/// before publication: the same authority, at the same epoch, still allowed
/// by asset.rs for its requester, who is still an active member.
#[must_use]
pub fn judge_scan(facts: &ScanFacts<'_>) -> ScanVerdict {
    if facts.cancel_requested {
        return ScanVerdict::Cancelled;
    }
    if facts.out_of_time {
        return ScanVerdict::OutOfTime;
    }
    let Some(role) = facts.role else {
        return ScanVerdict::Fenced("requester_not_member");
    };
    let Some(row) = facts.authority else {
        return ScanVerdict::Fenced("no_authority");
    };
    if row.authority_id != facts.admitted_authority || row.epoch != facts.admitted_epoch {
        return ScanVerdict::Fenced("authority_changed");
    }
    let stored = authority(row);
    let trusted = [TrustedIssuer {
        method: ProofMethod::ProviderInstallation,
        issuer: facts.issuer,
    }];
    match evaluate(
        Some(&stored),
        &AssetRequest {
            stage: facts.stage,
            workspace_id: facts.workspace_id,
            principal_id: facts.requester,
            role,
            asset_id: facts.asset_id,
            target: &row.canonical_target,
            purpose: Purpose::StaticAnalysis,
            action: facts.action,
            now: facts.now,
            current_epoch: facts.current_epoch,
            trusted_issuers: &trusted,
            delegator: None,
        },
    ) {
        AssetDecision::Allow(_) => ScanVerdict::Go,
        AssetDecision::Deny(denial) => ScanVerdict::Fenced(denial_reason(denial)),
    }
}

#[cfg(test)]
mod tests;
