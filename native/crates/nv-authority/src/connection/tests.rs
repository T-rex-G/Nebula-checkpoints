use std::collections::BTreeMap;

use super::{
    AccountKind, ConnectionState, Effect, Expected, GrantRow, Installation, MintedScope,
    ProviderEvent, REQUIRED_PERMISSIONS, Refusal, Revoke, ScanFacts, ScanVerdict, Selection,
    authority, canonical_target, effect, issuer_id, judge, judge_scan, proof_fresh, token_holds,
};
use crate::asset::{
    Action, AssetDecision, AssetDenial, AssetRequest, ProofMethod, Purpose, Stage, TrustedIssuer,
    evaluate,
};
use crate::session::Instant;

const HOUR: i64 = 3_600_000_000;
const NOW: i64 = 1_800_000_000_000_000;
const WORKSPACE: &str = "11111111-1111-4111-8111-111111111111";
const PRINCIPAL: &str = "22222222-2222-4222-8222-222222222222";
const OTHER: &str = "33333333-3333-4333-8333-333333333333";
const ASSET: &str = "44444444-4444-4444-8444-444444444444";
const AUTHORITY: &str = "55555555-5555-4555-8555-555555555555";

fn permissions(pairs: &[(&str, &str)]) -> BTreeMap<String, String> {
    pairs
        .iter()
        .map(|(name, level)| ((*name).to_owned(), (*level).to_owned()))
        .collect()
}

fn installation() -> Installation {
    Installation {
        installation_id: 7,
        app_id: 42,
        account_id: 900,
        account_login: "octo-owner".to_owned(),
        account_kind: AccountKind::User,
        selection: Selection::Selected,
        permissions: permissions(&REQUIRED_PERMISSIONS),
        suspended: false,
    }
}

type Change = fn(&mut Installation);

const EXPECTED: Expected = Expected {
    app_id: 42,
    installation_id: 7,
    account_id: None,
    administrator: None,
};

#[test]
fn only_a_selected_read_only_installation_of_this_app_is_admitted() {
    assert_eq!(judge(&installation(), &EXPECTED), Ok(()));
    assert_eq!(
        judge(
            &installation(),
            &Expected {
                account_id: Some(900),
                ..EXPECTED
            }
        ),
        Ok(())
    );
    let cases: [(Change, Refusal); 7] = [
        (|i| i.app_id = 43, Refusal::AppMismatch),
        (|i| i.installation_id = 8, Refusal::InstallationMismatch),
        (|i| i.suspended = true, Refusal::Suspended),
        (|i| i.selection = Selection::All, Refusal::AllRepositories),
        (
            |i| i.permissions = permissions(&[("contents", "write"), ("metadata", "read")]),
            Refusal::PermissionsExceed,
        ),
        (
            |i| {
                i.permissions = permissions(&[
                    ("contents", "read"),
                    ("metadata", "read"),
                    ("issues", "read"),
                ]);
            },
            Refusal::PermissionsExceed,
        ),
        (
            |i| i.permissions = permissions(&[("metadata", "read")]),
            Refusal::PermissionsMissing,
        ),
    ];
    for (change, refusal) in cases {
        let mut changed = installation();
        change(&mut changed);
        assert_eq!(judge(&changed, &EXPECTED), Err(refusal), "{refusal:?}");
    }
    assert_eq!(
        judge(
            &installation(),
            &Expected {
                account_id: Some(901),
                ..EXPECTED
            }
        ),
        Err(Refusal::AccountChanged)
    );
    assert_eq!(Refusal::AllRepositories.reason(), "all_repositories");
}

/// Reaching an installation is not administering it: only the account's own
/// user connects it, and an organization's installation is refused.
#[test]
fn only_the_accounts_own_user_connects_its_installation() {
    let by = |user| Expected {
        administrator: Some(user),
        ..EXPECTED
    };
    assert_eq!(judge(&installation(), &by(900)), Ok(()));
    assert_eq!(
        judge(&installation(), &by(901)),
        Err(Refusal::AccountNotAdministered),
        "a collaborator reaching the installation"
    );
    let mut organization = installation();
    organization.account_kind = AccountKind::Organization;
    assert_eq!(
        judge(&organization, &by(900)),
        Err(Refusal::AccountNotAdministered),
        "an organization, even under the same id"
    );
    assert_eq!(
        judge(&organization, &EXPECTED),
        Ok(()),
        "a later verification asks for no administrator"
    );
    assert_eq!(
        Refusal::AccountNotAdministered.reason(),
        "account_not_administered"
    );
}

#[test]
fn a_minted_token_must_be_exactly_what_was_asked() {
    let now = Instant::from_micros(NOW);
    let good = MintedScope {
        permissions: permissions(&REQUIRED_PERMISSIONS),
        repositories: Some(vec![5, 3]),
        expires_at: Instant::from_micros(NOW + HOUR),
    };
    assert!(token_holds(
        &REQUIRED_PERMISSIONS,
        Some(&[3, 5]),
        &good,
        now
    ));
    assert!(token_holds(&REQUIRED_PERMISSIONS, None, &good, now));
    let wider = MintedScope {
        repositories: Some(vec![3, 5, 9]),
        ..good.clone()
    };
    assert!(!token_holds(
        &REQUIRED_PERMISSIONS,
        Some(&[3, 5]),
        &wider,
        now
    ));
    let unnamed = MintedScope {
        repositories: None,
        ..good.clone()
    };
    assert!(!token_holds(
        &REQUIRED_PERMISSIONS,
        Some(&[3]),
        &unnamed,
        now
    ));
    let stronger = MintedScope {
        permissions: permissions(&[("contents", "write"), ("metadata", "read")]),
        ..good.clone()
    };
    assert!(!token_holds(
        &REQUIRED_PERMISSIONS,
        Some(&[3, 5]),
        &stronger,
        now
    ));
    let ending = MintedScope {
        expires_at: Instant::from_micros(NOW + 30_000_000),
        ..good.clone()
    };
    assert!(!token_holds(
        &REQUIRED_PERMISSIONS,
        Some(&[3, 5]),
        &ending,
        now
    ));
    let too_long = MintedScope {
        expires_at: Instant::from_micros(NOW + 2 * HOUR),
        ..good
    };
    assert!(!token_holds(
        &REQUIRED_PERMISSIONS,
        Some(&[3, 5]),
        &too_long,
        now
    ));
    assert!(!token_holds(
        &REQUIRED_PERMISSIONS,
        Some(&[]),
        &unnamed,
        now
    ));
}

#[test]
fn provider_events_only_narrow_a_connection() {
    let deleted = effect(
        ConnectionState::Verified,
        &ProviderEvent::InstallationDeleted,
    );
    assert_eq!(
        deleted,
        Effect {
            state: Some((ConnectionState::Revoked, "installation_deleted")),
            fence: true,
            revoke: Revoke::Every,
            reverify: false
        }
    );
    let suspended = effect(
        ConnectionState::Verified,
        &ProviderEvent::InstallationSuspended,
    );
    assert!(suspended.fence);
    assert_eq!(
        suspended.state.map(|(state, _)| state),
        Some(ConnectionState::Stale)
    );
    let accepted = effect(
        ConnectionState::Verified,
        &ProviderEvent::PermissionsAccepted,
    );
    assert!(accepted.fence && accepted.reverify);
    for widening in [
        ProviderEvent::InstallationUnsuspended,
        ProviderEvent::RepositoriesAdded,
        ProviderEvent::RepositoryChanged,
    ] {
        let one = effect(ConnectionState::Stale, &widening);
        assert!(
            one.state.is_none() && !one.fence && one.reverify,
            "{widening:?}"
        );
    }
    assert_eq!(
        effect(
            ConnectionState::Verified,
            &ProviderEvent::RepositoriesRemoved(vec![3])
        )
        .revoke,
        Revoke::Repositories(vec![3])
    );
    assert_eq!(
        effect(ConnectionState::Verified, &ProviderEvent::RepositoryGone(4)).revoke,
        Revoke::Repositories(vec![4])
    );
    for event in [
        ProviderEvent::InstallationDeleted,
        ProviderEvent::InstallationUnsuspended,
        ProviderEvent::RepositoriesAdded,
    ] {
        let after = effect(ConnectionState::Revoked, &event);
        assert!(after.state.is_none() && !after.reverify && after.revoke == Revoke::Nothing);
    }
}

#[test]
fn a_proof_stands_for_a_day() {
    let now = Instant::from_micros(NOW);
    assert!(proof_fresh(Instant::from_micros(NOW - 23 * HOUR), now));
    assert!(!proof_fresh(Instant::from_micros(NOW - 24 * HOUR), now));
    assert!(!proof_fresh(Instant::from_micros(NOW + 1), now));
}

fn row() -> GrantRow {
    GrantRow {
        authority_id: AUTHORITY.to_owned(),
        workspace_id: WORKSPACE.to_owned(),
        asset_id: ASSET.to_owned(),
        canonical_target: canonical_target(77),
        issuer: issuer_id(42),
        proof_verified_at: Instant::from_micros(NOW - HOUR),
        grantee_principal_id: PRINCIPAL.to_owned(),
        grantee_role: "owner".to_owned(),
        issued_at: Instant::from_micros(NOW - HOUR),
        expires_at: Instant::from_micros(NOW + 24 * HOUR),
        epoch: 3,
        revoked: false,
    }
}

fn ask(stage: Stage, action: Action, epoch: u64, principal: &str, issuer: &str) -> AssetDecision {
    let stored = authority(&row());
    let trusted = [TrustedIssuer {
        method: ProofMethod::ProviderInstallation,
        issuer,
    }];
    let target = canonical_target(77);
    evaluate(
        Some(&stored),
        &AssetRequest {
            stage,
            workspace_id: WORKSPACE,
            principal_id: principal,
            role: "owner",
            asset_id: ASSET,
            target: &target,
            purpose: Purpose::StaticAnalysis,
            action,
            now: Instant::from_micros(NOW),
            current_epoch: epoch,
            trusted_issuers: &trusted,
            delegator: None,
        },
    )
}

#[test]
fn a_repository_grant_is_an_asset_authority_for_static_reading() {
    let issuer = issuer_id(42);
    for (stage, action) in [
        (Stage::Admission, Action::RunAnalysis),
        (Stage::PreAction, Action::ReadContent),
        (Stage::PrePublication, Action::Publish),
    ] {
        assert_eq!(
            ask(stage, action, 3, PRINCIPAL, &issuer),
            AssetDecision::Allow(stage)
        );
    }
    assert_eq!(
        ask(Stage::PreAction, Action::ReadContent, 4, PRINCIPAL, &issuer),
        AssetDecision::Deny(AssetDenial::Fenced)
    );
    assert_eq!(
        ask(Stage::Admission, Action::RunAnalysis, 3, OTHER, &issuer),
        AssetDecision::Deny(AssetDenial::GranteeMismatch)
    );
    assert_eq!(
        ask(
            Stage::Admission,
            Action::RunAnalysis,
            3,
            PRINCIPAL,
            "github-app:43"
        ),
        AssetDecision::Deny(AssetDenial::IssuerNotTrusted)
    );
    assert_eq!(
        ask(Stage::Admission, Action::Probe, 3, PRINCIPAL, &issuer),
        AssetDecision::Deny(AssetDenial::ActionNotGranted)
    );
    let revoked = authority(&GrantRow {
        revoked: true,
        ..row()
    });
    assert_eq!(revoked.state, crate::asset::AuthorityState::Revoked);
}

#[test]
fn a_scan_step_needs_the_same_authority_at_the_same_epoch_and_a_live_requester() {
    let stored = row();
    let issuer = issuer_id(42);
    let facts = |change: &dyn Fn(&mut ScanFacts<'_>)| {
        let mut facts = ScanFacts {
            stage: Stage::PreAction,
            action: Action::ReadContent,
            workspace_id: WORKSPACE,
            asset_id: ASSET,
            requester: PRINCIPAL,
            role: Some("owner"),
            authority: Some(&stored),
            current_epoch: 3,
            admitted_authority: AUTHORITY,
            admitted_epoch: 3,
            cancel_requested: false,
            out_of_time: false,
            issuer: &issuer,
            now: Instant::from_micros(NOW),
        };
        change(&mut facts);
        judge_scan(&facts)
    };
    assert_eq!(facts(&|_| {}), ScanVerdict::Go);
    assert_eq!(facts(&|f| f.action = Action::Publish), ScanVerdict::Go);
    assert_eq!(
        facts(&|f| f.cancel_requested = true),
        ScanVerdict::Cancelled
    );
    assert_eq!(facts(&|f| f.out_of_time = true), ScanVerdict::OutOfTime);
    assert_eq!(
        facts(&|f| f.role = None),
        ScanVerdict::Fenced("requester_not_member")
    );
    assert_eq!(
        facts(&|f| f.authority = None),
        ScanVerdict::Fenced("no_authority")
    );
    assert_eq!(
        facts(&|f| f.admitted_epoch = 2),
        ScanVerdict::Fenced("authority_changed")
    );
    assert_eq!(
        facts(&|f| f.admitted_authority = OTHER),
        ScanVerdict::Fenced("authority_changed")
    );
    assert_eq!(
        facts(&|f| f.current_epoch = 4),
        ScanVerdict::Fenced("fenced")
    );
    assert_eq!(
        facts(&|f| f.requester = OTHER),
        ScanVerdict::Fenced("grantee_mismatch")
    );
    assert_eq!(
        facts(&|f| f.now = Instant::from_micros(NOW + 23 * HOUR + 1)),
        ScanVerdict::Fenced("proof_stale")
    );
}
