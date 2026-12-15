use super::*;

const WORKSPACE: &str = "7a1c2a40-9a0b-4c2e-8f3d-0c5b6a7e8f91";
const PRINCIPAL: &str = "6f1c2a40-9a0b-4c2e-8f3d-0c5b6a7e8f90";
const DELEGATOR: &str = "8b1c2a40-9a0b-4c2e-8f3d-0c5b6a7e8f92";
const APPROVER: &str = "5e1c2a40-9a0b-4c2e-8f3d-0c5b6a7e8f96";
const ASSET: &str = "9c1c2a40-9a0b-4c2e-8f3d-0c5b6a7e8f93";
const AUTHORITY: &str = "ad1c2a40-9a0b-4c2e-8f3d-0c5b6a7e8f94";
const SOURCE: &str = "ae1c2a40-9a0b-4c2e-8f3d-0c5b6a7e8f97";
const TARGET: &str = "github:github.com/repositories/100";

type Change = fn(&mut AssetAuthority);
type ApprovalChange = fn(&mut Approval);
const TRUSTED: [TrustedIssuer<'static>; 2] = [
    TrustedIssuer {
        method: ProofMethod::ProviderInstallation,
        issuer: "github.com",
    },
    TrustedIssuer {
        method: ProofMethod::DnsTxt,
        issuer: "nebulavisory-dns-verifier",
    },
];

fn authority() -> AssetAuthority {
    AssetAuthority {
        version: ASSET_AUTHORITY_VERSION,
        authority_id: AUTHORITY.to_owned(),
        workspace_id: WORKSPACE.to_owned(),
        asset: AssetRef {
            asset_id: ASSET.to_owned(),
            kind: AssetKind::Repository,
            canonical_target: TARGET.to_owned(),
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
        target: TARGET,
        purpose: Purpose::StaticAnalysis,
        action: Action::RunAnalysis,
        now: Instant::from_micros(500),
        current_epoch: 2,
        trusted_issuers: &TRUSTED,
        delegator: None,
    }
}

/// The delegator's own authority, wider than the delegation it gives.
fn source() -> AssetAuthority {
    let mut source = authority();
    source.authority_id = SOURCE.to_owned();
    source.grantee.principal_id = DELEGATOR.to_owned();
    source.purposes = vec![Purpose::StaticAnalysis, Purpose::Inventory];
    source.actions.push(Action::ReadMetadata);
    source.issued_at = 50;
    source.expires_at = 2_000;
    source.epoch = 7;
    source
}

fn delegated() -> AssetAuthority {
    let mut delegated = authority();
    delegated.basis.kind = BasisKind::Delegation;
    delegated.basis.delegation = Some(Delegation {
        from_principal_id: DELEGATOR.to_owned(),
        expires_at: 800,
    });
    delegated
}

fn approval() -> Approval {
    Approval {
        authority_id: AUTHORITY.to_owned(),
        epoch: 2,
        approver_principal_id: APPROVER.to_owned(),
        approved_at: 450,
        reference: "approval-0001".to_owned(),
    }
}

fn active() -> (AssetAuthority, AssetRequest<'static>) {
    let mut active = authority();
    active.purposes.push(Purpose::ActiveAssessment);
    active.actions.push(Action::Probe);
    active.consent = Some(Consent {
        granted_by: "Synthetic Owner Ltd".to_owned(),
        reference: "consent-0001".to_owned(),
        expires_at: 900,
    });
    active.approval = Some(approval());
    let mut asked = request(Stage::PreAction);
    asked.purpose = Purpose::ActiveAssessment;
    asked.action = Action::Probe;
    (active, asked)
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
    let cases: [(Change, AssetDenial); 15] = [
        (|a| a.version = 1, AssetDenial::VersionUnsupported),
        (
            |a| a.workspace_id = "not-a-uuid".to_owned(),
            AssetDenial::MalformedFacts,
        ),
        (|a| a.expires_at = a.issued_at, AssetDenial::MalformedFacts),
        (
            |a| a.basis.proof.verified_at = a.issued_at + 1,
            AssetDenial::MalformedFacts,
        ),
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
    asked.workspace_id = DELEGATOR;
    assert_eq!(
        evaluate(Some(&authority()), &asked),
        AssetDecision::Deny(AssetDenial::WorkspaceMismatch)
    );
    let mut other = request(Stage::Admission);
    other.principal_id = DELEGATOR;
    assert_eq!(
        evaluate(Some(&authority()), &other),
        AssetDecision::Deny(AssetDenial::GranteeMismatch)
    );
}

#[test]
fn a_proof_method_must_be_able_to_establish_the_basis_over_the_asset() {
    let mismatched: [Change; 4] = [
        |a| a.basis.proof.method = ProofMethod::DnsTxt,
        |a| a.asset.kind = AssetKind::Domain,
        |a| {
            a.asset.kind = AssetKind::Domain;
            a.basis.proof.method = ProofMethod::DnsTxt;
        },
        |a| a.basis.proof.method = ProofMethod::CollectorEnrollment,
    ];
    for change in mismatched {
        let mut changed = authority();
        change(&mut changed);
        assert_eq!(
            evaluate(Some(&changed), &request(Stage::Admission)),
            AssetDecision::Deny(AssetDenial::ProofMethodMismatch),
            "{:?}",
            changed.basis
        );
    }
    let mut domain = authority();
    domain.asset.kind = AssetKind::Domain;
    domain.basis.kind = BasisKind::TechnicalControl;
    domain.basis.proof.method = ProofMethod::DnsTxt;
    domain.basis.proof.issuer = "nebulavisory-dns-verifier".to_owned();
    assert_eq!(
        evaluate(Some(&domain), &request(Stage::Admission)),
        AssetDecision::Allow(Stage::Admission),
        "a DNS record establishes control over a domain"
    );
}

#[test]
fn only_an_issuer_trusted_for_the_method_vouches_for_a_proof() {
    let mut other = authority();
    other.basis.proof.issuer = "gitlab.com".to_owned();
    assert_eq!(
        evaluate(Some(&other), &request(Stage::Admission)),
        AssetDecision::Deny(AssetDenial::IssuerNotTrusted)
    );
    let mut wrong_method = authority();
    wrong_method.basis.proof.issuer = "nebulavisory-dns-verifier".to_owned();
    assert_eq!(
        evaluate(Some(&wrong_method), &request(Stage::Admission)),
        AssetDecision::Deny(AssetDenial::IssuerNotTrusted),
        "an issuer trusted for one method vouches for no other"
    );
    let mut nobody = request(Stage::Admission);
    nobody.trusted_issuers = &[];
    assert_eq!(
        evaluate(Some(&authority()), &nobody),
        AssetDecision::Deny(AssetDenial::IssuerNotTrusted)
    );
}

#[test]
fn a_proof_stands_only_as_long_as_its_method_allows() {
    let mut long = authority();
    long.expires_at = i64::MAX;
    let limit = 10 + max_proof_age_micros(ProofMethod::ProviderInstallation);
    let mut at_limit = request(Stage::PrePublication);
    at_limit.now = Instant::from_micros(limit);
    assert_eq!(
        evaluate(Some(&long), &at_limit),
        AssetDecision::Allow(Stage::PrePublication)
    );
    let mut past = at_limit;
    past.now = Instant::from_micros(limit + 1);
    assert_eq!(
        evaluate(Some(&long), &past),
        AssetDecision::Deny(AssetDenial::ProofStale)
    );
}

#[test]
fn an_active_assessment_needs_consent_and_an_independent_approval() {
    let (mut active, asked) = active();
    assert_eq!(
        evaluate(Some(&active), &asked),
        AssetDecision::Allow(Stage::PreAction)
    );
    active.approval = None;
    assert_eq!(
        evaluate(Some(&active), &asked),
        AssetDecision::Deny(AssetDenial::ApprovalRequired)
    );
    active.consent = None;
    assert_eq!(
        evaluate(Some(&active), &asked),
        AssetDecision::Deny(AssetDenial::ConsentRequired)
    );
    let (consented, mut later) = self::active();
    later.now = Instant::from_micros(900);
    assert_eq!(
        evaluate(Some(&consented), &later),
        AssetDecision::Deny(AssetDenial::ConsentRequired),
        "consent ends when it says"
    );
}

#[test]
fn the_grantee_or_the_delegator_cannot_approve_its_own_use() {
    let (mut active, asked) = active();
    if let Some(approval) = active.approval.as_mut() {
        approval.approver_principal_id = PRINCIPAL.to_owned();
    }
    assert_eq!(
        evaluate(Some(&active), &asked),
        AssetDecision::Deny(AssetDenial::SelfApproval)
    );
    let (mut delegated_active, mut delegated_asked) = self::active();
    delegated_active.basis.kind = BasisKind::Delegation;
    delegated_active.basis.delegation = delegated().basis.delegation;
    if let Some(approval) = delegated_active.approval.as_mut() {
        approval.approver_principal_id = DELEGATOR.to_owned();
    }
    let mut wide = source();
    wide.purposes.push(Purpose::ActiveAssessment);
    wide.actions.push(Action::Probe);
    wide.consent.clone_from(&delegated_active.consent);
    wide.approval = Some(Approval {
        authority_id: SOURCE.to_owned(),
        epoch: 7,
        ..approval()
    });
    delegated_asked.delegator = Some(Delegator {
        authority: &wide,
        current_epoch: 7,
    });
    assert_eq!(
        evaluate(Some(&delegated_active), &delegated_asked),
        AssetDecision::Deny(AssetDenial::SelfApproval)
    );
    if let Some(approval) = delegated_active.approval.as_mut() {
        approval.approver_principal_id = APPROVER.to_owned();
    }
    assert_eq!(
        evaluate(Some(&delegated_active), &delegated_asked),
        AssetDecision::Allow(Stage::PreAction),
        "an independent approver admits the delegate"
    );
}

#[test]
fn an_approval_is_bound_to_this_authority_its_epoch_and_a_reference() {
    let unbound: [ApprovalChange; 7] = [
        |a| a.authority_id = SOURCE.to_owned(),
        |a| a.epoch = 1,
        |a| a.reference = String::new(),
        |a| a.reference = "approval 0001".to_owned(),
        |a| a.reference = "a".repeat(129),
        |a| a.approved_at = 99,
        |a| a.approved_at = 501,
    ];
    for change in unbound {
        let (mut active, asked) = active();
        if let Some(approval) = active.approval.as_mut() {
            change(approval);
        }
        assert_eq!(
            evaluate(Some(&active), &asked),
            AssetDecision::Deny(AssetDenial::ApprovalInvalid),
            "{:?}",
            active.approval
        );
    }
}

#[test]
fn a_delegation_holds_only_within_the_delegators_own_authority() {
    let wide = source();
    let mut asked = request(Stage::PreAction);
    asked.delegator = Some(Delegator {
        authority: &wide,
        current_epoch: 7,
    });
    assert_eq!(
        evaluate(Some(&delegated()), &asked),
        AssetDecision::Allow(Stage::PreAction)
    );
    assert_eq!(
        evaluate(Some(&delegated()), &request(Stage::PreAction)),
        AssetDecision::Deny(AssetDenial::DelegatorRefused),
        "no delegator facts, no delegation"
    );

    let exceeding: [Change; 4] = [
        |a| a.purposes.push(Purpose::Monitoring),
        |a| a.actions.push(Action::Probe),
        |a| a.issued_at = 40,
        |a| a.expires_at = 2_500,
    ];
    for change in exceeding {
        let mut wider = delegated();
        change(&mut wider);
        assert_eq!(
            evaluate(Some(&wider), &asked),
            AssetDecision::Deny(AssetDenial::DelegationExceedsDelegator),
            "{:?} {:?} {}..{}",
            wider.purposes,
            wider.actions,
            wider.issued_at,
            wider.expires_at
        );
    }
}

#[test]
fn a_delegators_own_refusal_refuses_the_delegation() {
    let refused: [Change; 7] = [
        |s| {
            s.revocation = Some(Revocation {
                requested_at: 400,
                progress: RevocationProgress::Requested,
            });
        },
        |s| s.state = AuthorityState::Expired,
        |s| s.epoch = 6,
        |s| s.purposes = vec![Purpose::Inventory],
        |s| s.grantee.principal_id = APPROVER.to_owned(),
        |s| s.basis.proof.verified_at = 11,
        |s| {
            s.basis.kind = BasisKind::Delegation;
            s.basis.delegation = Some(Delegation {
                from_principal_id: APPROVER.to_owned(),
                expires_at: 900,
            });
        },
    ];
    for change in refused {
        let mut changed = source();
        change(&mut changed);
        let mut asked = request(Stage::PrePublication);
        asked.delegator = Some(Delegator {
            authority: &changed,
            current_epoch: 7,
        });
        assert_eq!(
            evaluate(Some(&delegated()), &asked),
            AssetDecision::Deny(AssetDenial::DelegatorRefused),
            "{:?}",
            changed.grantee
        );
    }
}

#[test]
fn a_delegation_ends_at_its_own_end_and_never_after_the_authority() {
    let wide = source();
    let mut later = request(Stage::PrePublication);
    later.now = Instant::from_micros(800);
    later.delegator = Some(Delegator {
        authority: &wide,
        current_epoch: 7,
    });
    assert_eq!(
        evaluate(Some(&delegated()), &later),
        AssetDecision::Deny(AssetDenial::DelegationInvalid)
    );
    let mut overrun = delegated();
    if let Some(delegation) = overrun.basis.delegation.as_mut() {
        delegation.expires_at = 1_500;
    }
    let mut asked = later;
    asked.now = Instant::from_micros(500);
    assert_eq!(
        evaluate(Some(&overrun), &asked),
        AssetDecision::Deny(AssetDenial::DelegationInvalid)
    );
    let mut stray = authority();
    stray.basis.delegation = delegated().basis.delegation;
    assert_eq!(
        evaluate(Some(&stray), &request(Stage::PreAction)),
        AssetDecision::Deny(AssetDenial::DelegationInvalid)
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
fn a_moved_epoch_fences_the_authority_and_voids_its_approval() {
    let (active, mut asked) = active();
    asked.current_epoch = 3;
    assert_eq!(
        evaluate(Some(&active), &asked),
        AssetDecision::Deny(AssetDenial::Fenced)
    );
    let (mut moved, mut now_three) = self::active();
    moved.epoch = 3;
    now_three.current_epoch = 3;
    assert_eq!(
        evaluate(Some(&moved), &now_three),
        AssetDecision::Deny(AssetDenial::ApprovalInvalid),
        "an approval given at epoch 2 does not carry to epoch 3"
    );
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
