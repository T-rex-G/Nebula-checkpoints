//! The asset store against a real PostgreSQL (16 and 17): its role, the
//! one-time flow state, the one-workspace binding of an installation, the
//! authority an owner selects and the epochs that fence it, provider events
//! applied once, and row security between workspaces. Every row is synthetic.

// Each test is one scenario, read top to bottom.
#![allow(clippy::too_many_lines)]

use std::time::Duration;

use nv_authority::asset::{
    Action, AssetDecision, AssetDenial, AssetRequest, ProofMethod, Purpose, Stage, TrustedIssuer,
    evaluate,
};
use nv_authority::connection::{ConnectionState, ProviderEvent, authority, effect, issuer_id};
use nv_authority::session::Instant;
use nv_authority_pg::assets::{
    AssetStore, Authorised, EventOutcome, FlowStart, Observation, Refused, RepositoryFacts,
};
use nv_authority_pg::{Limits, RoleProblem, StoreError};
use sqlx::{AssertSqlSafe, Connection};

mod common;

use common::{Account, Failure, Outcome, Scratch, account};

use common::ASSET_WRITES as WRITES;

const APP: u64 = 42;
const INSTALLATION: u64 = 7;
const CORRELATION: &str = "test:correlation";

async fn writer(scratch: &mut Scratch) -> Result<AssetStore, Failure> {
    let address = scratch.role(&WRITES).await?;
    let store = AssetStore::connect_lazy_in(&address, "public", Limits::DEFAULT)
        .map_err(|e| format!("{e:?}"))?;
    store.verify_role().await.map_err(|e| format!("{e:?}"))?;
    store
        .register_issuer(APP, "nebulavisory-dev")
        .await
        .map_err(|e| format!("{e:?}"))?;
    Ok(store)
}

fn repositories(ids: &[u64]) -> Vec<RepositoryFacts> {
    ids.iter()
        .map(|id| RepositoryFacts {
            provider_repository_id: *id,
            full_name: format!("octo-owner/repo-{id}"),
            default_branch: "main".to_owned(),
            private: true,
        })
        .collect()
}

fn seen(
    state: ConnectionState,
    reason: &'static str,
    permissions: &str,
    listed: Option<&[u64]>,
) -> Observation {
    Observation {
        installation_id: INSTALLATION,
        account_id: 900,
        account_login: "octo-owner".to_owned(),
        account_kind: "user",
        repository_selection: "selected",
        permissions: permissions.to_owned(),
        state,
        reason,
        provider_user: Some(900),
        repositories: listed.map(repositories),
        source: "connect",
    }
}

const READ_ONLY: &str = r#"{"contents": "read", "metadata": "read"}"#;

/// The connection's revision now, as a verification reads it before asking GitHub.
async fn revision(store: &AssetStore, who: &Account, connection: &str) -> Result<i64, Failure> {
    Ok(store
        .connection(&who.principal, &who.workspace, connection)
        .await
        .map_err(fail)?
        .map_err(fail)?
        .revision)
}

fn fail<E: std::fmt::Debug>(error: E) -> Failure {
    format!("{error:?}").into()
}

/// The asset.rs answer for the owner's static read of the asset, now.
fn decide(found: &Authorised, owner: &Account, now: i64) -> AssetDecision {
    let stored = authority(&found.grant);
    let issuer = issuer_id(APP);
    let trusted = [TrustedIssuer {
        method: ProofMethod::ProviderInstallation,
        issuer: &issuer,
    }];
    evaluate(
        Some(&stored),
        &AssetRequest {
            stage: Stage::Admission,
            workspace_id: &owner.workspace,
            principal_id: &owner.principal,
            role: "owner",
            asset_id: &found.grant.asset_id,
            target: &found.grant.canonical_target,
            purpose: Purpose::StaticAnalysis,
            action: Action::RunAnalysis,
            now: Instant::from_micros(now),
            current_epoch: found.current_epoch,
            trusted_issuers: &trusted,
            delegator: None,
        },
    )
}

async fn now_micros(scratch: &Scratch) -> Result<i64, Failure> {
    let mut owner = scratch.owner().await?;
    let now: i64 = sqlx::query_scalar("SELECT (extract(epoch FROM now()) * 1000000)::int8 + 1")
        .fetch_one(&mut owner)
        .await?;
    owner.close().await?;
    Ok(now)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_writer_role_is_held_to_its_profile() -> Outcome {
    let mut scratch = Scratch::new().await?;
    writer(&mut scratch).await?;
    let wider = scratch
        .role(&[&WRITES[..], &["GRANT DELETE ON nv_asset_grants TO "]].concat())
        .await?;
    let store = AssetStore::connect_lazy_in(&wider, "public", Limits::DEFAULT).map_err(fail)?;
    assert_eq!(
        store.verify_role().await,
        Err(StoreError::Role(vec![RoleProblem::MayWrite(
            "nv_asset_grants"
        )]))
    );
    let narrower = scratch
        .role(&[
            WRITES[0],
            WRITES[1],
            "GRANT SELECT ON nv_asset_proofs, nv_asset_webhook_deliveries, nv_asset_audit, nv_code_scan_findings TO ",
            WRITES[3],
        ])
        .await?;
    let store = AssetStore::connect_lazy_in(&narrower, "public", Limits::DEFAULT).map_err(fail)?;
    let Err(StoreError::Role(problems)) = store.verify_role().await else {
        return Err("a role that cannot record proofs is refused".into());
    };
    assert!(
        problems.contains(&RoleProblem::CannotWrite("nv_asset_proofs")),
        "{problems:?}"
    );
    // The authority's reader is not the asset store's writer, nor the reverse.
    let reader = scratch.reader().await?;
    let store = AssetStore::connect_lazy_in(&reader, "public", Limits::DEFAULT).map_err(fail)?;
    assert!(matches!(
        store.verify_role().await,
        Err(StoreError::Role(_))
    ));
    scratch.drop().await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_flow_state_is_used_once_by_the_session_that_started_it() -> Outcome {
    let mut scratch = Scratch::new().await?;
    let store = writer(&mut scratch).await?;
    let mut owner = scratch.owner().await?;
    let (alice, bob) = (account(&mut owner).await?, account(&mut owner).await?);
    owner.close().await?;
    let issuer = issuer_id(APP);
    let binding = "b".repeat(64);
    let start = |digest: &'static str| FlowStart {
        digest,
        flow: "install",
        issuer: &issuer,
        binding: &binding,
        installation_id: None,
        verifier: None,
    };
    let digest_a = "a1".repeat(32);
    let digest_a: &'static str = Box::leak(digest_a.into_boxed_str());
    store
        .start_flow(&alice.principal, &alice.workspace, &start(digest_a), 600)
        .await
        .map_err(fail)?
        .map_err(fail)?;

    let other_binding = "c".repeat(64);
    let consume = |who: &Account, binding: &str| {
        let (store, who, binding) = (store.clone(), who.clone(), binding.to_owned());
        async move {
            store
                .consume_flow(
                    &who.principal,
                    &who.workspace,
                    digest_a,
                    "install",
                    &binding,
                )
                .await
        }
    };
    assert_eq!(
        consume(&alice, &other_binding).await,
        Ok(Err(Refused::FlowInvalid)),
        "another session"
    );
    assert_eq!(
        consume(&bob, &binding).await,
        Ok(Err(Refused::FlowInvalid)),
        "another principal"
    );
    assert_eq!(
        store
            .consume_flow(
                &alice.principal,
                &alice.workspace,
                digest_a,
                "authorize",
                &binding
            )
            .await,
        Ok(Err(Refused::FlowInvalid)),
        "another flow"
    );
    // Two at once: exactly one of them consumes it.
    let (one, two) = tokio::join!(consume(&alice, &binding), consume(&alice, &binding));
    let winners = [one, two]
        .iter()
        .filter(|answer| matches!(answer, Ok(Ok(_))))
        .count();
    assert_eq!(winners, 1);
    assert_eq!(
        consume(&alice, &binding).await,
        Ok(Err(Refused::FlowInvalid)),
        "a replay"
    );

    // An authorize state gives its verifier back once, and clears it.
    let digest_b: &'static str = Box::leak("b2".repeat(32).into_boxed_str());
    let verifier = "v".repeat(43);
    store
        .start_flow(
            &alice.principal,
            &alice.workspace,
            &FlowStart {
                flow: "authorize",
                installation_id: Some(INSTALLATION),
                verifier: Some(&verifier),
                ..start(digest_b)
            },
            600,
        )
        .await
        .map_err(fail)?
        .map_err(fail)?;
    assert_eq!(
        store
            .consume_flow(
                &alice.principal,
                &alice.workspace,
                digest_b,
                "authorize",
                &binding
            )
            .await,
        Ok(Ok((Some(INSTALLATION), Some(verifier.clone()))))
    );
    // Expired: started with a one-second life.
    let digest_c: &'static str = Box::leak("c3".repeat(32).into_boxed_str());
    store
        .start_flow(&alice.principal, &alice.workspace, &start(digest_c), 1)
        .await
        .map_err(fail)?
        .map_err(fail)?;
    tokio::time::sleep(Duration::from_millis(1_500)).await;
    assert_eq!(
        consume_once(&store, &alice, digest_c, &binding).await,
        Ok(Err(Refused::FlowInvalid)),
        "an expired state"
    );
    // A principal that is not the workspace's owner starts nothing there.
    assert_eq!(
        store
            .start_flow(&bob.principal, &alice.workspace, &start(digest_c), 600)
            .await,
        Ok(Err(Refused::NotOwner))
    );
    let mut owner = scratch.owner().await?;
    let verifiers: i64 = sqlx::query_scalar("SELECT count(*) FROM nv_asset_connect_states WHERE consumed_at IS NOT NULL AND verifier IS NOT NULL")
        .fetch_one(&mut owner)
        .await?;
    owner.close().await?;
    assert_eq!(verifiers, 0, "a consumed state keeps no verifier");
    scratch.drop().await
}

async fn consume_once(
    store: &AssetStore,
    who: &Account,
    digest: &str,
    binding: &str,
) -> Result<Result<(Option<u64>, Option<String>), Refused>, StoreError> {
    store
        .consume_flow(&who.principal, &who.workspace, digest, "install", binding)
        .await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_installation_binds_one_workspace_and_its_epoch_fences_the_authority() -> Outcome {
    let mut scratch = Scratch::new().await?;
    let store = writer(&mut scratch).await?;
    let mut owner = scratch.owner().await?;
    let (alice, bob) = (account(&mut owner).await?, account(&mut owner).await?);
    owner.close().await?;
    let issuer = issuer_id(APP);
    let verified = || {
        seen(
            ConnectionState::Verified,
            "verified",
            READ_ONLY,
            Some(&[101, 102]),
        )
    };

    let connection = store
        .bind(
            &alice.principal,
            &alice.workspace,
            &issuer,
            verified(),
            CORRELATION,
        )
        .await
        .map_err(fail)?
        .map_err(fail)?;
    assert_eq!(
        store
            .bind(
                &bob.principal,
                &bob.workspace,
                &issuer,
                verified(),
                CORRELATION
            )
            .await,
        Ok(Err(Refused::ClaimedElsewhere)),
        "one installation, one workspace"
    );
    assert_eq!(
        store
            .bind(
                &bob.principal,
                &alice.workspace,
                &issuer,
                verified(),
                CORRELATION
            )
            .await,
        Ok(Err(Refused::NotOwner))
    );
    let overview = store
        .overview(&alice.principal, &alice.workspace)
        .await
        .map_err(fail)?
        .map_err(fail)?;
    assert_eq!(overview.connections.len(), 1);
    assert!(
        overview
            .connections
            .iter()
            .all(|one| one.state == "verified" && one.proof_fresh)
    );
    assert_eq!(
        overview
            .repositories
            .iter()
            .map(|one| one.full_name.as_str())
            .collect::<Vec<_>>(),
        ["octo-owner/repo-101", "octo-owner/repo-102"]
    );
    assert!(overview.repositories.iter().all(|one| !one.selected));
    let asset = overview
        .repositories
        .first()
        .map(|one| one.asset_id.clone())
        .ok_or("a repository")?;
    assert_eq!(
        store
            .overview(&bob.principal, &bob.workspace)
            .await
            .map_err(fail)?
            .map_err(fail)?
            .repositories
            .len(),
        0,
        "another tenant sees nothing"
    );
    assert_eq!(
        store
            .select(&bob.principal, &bob.workspace, &asset, CORRELATION)
            .await,
        Ok(Err(Refused::Unknown))
    );

    let authority_id = store
        .select(&alice.principal, &alice.workspace, &asset, CORRELATION)
        .await
        .map_err(fail)?
        .map_err(fail)?;
    assert_eq!(
        store
            .select(&alice.principal, &alice.workspace, &asset, CORRELATION)
            .await,
        Ok(Ok(authority_id.clone())),
        "selecting twice changes nothing"
    );
    let read = |s: AssetStore, who: Account, asset: String| async move {
        s.authority(
            Some((&who.principal, &who.workspace)),
            &who.workspace,
            &asset,
        )
        .await
        .map_err(fail)?
        .map_err(fail)?
        .ok_or_else(|| Failure::from("an authority"))
    };
    let first = read(store.clone(), alice.clone(), asset.clone()).await?;
    assert_eq!(first.grant.authority_id, authority_id);
    assert_eq!(
        decide(&first, &alice, now_micros(&scratch).await?),
        AssetDecision::Allow(Stage::Admission)
    );
    assert_eq!(
        decide(&first, &bob, now_micros(&scratch).await?),
        AssetDecision::Deny(AssetDenial::WorkspaceMismatch)
    );

    // The same facts again: a new proof re-issues the authority, epoch kept.
    store
        .record_verification(
            Some((&alice.principal, &alice.workspace)),
            &connection,
            revision(&store, &alice, &connection).await?,
            &issuer,
            verified(),
            CORRELATION,
        )
        .await
        .map_err(fail)?
        .map_err(fail)?;
    let again = read(store.clone(), alice.clone(), asset.clone()).await?;
    assert_eq!(again.current_epoch, first.current_epoch);
    assert!(again.grant.proof_verified_at.micros() >= first.grant.proof_verified_at.micros());
    assert!(again.grant.proof_verified_at.micros() <= again.grant.issued_at.micros());
    assert_eq!(
        decide(&again, &alice, now_micros(&scratch).await?),
        AssetDecision::Allow(Stage::Admission)
    );

    // Wider permissions: the connection fails, its epoch moves, the authority is fenced.
    let wider = seen(
        ConnectionState::Failed,
        "permissions_exceed",
        r#"{"contents": "write", "metadata": "read"}"#,
        None,
    );
    store
        .record_verification(
            None,
            &connection,
            revision(&store, &alice, &connection).await?,
            &issuer,
            wider,
            CORRELATION,
        )
        .await
        .map_err(fail)?
        .map_err(fail)?;
    let fenced = read(store.clone(), alice.clone(), asset.clone()).await?;
    assert_eq!(fenced.current_epoch, first.current_epoch + 1);
    assert_eq!(fenced.connection_state, ConnectionState::Failed);
    assert_eq!(
        decide(&fenced, &alice, now_micros(&scratch).await?),
        AssetDecision::Deny(AssetDenial::Fenced)
    );
    assert_eq!(
        store
            .select(
                &alice.principal,
                &alice.workspace,
                &overview.repositories.get(1).ok_or("two")?.asset_id,
                CORRELATION
            )
            .await,
        Ok(Err(Refused::NotVerified))
    );
    // Verified again, without 101: the epoch moves once more, 101's authority ends.
    store
        .record_verification(
            None,
            &connection,
            revision(&store, &alice, &connection).await?,
            &issuer,
            seen(
                ConnectionState::Verified,
                "verified",
                READ_ONLY,
                Some(&[102]),
            ),
            CORRELATION,
        )
        .await
        .map_err(fail)?
        .map_err(fail)?;
    let removed = read(store.clone(), alice.clone(), asset.clone()).await?;
    assert_eq!(removed.current_epoch, first.current_epoch + 2);
    assert!(!removed.listed && removed.grant.revoked);
    assert_eq!(
        decide(&removed, &alice, now_micros(&scratch).await?),
        AssetDecision::Deny(AssetDenial::Revoked)
    );
    assert_eq!(
        store
            .select(&alice.principal, &alice.workspace, &asset, CORRELATION)
            .await,
        Ok(Err(Refused::NotListed))
    );

    // Disconnected: revoked, and the installation is free for another workspace.
    store
        .disconnect(&alice.principal, &alice.workspace, &connection, CORRELATION)
        .await
        .map_err(fail)?
        .map_err(fail)?;
    assert_eq!(
        store
            .disconnect(&alice.principal, &alice.workspace, &connection, CORRELATION)
            .await,
        Ok(Err(Refused::Unknown))
    );
    store
        .bind(
            &bob.principal,
            &bob.workspace,
            &issuer,
            verified(),
            CORRELATION,
        )
        .await
        .map_err(fail)?
        .map_err(fail)?;
    let mut owner = scratch.owner().await?;
    let decisions: i64 =
        sqlx::query_scalar("SELECT count(*) FROM nv_asset_audit WHERE correlation_id = $1")
            .bind(CORRELATION)
            .fetch_one(&mut owner)
            .await?;
    owner.close().await?;
    assert!(decisions >= 7, "every decision is audited ({decisions})");
    scratch.drop().await
}

/// A verification asks GitHub outside any transaction. What it saw is recorded
/// only over the connection it read: after a fence, an event or a disconnect in
/// between it is refused, and a revoked connection is never verified again,
/// however the two interleave.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_stale_verification_never_restores_what_was_revoked_or_fenced() -> Outcome {
    let mut scratch = Scratch::new().await?;
    let store = writer(&mut scratch).await?;
    let mut owner = scratch.owner().await?;
    let alice = account(&mut owner).await?;
    owner.close().await?;
    let issuer = issuer_id(APP);
    let verified_for = |installation| {
        let mut observed = seen(
            ConnectionState::Verified,
            "verified",
            READ_ONLY,
            Some(&[101]),
        );
        observed.installation_id = installation;
        observed
    };
    let state = |connection: String| {
        let (store, alice) = (store.clone(), alice.clone());
        async move {
            let facts = store
                .connection(&alice.principal, &alice.workspace, &connection)
                .await
                .map_err(fail)?
                .map_err(fail)?;
            Ok::<_, Failure>(facts.state)
        }
    };
    let connection = store
        .bind(
            &alice.principal,
            &alice.workspace,
            &issuer,
            verified_for(INSTALLATION),
            CORRELATION,
        )
        .await
        .map_err(fail)?
        .map_err(fail)?;

    // Read, then fenced before the answer lands: refused, the fence stands.
    let read = revision(&store, &alice, &connection).await?;
    store
        .fence(None, &connection, "installation_unreachable", CORRELATION)
        .await
        .map_err(fail)?
        .map_err(fail)?;
    assert_eq!(
        store
            .record_verification(
                None,
                &connection,
                read,
                &issuer,
                verified_for(INSTALLATION),
                CORRELATION
            )
            .await,
        Ok(Err(Refused::Changed))
    );
    assert_eq!(state(connection.clone()).await?, ConnectionState::Stale);
    // Read again, nothing in between: recorded.
    let read = revision(&store, &alice, &connection).await?;
    store
        .record_verification(
            None,
            &connection,
            read,
            &issuer,
            verified_for(INSTALLATION),
            CORRELATION,
        )
        .await
        .map_err(fail)?
        .map_err(fail)?;
    assert_eq!(state(connection.clone()).await?, ConnectionState::Verified);
    // Read, then disconnected: the revoked connection stays revoked.
    let read = revision(&store, &alice, &connection).await?;
    store
        .disconnect(&alice.principal, &alice.workspace, &connection, CORRELATION)
        .await
        .map_err(fail)?
        .map_err(fail)?;
    assert_eq!(
        store
            .record_verification(
                None,
                &connection,
                read,
                &issuer,
                verified_for(INSTALLATION),
                CORRELATION
            )
            .await,
        Ok(Err(Refused::Unknown))
    );
    assert_eq!(state(connection.clone()).await?, ConnectionState::Revoked);

    // A verification and a disconnect at once, many times over: every
    // connection ends revoked, and no authority under it is live.
    for round in 0..12_u64 {
        let installation = 100 + round;
        let connection = store
            .bind(
                &alice.principal,
                &alice.workspace,
                &issuer,
                verified_for(installation),
                CORRELATION,
            )
            .await
            .map_err(fail)?
            .map_err(fail)?;
        let read = revision(&store, &alice, &connection).await?;
        let (verifying, ending) = tokio::join!(
            store.record_verification(
                None,
                &connection,
                read,
                &issuer,
                verified_for(installation),
                CORRELATION
            ),
            store.disconnect(&alice.principal, &alice.workspace, &connection, CORRELATION),
        );
        assert!(
            verifying.is_ok() && matches!(ending, Ok(Ok(()))),
            "round {round}"
        );
        assert_eq!(
            state(connection.clone()).await?,
            ConnectionState::Revoked,
            "round {round}"
        );
    }
    let mut owner = scratch.owner().await?;
    let live: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM nv_asset_grants g
           JOIN nv_asset_repositories r ON r.asset_id = g.asset_id
           JOIN nv_asset_connections n ON n.connection_id = r.connection_id
          WHERE g.state = 'verified' AND n.state = 'revoked'",
    )
    .fetch_one(&mut owner)
    .await?;
    owner.close().await?;
    assert_eq!(live, 0, "no live authority under a revoked connection");
    scratch.drop().await
}

/// Connecting an installation again is held to the account it was bound for:
/// another account fails the connection and changes nothing it stores.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_second_bind_is_held_to_the_account_it_was_bound_for() -> Outcome {
    let mut scratch = Scratch::new().await?;
    let store = writer(&mut scratch).await?;
    let mut owner = scratch.owner().await?;
    let alice = account(&mut owner).await?;
    owner.close().await?;
    let issuer = issuer_id(APP);
    let bound = |account| {
        let mut observed = seen(
            ConnectionState::Verified,
            "verified",
            READ_ONLY,
            Some(&[101]),
        );
        observed.account_id = account;
        observed
    };
    let state = || async {
        let overview = store
            .overview(&alice.principal, &alice.workspace)
            .await
            .map_err(fail)?
            .map_err(fail)?;
        let one = overview.connections.first().ok_or("a connection")?;
        Ok::<_, Failure>((one.state.clone(), one.reason.clone()))
    };
    for (account, expected) in [
        (900, ("verified", "verified")),
        (901, ("failed", "account_changed")),
        (900, ("verified", "verified")),
    ] {
        store
            .bind(
                &alice.principal,
                &alice.workspace,
                &issuer,
                bound(account),
                CORRELATION,
            )
            .await
            .map_err(fail)?
            .map_err(fail)?;
        assert_eq!(
            state().await?,
            (expected.0.to_owned(), expected.1.to_owned()),
            "bound as {account}"
        );
    }
    scratch.drop().await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn provider_events_apply_once_and_only_narrow() -> Outcome {
    let mut scratch = Scratch::new().await?;
    let store = writer(&mut scratch).await?;
    let mut owner = scratch.owner().await?;
    let alice = account(&mut owner).await?;
    owner.close().await?;
    let issuer = issuer_id(APP);
    let connection = store
        .bind(
            &alice.principal,
            &alice.workspace,
            &issuer,
            seen(
                ConnectionState::Verified,
                "verified",
                READ_ONLY,
                Some(&[101]),
            ),
            CORRELATION,
        )
        .await
        .map_err(fail)?
        .map_err(fail)?;
    let asset = store
        .overview(&alice.principal, &alice.workspace)
        .await
        .map_err(fail)?
        .map_err(fail)?
        .repositories
        .first()
        .map(|one| one.asset_id.clone())
        .ok_or("a repository")?;
    store
        .select(&alice.principal, &alice.workspace, &asset, CORRELATION)
        .await
        .map_err(fail)?
        .map_err(fail)?;
    let digest = "d".repeat(64);
    let apply = |delivery: &'static str, installation: u64, event: ProviderEvent| {
        let (store, issuer, digest) = (store.clone(), issuer.clone(), digest.clone());
        async move {
            store
                .apply_event(
                    delivery,
                    &issuer,
                    "installation",
                    "suspend",
                    Some(installation),
                    &digest,
                    effect(ConnectionState::Verified, &event),
                    CORRELATION,
                )
                .await
        }
    };
    let applied = apply(
        "delivery-1",
        INSTALLATION,
        ProviderEvent::InstallationSuspended,
    )
    .await
    .map_err(fail)?;
    assert!(
        matches!(applied, EventOutcome::Applied { ref connection_id, reverify: false, .. } if *connection_id == connection)
    );
    assert_eq!(
        apply(
            "delivery-1",
            INSTALLATION,
            ProviderEvent::InstallationSuspended
        )
        .await,
        Ok(EventOutcome::Duplicate)
    );
    assert_eq!(
        apply("delivery-2", 999, ProviderEvent::InstallationSuspended).await,
        Ok(EventOutcome::Unmatched)
    );
    let suspended = store
        .authority(None, &alice.workspace, &asset)
        .await
        .map_err(fail)?
        .map_err(fail)?
        .ok_or("an authority")?;
    assert_eq!(suspended.connection_state, ConnectionState::Stale);
    assert_eq!(
        decide(&suspended, &alice, now_micros(&scratch).await?),
        AssetDecision::Deny(AssetDenial::Fenced)
    );
    apply(
        "delivery-3",
        INSTALLATION,
        ProviderEvent::InstallationDeleted,
    )
    .await
    .map_err(fail)?;
    let deleted = store
        .authority(None, &alice.workspace, &asset)
        .await
        .map_err(fail)?
        .map_err(fail)?
        .ok_or("an authority")?;
    assert_eq!(deleted.connection_state, ConnectionState::Revoked);
    assert!(deleted.grant.revoked);
    scratch.drop().await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn row_security_keeps_workspaces_apart_behind_the_filters() -> Outcome {
    let mut scratch = Scratch::new().await?;
    let address = scratch.role(&WRITES).await?;
    let store = writer(&mut scratch).await?;
    let mut owner = scratch.owner().await?;
    let (alice, bob) = (account(&mut owner).await?, account(&mut owner).await?);
    owner.close().await?;
    store
        .bind(
            &alice.principal,
            &alice.workspace,
            &issuer_id(APP),
            seen(
                ConnectionState::Verified,
                "verified",
                READ_ONLY,
                Some(&[101]),
            ),
            CORRELATION,
        )
        .await
        .map_err(fail)?
        .map_err(fail)?;
    let mut writer_connection = sqlx::PgConnection::connect(&address).await?;
    let mut count = async |setting: Option<(&str, &str)>| -> Result<i64, Failure> {
        sqlx::raw_sql("BEGIN")
            .execute(&mut writer_connection)
            .await?;
        if let Some((name, value)) = setting {
            sqlx::query("SELECT set_config($1, $2, true)")
                .bind(name)
                .bind(value)
                .execute(&mut writer_connection)
                .await?;
        }
        let rows: i64 = sqlx::query_scalar(AssertSqlSafe("SELECT (SELECT count(*) FROM nv_asset_connections) + (SELECT count(*) FROM nv_asset_repositories)".to_owned()))
            .fetch_one(&mut writer_connection)
            .await?;
        sqlx::raw_sql("COMMIT")
            .execute(&mut writer_connection)
            .await?;
        Ok(rows)
    };
    assert_eq!(count(None).await?, 0, "no principal, no rows");
    assert_eq!(
        count(Some(("nv.request_principal", &bob.principal))).await?,
        0,
        "another tenant's principal"
    );
    assert_eq!(
        count(Some(("nv.request_principal", &alice.principal))).await?,
        2
    );
    assert_eq!(count(Some(("nv.asset_scope", "system"))).await?, 2);
    writer_connection.close().await?;
    scratch.drop().await
}
