//! The asset store against a real PostgreSQL (16 and 17): its role, the
//! one-time flow state, the one-workspace binding of an installation, the
//! authority an owner selects and the epochs that fence it, provider events
//! applied once, and the harness's refusal of a service off this machine.
//! Every row is synthetic.

// Each test is one scenario, read top to bottom.
#![allow(clippy::too_many_lines)]

use std::time::Duration;

use nv_authority::asset::{
    Action, AssetDecision, AssetDenial, AssetRequest, ProofMethod, Purpose, Stage, TrustedIssuer,
    evaluate,
};
use nv_authority::connection::{ConnectionState, ProviderEvent, authority, effect, issuer_id};
use nv_authority::session::Instant;
use nv_authority_pg::activity::{Change, Cursor, Event, MAX_EVENTS, Page, TRIAGE, actor};
use nv_authority_pg::assets::{
    AssetStore, Authorised, EventOutcome, FlowStart, Observation, Refused, RepositoryFacts,
};
use nv_authority_pg::findings::Decide;
use nv_authority_pg::scans::{
    Admitted, Budget, Delivered, Evidence, Finding, Listing, Reserve, TraceStep, TreeFile, Verdict,
};
use nv_authority_pg::{Limits, RoleProblem, StoreError};
use sqlx::Connection;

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
    // Every grant but the one that lets it add to what is only added to.
    let narrower = scratch
        .role(&WRITES.map(|grant| {
            if grant.contains("nv_asset_proofs") {
                "GRANT SELECT ON nv_asset_proofs, nv_asset_webhook_deliveries, nv_asset_audit, nv_code_scan_findings TO "
            } else {
                grant
            }
        }))
        .await?;
    let store = AssetStore::connect_lazy_in(&narrower, "public", Limits::DEFAULT).map_err(fail)?;
    let Err(StoreError::Role(problems)) = store.verify_role().await else {
        return Err("a role that cannot record proofs is refused".into());
    };
    assert!(
        problems.contains(&RoleProblem::CannotWrite("nv_asset_proofs")),
        "{problems:?}"
    );
    assert!(
        !problems.contains(&RoleProblem::CannotWrite("nv_asset_grants")),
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

    let connection = bind_now(
        &store,
        &alice.principal,
        &alice.workspace,
        &issuer,
        verified(),
    )
    .await
    .map_err(fail)?
    .map_err(fail)?;
    assert_eq!(
        bind_now(&store, &bob.principal, &bob.workspace, &issuer, verified()).await,
        Ok(Err(Refused::ClaimedElsewhere)),
        "one installation, one workspace"
    );
    assert_eq!(
        bind_now(
            &store,
            &bob.principal,
            &alice.workspace,
            &issuer,
            verified()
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
    bind_now(&store, &bob.principal, &bob.workspace, &issuer, verified())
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
    let connection = bind_now(
        &store,
        &alice.principal,
        &alice.workspace,
        &issuer,
        verified_for(INSTALLATION),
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
        let connection = bind_now(
            &store,
            &alice.principal,
            &alice.workspace,
            &issuer,
            verified_for(installation),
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

/// The broker's own records hold a scan, whatever its worker does: the
/// admission is judged on the authority as it stands when the scan is
/// recorded; one key is one scan, however many ask at once, and never
/// another repository's; only blobs of the recorded tree are served, within
/// the budget it counts itself; and a publication is held to that tree, to
/// what was served and to the ruleset the claim declared.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn scans_are_held_to_their_tree_their_budget_and_their_key() -> Outcome {
    const COMMIT: &str = "1111111111111111111111111111111111111111";
    const RULESET: &str = "abababababababababababababababababababababababababababababababab";
    let (a_sha, b_sha) = ("a".repeat(40), "b".repeat(40));
    let mut scratch = Scratch::new().await?;
    let store = writer(&mut scratch).await?;
    let mut owner = scratch.owner().await?;
    let alice = account(&mut owner).await?;
    owner.close().await?;
    let issuer = issuer_id(APP);
    bind_now(
        &store,
        &alice.principal,
        &alice.workspace,
        &issuer,
        seen(
            ConnectionState::Verified,
            "verified",
            READ_ONLY,
            Some(&[101, 102]),
        ),
    )
    .await
    .map_err(fail)?
    .map_err(fail)?;
    let overview = store
        .overview(&alice.principal, &alice.workspace)
        .await
        .map_err(fail)?
        .map_err(fail)?;
    let assets: Vec<String> = overview
        .repositories
        .iter()
        .map(|one| one.asset_id.clone())
        .collect();
    let (alpha, beta) = (
        assets.first().ok_or("alpha")?.clone(),
        assets.get(1).ok_or("beta")?.clone(),
    );
    for asset in [&alpha, &beta] {
        store
            .select(&alice.principal, &alice.workspace, asset, CORRELATION)
            .await
            .map_err(fail)?
            .map_err(fail)?;
    }
    let found = store
        .authority(
            Some((&alice.principal, &alice.workspace)),
            &alice.workspace,
            &alpha,
        )
        .await
        .map_err(fail)?
        .map_err(fail)?
        .ok_or("an authority")?;
    let generous = Budget {
        files: 100,
        bytes: 1_000_000,
        seconds: 600,
        attempts: 3,
    };
    let enqueue = |asset: String, key: String, budget: Budget, allowed: bool| {
        let (store, alice, authority_id, epoch) = (
            store.clone(),
            alice.clone(),
            found.grant.authority_id.clone(),
            found.grant.epoch,
        );
        async move {
            let request = Admitted {
                asset_id: &asset,
                authority_id: &authority_id,
                authority_epoch: epoch,
                idempotency_key: &key,
                branch: "main",
                commit_sha: COMMIT,
                asked: std::time::Instant::now(),
                engine_version: "3.0.0",
                ruleset: "uranus-3.0.0",
                budget,
            };
            let judge = move |now: Option<&Authorised>| {
                if allowed && now.is_some() {
                    Ok(())
                } else {
                    Err("authority_changed")
                }
            };
            store
                .enqueue_scan(
                    &alice.principal,
                    &alice.workspace,
                    &request,
                    judge,
                    CORRELATION,
                )
                .await
        }
    };
    let go = |_: &nv_authority_pg::scans::Step| Verdict::Go;
    let listing = || Listing {
        files: vec![
            TreeFile {
                path: "a.js".to_owned(),
                kind: "blob".to_owned(),
                sha: Some("a".repeat(40)),
                size: Some(6),
            },
            TreeFile {
                path: "b.js".to_owned(),
                kind: "blob".to_owned(),
                sha: Some("b".repeat(40)),
                size: Some(6),
            },
            TreeFile {
                path: "link".to_owned(),
                kind: "symlink".to_owned(),
                sha: None,
                size: None,
            },
        ],
        truncated: false,
    };
    let state = |scan: String| {
        let (store, alice) = (store.clone(), alice.clone());
        async move {
            let (view, findings, coverage) = store
                .scan(&alice.principal, &alice.workspace, &scan)
                .await
                .map_err(fail)?
                .map_err(fail)?;
            Ok::<_, Failure>((view.state, view.reason, findings, coverage))
        }
    };
    // Each scenario on a scan of its own: queued, then claimed by a worker
    // that declares the ruleset.
    let fresh = |key: &'static str, budget: Budget| {
        let (store, alpha) = (store.clone(), alpha.clone());
        async move {
            let scan = enqueue(alpha, key.to_owned(), budget, true)
                .await
                .map_err(fail)?
                .map_err(fail)?;
            let lease = format!("lease-{key}-0123456789abcdef0123456789");
            let claimed = store
                .claim_scan("store-test", &lease, 60, RULESET, CORRELATION)
                .await
                .map_err(fail)?
                .ok_or("a claim")?;
            assert_eq!(claimed.scan_id, scan.scan_id);
            Ok::<_, Failure>((scan.scan_id, lease))
        }
    };

    // An authority that moved before the scan is recorded: refused, nothing queued.
    assert_eq!(
        enqueue(alpha.clone(), "moved-0001".to_owned(), generous, false).await,
        Ok(Err(Refused::AuthorityChanged))
    );
    // Two requests with one key at once: one scan. The key on another repository: refused.
    let (first, second) = tokio::join!(
        enqueue(alpha.clone(), "together-0001".to_owned(), generous, true),
        enqueue(alpha.clone(), "together-0001".to_owned(), generous, true),
    );
    let (first, second) = (
        first.map_err(fail)?.map_err(fail)?,
        second.map_err(fail)?.map_err(fail)?,
    );
    assert_eq!(first.scan_id, second.scan_id, "one key, one scan");
    assert_eq!(
        enqueue(beta.clone(), "together-0001".to_owned(), generous, true).await,
        Ok(Err(Refused::KeyReused))
    );
    let mut owner = scratch.owner().await?;
    let queued: i64 = sqlx::query_scalar("SELECT count(*) FROM nv_code_scans")
        .fetch_one(&mut owner)
        .await?;
    owner.close().await?;
    assert_eq!(queued, 1, "nothing else was recorded");
    let lease = "lease-together-0123456789abcdef0123456789";
    let claimed = store
        .claim_scan("store-test", lease, 60, RULESET, CORRELATION)
        .await
        .map_err(fail)?
        .ok_or("a claim")?;
    assert_eq!(claimed.scan_id, first.scan_id);

    // A blob before the tree is recorded is outside it: the scan ends.
    let (_, verdict, granted) = store
        .reserve_blob(&first.scan_id, lease, 60, &a_sha, 1024, go, CORRELATION)
        .await
        .map_err(fail)?
        .map_err(fail)?;
    assert_eq!(
        (verdict, granted),
        (
            Verdict::Stop(nv_authority_pg::scans::Ending::Failed, "outside_tree"),
            None
        )
    );
    assert_eq!(state(first.scan_id.clone()).await?.1, "outside_tree");

    // The tree is recorded once; a later listing changes nothing.
    let (scan, lease) = fresh(
        "tree-0001",
        Budget {
            files: 1,
            ..generous
        },
    )
    .await?;
    let (_, _, recorded) = store
        .record_tree(&scan, &lease, 60, Some(listing()), go, CORRELATION)
        .await
        .map_err(fail)?
        .map_err(fail)?;
    assert_eq!(recorded.ok_or("a listing")?.files.len(), 3);
    let other = Listing {
        files: vec![TreeFile {
            path: "evil.js".to_owned(),
            kind: "blob".to_owned(),
            sha: Some("c".repeat(40)),
            size: Some(1),
        }],
        truncated: true,
    };
    let (_, _, again) = store
        .record_tree(&scan, &lease, 60, Some(other), go, CORRELATION)
        .await
        .map_err(fail)?
        .map_err(fail)?;
    let again = again.ok_or("a listing")?;
    assert_eq!(
        (again.files.len(), again.truncated),
        (3, false),
        "the first record stands"
    );
    // A blob of the tree, once; a second file is past a one-file budget.
    let (_, verdict, granted) = store
        .reserve_blob(&scan, &lease, 60, &a_sha, 1024, go, CORRELATION)
        .await
        .map_err(fail)?
        .map_err(fail)?;
    assert_eq!((verdict, granted), (Verdict::Go, Some(Reserve::Granted)));
    let (_, verdict, _) = store
        .reserve_blob(&scan, &lease, 60, &b_sha, 1024, go, CORRELATION)
        .await
        .map_err(fail)?
        .map_err(fail)?;
    assert_eq!(
        verdict,
        Verdict::Stop(nv_authority_pg::scans::Ending::Failed, "budget_exceeded")
    );
    assert_eq!(state(scan.clone()).await?.1, "budget_exceeded");

    // Bytes too: the same file read twice counts its size twice.
    let (scan, lease) = fresh(
        "bytes-0001",
        Budget {
            bytes: 10,
            ..generous
        },
    )
    .await?;
    store
        .record_tree(&scan, &lease, 60, Some(listing()), go, CORRELATION)
        .await
        .map_err(fail)?
        .map_err(fail)?;
    let (_, verdict, _) = store
        .reserve_blob(&scan, &lease, 60, &a_sha, 1024, go, CORRELATION)
        .await
        .map_err(fail)?
        .map_err(fail)?;
    assert_eq!(verdict, Verdict::Go);
    let (_, verdict, _) = store
        .reserve_blob(&scan, &lease, 60, &a_sha, 1024, go, CORRELATION)
        .await
        .map_err(fail)?
        .map_err(fail)?;
    assert_eq!(
        verdict,
        Verdict::Stop(nv_authority_pg::scans::Ending::Failed, "budget_exceeded")
    );
    // A file larger than one read may be is neither served nor counted.
    let (scan, lease) = fresh("large-0001", generous).await?;
    store
        .record_tree(&scan, &lease, 60, Some(listing()), go, CORRELATION)
        .await
        .map_err(fail)?
        .map_err(fail)?;
    let (_, verdict, granted) = store
        .reserve_blob(&scan, &lease, 60, &a_sha, 5, go, CORRELATION)
        .await
        .map_err(fail)?
        .map_err(fail)?;
    assert_eq!((verdict, granted), (Verdict::Go, Some(Reserve::TooLarge)));
    // A blob not in the tree ends the scan.
    let (_, verdict, _) = store
        .reserve_blob(&scan, &lease, 60, &"c".repeat(40), 1024, go, CORRELATION)
        .await
        .map_err(fail)?
        .map_err(fail)?;
    assert_eq!(
        verdict,
        Verdict::Stop(nv_authority_pg::scans::Ending::Failed, "outside_tree")
    );

    // Publications the broker's records contradict. A read counts only once
    // the broker released it: a reservation is a charge, not a delivery.
    let finding = |path: &str, line: Option<i32>| Finding {
        finding_id: format!("f-{}", path.replace(['/', '.'], "-")),
        rule_id: "SEC-011".to_owned(),
        category: "injection".to_owned(),
        severity: "critical".to_owned(),
        verdict: "confirmed".to_owned(),
        title: "t".to_owned(),
        why: String::new(),
        fix: String::new(),
        path: Some(path.to_owned()),
        line,

        evidence: None,
        advisories: Vec::new(),
        advisory_binding: None,
    };
    // The worker's claim: files in its tree, eligible, read, unreadable, complete.
    let cover = |in_tree: u64, eligible: u64, read: u64, unreadable: u64, complete: bool| {
        serde_json::json!({
            "filesInTree": in_tree, "eligible": eligible, "read": read, "unreadable": unreadable, "skipped": {},
            "treeTruncated": false, "complete": complete, "limits": []
        })
    };
    // A finding whose evidence traces a flow through `steps`.
    let traced = |path: &str, line: i32, steps: &[(&str, i32)]| Finding {
        evidence: Some(Evidence {
            v: 1,
            kind: "traced".to_owned(),
            trace: steps
                .iter()
                .map(|(path, line)| TraceStep {
                    path: (*path).to_owned(),
                    line: *line,
                    role: "propagation".to_owned(),
                    note: "passed to a function".to_owned(),
                })
                .collect(),
            trace_truncated: false,
            reach: None,
            origin: Some("request query".to_owned()),
            blocker: None,
            check: None,
            standards: None,
            subject: None,
            secret: None,
            waived: None,
        }),
        ..finding(path, Some(line))
    };
    // A coverage that also counts the tree by class, under `ruleset`.
    let classed = |ruleset: &str, in_tree: u64, released: u64| {
        let mut claim = cover(3, 2, 1, 0, false);
        if let Some(fields) = claim.as_object_mut() {
            fields.insert(
                "policy".to_owned(),
                serde_json::json!({ "name": "uranus-selection", "ruleset": ruleset }),
            );
            fields.insert(
                "classes".to_owned(),
                serde_json::json!({ "application_source": { "inTree": in_tree, "released": released } }),
            );
            fields.insert(
                "ineligible".to_owned(),
                serde_json::json!({ "unsupported": 0 }),
            );
        }
        claim
    };
    // An honest class count beside ineligible counts the broker never saw.
    let ineligible = |counts: serde_json::Value| {
        let mut claim = classed(RULESET, 1, 1);
        if let Some(fields) = claim.as_object_mut() {
            fields.insert("ineligible".to_owned(), counts);
        }
        claim
    };
    // A coverage with a trace ledger: `traced` JavaScript files and `cut` ones.
    let analysed = |claim: serde_json::Value, traced: u64, cut: u64, limits: serde_json::Value| {
        let mut claim = claim;
        if let Some(fields) = claim.as_object_mut() {
            fields.insert("limits".to_owned(), limits);
            fields.insert(
                "analysis".to_owned(),
                serde_json::json!({
                    "traced": { "javascript": traced, "python": 0, "go": 0, "java": 0, "php": 0 },
                    "cut": cut, "truncated": 0, "failed": 0
                }),
            );
        }
        claim
    };
    // A blob reserved and answered as `delivered`.
    let take = |scan: String, lease: String, sha: String, delivered: Delivered| {
        let store = store.clone();
        async move {
            let (_, verdict, granted) = store
                .reserve_blob(&scan, &lease, 60, &sha, 1024, go, CORRELATION)
                .await
                .map_err(fail)?
                .map_err(fail)?;
            assert_eq!((verdict, granted), (Verdict::Go, Some(Reserve::Granted)));
            let (_, verdict, released) = store
                .release_blob(&scan, &lease, 60, &sha, delivered, go, CORRELATION)
                .await
                .map_err(fail)?
                .map_err(fail)?;
            assert_eq!(verdict, Verdict::Go);
            Ok::<bool, Failure>(released)
        }
    };
    let other_ruleset = "cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd";
    // (scan key, ruleset, how a.js was answered, the finding, the claim, the reason)
    for (key, ruleset, delivered, named, claim, why) in vec![
        (
            "outside-0001",
            RULESET,
            Some(Delivered::Text(6, 1)),
            finding("z.js", Some(1)),
            cover(3, 2, 1, 0, false),
            "finding_outside_tree",
        ),
        (
            "outside-0002",
            RULESET,
            Some(Delivered::Text(6, 1)),
            finding("z.js", None),
            cover(3, 2, 1, 0, false),
            "finding_outside_tree",
        ),
        (
            "unreleased-0001",
            RULESET,
            Some(Delivered::Text(6, 1)),
            finding("b.js", Some(3)),
            cover(3, 2, 1, 0, false),
            "finding_line_unreleased",
        ),
        (
            "overread-0001",
            RULESET,
            Some(Delivered::Text(6, 1)),
            finding("a.js", Some(1)),
            cover(3, 2, 2, 0, false),
            "coverage_exceeds_released",
        ),
        (
            "reserved-0001",
            RULESET,
            None,
            finding("a.js", None),
            cover(3, 2, 1, 0, false),
            "coverage_exceeds_released",
        ),
        (
            "binary-0001",
            RULESET,
            Some(Delivered::NotText),
            finding("a.js", None),
            cover(3, 2, 1, 0, false),
            "coverage_exceeds_released",
        ),
        (
            "failed-0001",
            RULESET,
            Some(Delivered::Unavailable),
            finding("a.js", None),
            cover(3, 2, 1, 0, false),
            "coverage_exceeds_released",
        ),
        (
            "resized-0001",
            RULESET,
            Some(Delivered::Text(5, 1)),
            finding("a.js", Some(1)),
            cover(3, 2, 1, 0, false),
            "finding_line_unreleased",
        ),
        (
            "tree-0002",
            RULESET,
            Some(Delivered::Text(6, 1)),
            finding("a.js", Some(1)),
            cover(2, 2, 1, 0, false),
            "coverage_tree_mismatch",
        ),
        (
            "counts-0001",
            RULESET,
            Some(Delivered::Text(6, 1)),
            finding("a.js", Some(1)),
            cover(3, 0, 1, 0, false),
            "coverage_counts_inconsistent",
        ),
        (
            "counts-0002",
            RULESET,
            Some(Delivered::Text(6, 1)),
            finding("a.js", Some(1)),
            cover(3, 3, 1, 0, false),
            "coverage_counts_inconsistent",
        ),
        (
            "overstated-0001",
            RULESET,
            Some(Delivered::Text(6, 1)),
            finding("a.js", Some(1)),
            cover(3, 2, 1, 0, true),
            "coverage_overstated",
        ),
        // A trace ledger that counts more files traced and cut than were read.
        (
            "analysis-0001",
            RULESET,
            Some(Delivered::Text(6, 1)),
            finding("a.js", Some(1)),
            analysed(
                cover(3, 2, 1, 0, false),
                1,
                1,
                serde_json::json!(["analysis_time_limit"]),
            ),
            "coverage_counts_inconsistent",
        ),
        (
            "ruleset-0001",
            other_ruleset,
            Some(Delivered::Text(6, 1)),
            finding("a.js", Some(1)),
            cover(3, 2, 1, 0, false),
            "ruleset_mismatch",
        ),
        // A line past the end of the text released: one the worker never had.
        (
            "beyond-0001",
            RULESET,
            Some(Delivered::Text(6, 2)),
            finding("a.js", Some(3)),
            cover(3, 2, 1, 0, false),
            "finding_line_beyond_file",
        ),
        // A trace through a file listed but never released, or past a released one's end.
        (
            "trace-0001",
            RULESET,
            Some(Delivered::Text(6, 2)),
            traced("a.js", 1, &[("a.js", 2), ("big.js", 1)]),
            cover(3, 2, 1, 0, false),
            "trace_outside_release",
        ),
        (
            "trace-0002",
            RULESET,
            Some(Delivered::Text(6, 2)),
            traced("a.js", 1, &[("a.js", 9)]),
            cover(3, 2, 1, 0, false),
            "trace_outside_release",
        ),
        // Classes counted under another ruleset, or more than the broker released.
        (
            "classes-0001",
            RULESET,
            Some(Delivered::Text(6, 1)),
            finding("a.js", Some(1)),
            classed(other_ruleset, 1, 1),
            "coverage_policy_mismatch",
        ),
        (
            "classes-0002",
            RULESET,
            Some(Delivered::Text(6, 1)),
            finding("a.js", Some(1)),
            classed(RULESET, 2, 2),
            "coverage_classes_exceed_broker",
        ),
        (
            "classes-0003",
            RULESET,
            Some(Delivered::Text(6, 1)),
            finding("a.js", Some(1)),
            ineligible(serde_json::json!({ "excluded": 9_999_999 })),
            "coverage_classes_exceed_broker",
        ),
        (
            "classes-0004",
            RULESET,
            Some(Delivered::Text(6, 1)),
            finding("a.js", Some(1)),
            ineligible(serde_json::json!({ "not_followed": 5 })),
            "coverage_classes_exceed_broker",
        ),
    ] {
        let (scan, lease) = fresh(key, generous).await?;
        store
            .record_tree(&scan, &lease, 60, Some(listing()), go, CORRELATION)
            .await
            .map_err(fail)?
            .map_err(fail)?;
        if let Some(delivered) = delivered {
            take(scan.clone(), lease.clone(), a_sha.clone(), delivered).await?;
        } else {
            store
                .reserve_blob(&scan, &lease, 60, &a_sha, 1024, go, CORRELATION)
                .await
                .map_err(fail)?
                .map_err(fail)?;
        }
        let verdict = store
            .publish_scan(&scan, &lease, ruleset, vec![named], claim, go, CORRELATION)
            .await
            .map_err(fail)?
            .map_err(fail)?;
        assert_eq!(
            verdict,
            Verdict::Stop(
                nv_authority_pg::scans::Ending::Failed,
                "publication_invalid"
            ),
            "{key}"
        );
        let (state, reason, findings, _) = state(scan.clone()).await?;
        assert_eq!(
            (state.as_str(), reason.as_str(), findings.len()),
            ("failed", "publication_invalid", 0),
            "{key}"
        );
        let mut owner = scratch.owner().await?;
        let recorded: String = sqlx::query_scalar(
            "SELECT reason FROM nv_asset_audit WHERE job_id = $1::uuid AND stage = 'scan' AND decision = 'deny' ORDER BY at DESC LIMIT 1",
        )
        .bind(&scan)
        .fetch_one(&mut owner)
        .await?;
        owner.close().await?;
        assert_eq!(recorded, why, "{key}: the reason recorded");
    }
    // One that holds lands, with the broker's own numbers beside the worker's:
    // a finding at a line of a released file, and one that names a path alone.
    let (scan, lease) = fresh("holds-0001", generous).await?;
    store
        .record_tree(&scan, &lease, 60, Some(listing()), go, CORRELATION)
        .await
        .map_err(fail)?
        .map_err(fail)?;
    assert!(
        take(
            scan.clone(),
            lease.clone(),
            a_sha.clone(),
            Delivered::Text(6, 1)
        )
        .await?
    );
    let verdict = store
        .publish_scan(
            &scan,
            &lease,
            RULESET,
            vec![finding("a.js", Some(1)), finding("link", None)],
            cover(3, 2, 1, 0, false),
            go,
            CORRELATION,
        )
        .await
        .map_err(fail)?
        .map_err(fail)?;
    assert_eq!(verdict, Verdict::Go);
    let (ended, _, findings, kept) = state(scan).await?;
    assert_eq!((ended.as_str(), findings.len()), ("succeeded", 2));
    let broker = kept
        .as_ref()
        .and_then(|value| value.get("broker"))
        .cloned()
        .ok_or("the broker's numbers")?;
    assert_eq!(
        broker,
        serde_json::json!({
            "filesListed": 2, "entriesNotFollowed": 1, "filesReserved": 1, "filesReleased": 1, "filesWithheld": 0,
            "filesNotText": 0, "filesUnavailable": 0, "filesUnanswered": 0, "bytesReserved": 6, "bytesReleased": 6,
            "findingsWithoutReleasedText": 1, "treeTruncated": false, "rulesetDigest": RULESET
        })
    );

    // Two paths with the same content: one blob released, two files honestly read.
    let blob = |path: &str, sha: &str| TreeFile {
        path: path.to_owned(),
        kind: "blob".to_owned(),
        sha: Some(sha.to_owned()),
        size: Some(6),
    };
    let (scan, lease) = fresh("twins-0001", generous).await?;
    let twins = Listing {
        files: vec![blob("a/__init__.py", &a_sha), blob("b/__init__.py", &a_sha)],
        truncated: false,
    };
    store
        .record_tree(&scan, &lease, 60, Some(twins), go, CORRELATION)
        .await
        .map_err(fail)?
        .map_err(fail)?;
    assert!(
        take(
            scan.clone(),
            lease.clone(),
            a_sha.clone(),
            Delivered::Text(6, 2)
        )
        .await?
    );
    let verdict = store
        .publish_scan(
            &scan,
            &lease,
            RULESET,
            vec![finding("b/__init__.py", Some(2))],
            cover(2, 2, 2, 0, true),
            go,
            CORRELATION,
        )
        .await
        .map_err(fail)?
        .map_err(fail)?;
    assert_eq!(verdict, Verdict::Go, "identical files are each read");
    // Every file read, but a trace the engine stopped at its deadline: the
    // ledger holds, and complete does not.
    for (key, complete, expected) in [
        ("twins-0002", false, Verdict::Go),
        (
            "twins-0003",
            true,
            Verdict::Stop(
                nv_authority_pg::scans::Ending::Failed,
                "publication_invalid",
            ),
        ),
    ] {
        let (scan, lease) = fresh(key, generous).await?;
        let twins = Listing {
            files: vec![blob("a/__init__.py", &a_sha), blob("b/__init__.py", &a_sha)],
            truncated: false,
        };
        store
            .record_tree(&scan, &lease, 60, Some(twins), go, CORRELATION)
            .await
            .map_err(fail)?
            .map_err(fail)?;
        assert!(
            take(
                scan.clone(),
                lease.clone(),
                a_sha.clone(),
                Delivered::Text(6, 2)
            )
            .await?
        );
        let claim = analysed(
            cover(2, 2, 2, 0, complete),
            1,
            1,
            serde_json::json!(["analysis_time_limit"]),
        );
        let verdict = store
            .publish_scan(
                &scan,
                &lease,
                RULESET,
                vec![finding("b/__init__.py", Some(2))],
                claim,
                go,
                CORRELATION,
            )
            .await
            .map_err(fail)?
            .map_err(fail)?;
        assert_eq!(verdict, expected, "{key}");
        if complete {
            let mut owner = scratch.owner().await?;
            let recorded: String = sqlx::query_scalar(
                "SELECT reason FROM nv_asset_audit WHERE job_id = $1::uuid AND stage = 'scan' AND decision = 'deny' ORDER BY at DESC LIMIT 1",
            )
            .bind(&scan)
            .fetch_one(&mut owner)
            .await?;
            owner.close().await?;
            assert_eq!(
                recorded, "coverage_overstated",
                "{key}: a cut trace is not complete"
            );
        } else {
            let (_, _, _, kept) = state(scan).await?;
            assert_eq!(
                kept.as_ref()
                    .and_then(|value| value.pointer("/analysis/traced/javascript")),
                Some(&serde_json::json!(1)),
                "{key}: the ledger is kept as written"
            );
        }
    }

    // Evidence that holds is kept with its finding and read back as written:
    // a trace through released text, and classes within the broker's counts.
    let (scan, lease) = fresh("evidence-0001", generous).await?;
    store
        .record_tree(&scan, &lease, 60, Some(listing()), go, CORRELATION)
        .await
        .map_err(fail)?
        .map_err(fail)?;
    assert!(
        take(
            scan.clone(),
            lease.clone(),
            a_sha.clone(),
            Delivered::Text(6, 2)
        )
        .await?
    );
    let kept_finding = traced("a.js", 2, &[("a.js", 1), ("a.js", 2)]);
    let verdict = store
        .publish_scan(
            &scan,
            &lease,
            RULESET,
            vec![kept_finding.clone()],
            classed(RULESET, 1, 1),
            go,
            CORRELATION,
        )
        .await
        .map_err(fail)?
        .map_err(fail)?;
    assert_eq!(
        verdict,
        Verdict::Go,
        "a trace through released text is published"
    );
    let (_, _, read, coverage) = state(scan.clone()).await?;
    // A finding that claims no advisory is published bound `not_applicable` (047, ADR-114 §5).
    let kept_finding = Finding {
        advisory_binding: Some("not_applicable".to_owned()),
        ..kept_finding
    };
    assert_eq!(
        read,
        vec![kept_finding],
        "the evidence is read back as it was written"
    );
    assert_eq!(
        coverage
            .as_ref()
            .and_then(|value| value.get("classes"))
            .cloned(),
        Some(serde_json::json!({ "application_source": { "inTree": 1, "released": 1 } }))
    );

    // Complete is refused while a file is withheld (too large by its listing or
    // by GitHub's answer), answered as other than text or never answered, or
    // when nothing was released of a tree that had files.
    let mixed = || Listing {
        files: vec![blob("a.js", &a_sha), blob("big.js", &b_sha)],
        truncated: false,
    };
    for (key, b_answer) in [
        ("withheld-0001", Some(None)),
        ("withheld-0002", Some(Some(Delivered::TooLarge))),
        ("withheld-0003", Some(Some(Delivered::NotText))),
        ("withheld-0004", Some(Some(Delivered::Unavailable))),
        ("unanswered-0001", None),
    ] {
        let (scan, lease) = fresh(key, generous).await?;
        store
            .record_tree(&scan, &lease, 60, Some(mixed()), go, CORRELATION)
            .await
            .map_err(fail)?
            .map_err(fail)?;
        match b_answer {
            Some(None) => {
                let (_, _, held) = store
                    .reserve_blob(&scan, &lease, 60, &b_sha, 5, go, CORRELATION)
                    .await
                    .map_err(fail)?
                    .map_err(fail)?;
                assert_eq!(held, Some(Reserve::TooLarge), "{key}");
            }
            Some(Some(delivered)) => {
                assert!(
                    !take(scan.clone(), lease.clone(), b_sha.clone(), delivered).await?,
                    "{key}"
                );
            }
            None => {
                store
                    .reserve_blob(&scan, &lease, 60, &b_sha, 1024, go, CORRELATION)
                    .await
                    .map_err(fail)?
                    .map_err(fail)?;
            }
        }
        assert!(
            take(
                scan.clone(),
                lease.clone(),
                a_sha.clone(),
                Delivered::Text(6, 1)
            )
            .await?
        );
        let verdict = store
            .publish_scan(
                &scan,
                &lease,
                RULESET,
                vec![finding("a.js", Some(1))],
                // A claim whose own numbers agree (one eligible, one read):
                // only the broker's record of big.js refuses it.
                cover(2, 1, 1, 0, true),
                go,
                CORRELATION,
            )
            .await
            .map_err(fail)?
            .map_err(fail)?;
        assert_eq!(
            verdict,
            Verdict::Stop(
                nv_authority_pg::scans::Ending::Failed,
                "publication_invalid"
            ),
            "{key}: complete over a file not released"
        );
    }
    let (scan, lease) = fresh("nothing-0001", generous).await?;
    store
        .record_tree(&scan, &lease, 60, Some(mixed()), go, CORRELATION)
        .await
        .map_err(fail)?
        .map_err(fail)?;
    let verdict = store
        .publish_scan(
            &scan,
            &lease,
            RULESET,
            Vec::new(),
            cover(2, 0, 0, 0, true),
            go,
            CORRELATION,
        )
        .await
        .map_err(fail)?
        .map_err(fail)?;
    assert_eq!(
        verdict,
        Verdict::Stop(
            nv_authority_pg::scans::Ending::Failed,
            "publication_invalid"
        ),
        "complete over files none of which was released"
    );

    // Findings across scans (042). Two scans of alpha in turn: the second
    // keeps one finding, finds a new one, and no longer holds the first,
    // over coverage it says is incomplete.
    let named = |id: &str, line: i32| Finding {
        finding_id: id.to_owned(),
        ..finding("a.js", Some(line))
    };
    for (key, found) in [
        (
            "trend-0001",
            vec![named("trend-gone", 1), named("trend-kept", 2)],
        ),
        (
            "trend-0002",
            vec![named("trend-kept", 2), named("trend-new", 1)],
        ),
    ] {
        let (scan, lease) = fresh(key, generous).await?;
        store
            .record_tree(&scan, &lease, 60, Some(listing()), go, CORRELATION)
            .await
            .map_err(fail)?
            .map_err(fail)?;
        assert!(
            take(
                scan.clone(),
                lease.clone(),
                a_sha.clone(),
                Delivered::Text(6, 2)
            )
            .await?
        );
        let verdict = store
            .publish_scan(
                &scan,
                &lease,
                RULESET,
                found,
                cover(3, 2, 1, 0, false),
                go,
                CORRELATION,
            )
            .await
            .map_err(fail)?
            .map_err(fail)?;
        assert_eq!(verdict, Verdict::Go, "{key}");
    }
    let standing = store
        .findings(&alice.principal, &alice.workspace, Some(&alpha))
        .await
        .map_err(fail)?
        .map_err(fail)?;
    let trend = |id: &str| {
        standing
            .tracked
            .iter()
            .find(|one| one.finding.finding_id == id)
            .map(|one| (one.trend.clone(), one.occurrences))
    };
    assert_eq!(trend("trend-kept"), Some(("persisting".to_owned(), 2)));
    assert_eq!(
        trend("trend-new"),
        Some(("first_reported".to_owned(), 1)),
        "the scan before did not read everything, so new is not known"
    );
    assert_eq!(trend("trend-gone"), None, "not found now");
    let gone: Vec<(&str, &str, Option<&str>)> = standing
        .resolved
        .iter()
        .filter(|one| one.finding_id.starts_with("trend-"))
        .map(|one| {
            (
                one.finding_id.as_str(),
                one.state.as_str(),
                one.not_found_at.as_deref(),
            )
        })
        .collect();
    assert_eq!(
        gone,
        vec![("trend-gone", "not_seen", None)],
        "not seen, over incomplete coverage: not fixed"
    );
    assert_eq!(standing.assets_scanned, 1);
    let everywhere = store
        .findings(&alice.principal, &alice.workspace, None)
        .await
        .map_err(fail)?
        .map_err(fail)?;
    assert_eq!(
        everywhere.tracked.len(),
        standing.tracked.len(),
        "beta has no succeeded scan"
    );

    // Decisions: the owner's, about a finding the asset's scans found.
    let mut owner = scratch.owner().await?;
    let day = |days: i32| {
        sqlx::query_scalar::<_, String>(
            "SELECT to_char((clock_timestamp() AT TIME ZONE 'UTC')::date + $1, 'YYYY-MM-DD')",
        )
        .bind(days)
    };
    let (soon, today, far) = (
        day(30).fetch_one(&mut owner).await?,
        day(0).fetch_one(&mut owner).await?,
        day(400).fetch_one(&mut owner).await?,
    );
    let stranger = account(&mut owner).await?;
    owner.close().await?;
    let decide = |finding: &'static str,
                  disposition: &'static str,
                  expires: Option<String>,
                  key: &'static str| {
        let (store, alice, alpha) = (store.clone(), alice.clone(), alpha.clone());
        async move {
            store
                .decide_finding(
                    &alice.principal,
                    &alice.workspace,
                    Decide {
                        asset_id: &alpha,
                        finding_id: finding,
                        disposition,
                        reason: "Reviewed: behind the admin gateway.",
                        expires_at: expires.as_deref(),
                        idempotency_key: key,
                    },
                    CORRELATION,
                )
                .await
                .map_err(fail)
        }
    };
    let accepted = decide(
        "trend-kept",
        "accepted_risk",
        Some(soon.clone()),
        "decide-0001",
    )
    .await?
    .map_err(fail)?;
    assert!(accepted.by_you && accepted.disposition == "accepted_risk");
    assert!(
        accepted
            .expires_at
            .as_deref()
            .is_some_and(|at| at > soon.as_str()),
        "it lapses when the day ends"
    );
    let again = decide(
        "trend-kept",
        "accepted_risk",
        Some(soon.clone()),
        "decide-0001",
    )
    .await?
    .map_err(fail)?;
    assert_eq!(
        again.decision_id, accepted.decision_id,
        "the same key is the same decision"
    );
    assert_eq!(
        decide("trend-new", "false_positive", None, "decide-0001").await?,
        Err(Refused::KeyReused)
    );
    // A key that came back unanswered and is sent again with another
    // decision is not the first decision: it is refused, not replayed.
    assert_eq!(
        decide("trend-kept", "false_positive", None, "decide-0001").await?,
        Err(Refused::KeyReused),
        "the same key with another disposition is refused"
    );
    assert_eq!(
        decide("trend-kept", "open", None, "decide-0001").await?,
        Err(Refused::KeyReused),
        "nor is a reopening the accepted risk it replays"
    );
    assert_eq!(
        decide("never-found", "false_positive", None, "decide-0002").await?,
        Err(Refused::Unknown)
    );
    for (expires, key) in [(today, "decide-0003"), (far, "decide-0004")] {
        assert_eq!(
            decide("trend-kept", "accepted_risk", Some(expires), key).await?,
            Err(Refused::OutOfRange)
        );
    }
    decide("trend-new", "false_positive", None, "decide-0005")
        .await?
        .map_err(fail)?;
    decide("trend-new", "open", None, "decide-0006")
        .await?
        .map_err(fail)?;
    let history = store
        .decisions(&alice.principal, &alice.workspace, &alpha, "trend-new")
        .await
        .map_err(fail)?
        .map_err(fail)?;
    let said: Vec<&str> = history.iter().map(|one| one.disposition.as_str()).collect();
    assert_eq!(said, vec!["open", "false_positive"], "newest first");
    let standing = store
        .findings(&alice.principal, &alice.workspace, Some(&alpha))
        .await
        .map_err(fail)?
        .map_err(fail)?;
    let state = |id: &str| {
        standing
            .tracked
            .iter()
            .find(|one| one.finding.finding_id == id)
            .and_then(|one| one.disposition.as_ref())
            .map(|now| (now.state.clone(), now.lapsed))
    };
    assert_eq!(
        state("trend-kept"),
        Some(("accepted_risk".to_owned(), false))
    );
    assert_eq!(
        state("trend-new"),
        Some(("open".to_owned(), false)),
        "the latest decision stands"
    );
    // Another account, naming this workspace, decides and reads nothing.
    let foreign = store
        .decide_finding(
            &stranger.principal,
            &alice.workspace,
            Decide {
                asset_id: &alpha,
                finding_id: "trend-new",
                disposition: "false_positive",
                reason: "x",
                expires_at: None,
                idempotency_key: "decide-0007",
            },
            CORRELATION,
        )
        .await
        .map_err(fail)?;
    assert_eq!(foreign, Err(Refused::NotOwner));
    assert_eq!(
        store
            .findings(&stranger.principal, &alice.workspace, None)
            .await
            .map_err(fail)?
            .err(),
        Some(Refused::NotOwner)
    );

    // Activity: the decisions just recorded read back newest first, as the
    // owner's own, naming the repository; the worker's steps are the
    // service's; another account reads nothing of this workspace.
    let activity = store
        .activity(&alice.principal, &alice.workspace)
        .await
        .map_err(fail)?
        .map_err(|refusal| format!("{refusal:?}"))?;
    assert!(!activity.truncated, "a few events are not truncated");
    let triage: Vec<_> = activity
        .events
        .iter()
        .filter(|event| event.stage == TRIAGE)
        .collect();
    assert!(!triage.is_empty(), "the decisions appear as activity");
    assert!(
        triage.iter().all(|event| event.actor == actor::YOU
            && event.decision == "record"
            && event.full_name.is_some()),
        "each decision is the reader's own, recorded, and names its repository: {triage:?}"
    );
    assert_eq!(
        triage
            .iter()
            .map(|event| (event.reason.as_str(), event.finding_id.as_deref()))
            .collect::<Vec<_>>(),
        [
            ("open", Some("trend-new")),
            ("false_positive", Some("trend-new")),
            ("accepted_risk", Some("trend-kept")),
        ],
        "each decision names the finding it concerns, newest first (045)"
    );
    assert!(
        activity
            .events
            .iter()
            .all(|event| (event.stage == TRIAGE) == event.finding_id.is_some()),
        "only a triage decision names a finding"
    );
    assert!(
        activity
            .events
            .iter()
            .any(|event| event.actor == actor::SERVICE),
        "the scan's own steps are the service's"
    );
    assert!(
        activity
            .events
            .iter()
            .all(|event| event.asset_id.is_some() || event.full_name.is_none()),
        "no repository is named for an event without an asset"
    );
    assert!(
        activity
            .events
            .iter()
            .zip(activity.events.iter().skip(1))
            .all(|(newer, older)| newer.at >= older.at),
        "newest first"
    );
    assert_eq!(
        store
            .activity(&stranger.principal, &alice.workspace)
            .await
            .map_err(fail)?
            .err(),
        Some(Refused::NotOwner)
    );

    // What each result changed is kept as it is published, in the plane's
    // count and never the worker's, and says whether the two can be compared.
    let (unchecked, unanswered) = (
        "dependency_advisories_not_checked",
        "dependency_advisories_incomplete",
    );
    for (key, found, limit) in [
        ("change-0001", ["trend-kept", "change-a"], unchecked),
        ("change-0002", ["trend-kept", "change-b"], unchecked),
        ("change-0003", ["trend-kept", "change-b"], unanswered),
        ("change-0004", ["trend-kept", "change-c"], unchecked),
        // Another source than the advisories' is held to the same.
        (
            "change-0005",
            ["trend-kept", "change-d"],
            "dependency_licences_not_checked",
        ),
        (
            "change-0006",
            ["trend-kept", "change-e"],
            "dependency_licences_not_checked",
        ),
        (
            "change-0007",
            ["trend-kept", "change-f"],
            "dependency_registry_incomplete",
        ),
        ("change-0008", ["trend-kept", "change-g"], unchecked),
        ("change-0009", ["trend-kept", "change-h"], unchecked),
        ("change-0010", ["trend-kept", "change-i"], unchecked),
        ("change-0011", ["trend-kept", "change-j"], unchecked),
    ] {
        let (scan, lease) = fresh(key, generous).await?;
        // The one before as an earlier release left it: it never said what it had asked of licences and registries.
        if key == "change-0009" {
            let mut owner = scratch.owner().await?;
            sqlx::query("UPDATE nv_code_scans SET coverage = coverage - 'change' WHERE idempotency_key = 'change-0008'")
                .execute(&mut owner)
                .await?;
            owner.close().await?;
        }
        let alone = Listing {
            files: vec![blob("a.js", &a_sha)],
            truncated: false,
        };
        store
            .record_tree(&scan, &lease, 60, Some(alone), go, CORRELATION)
            .await
            .map_err(fail)?
            .map_err(fail)?;
        assert!(
            take(
                scan.clone(),
                lease.clone(),
                a_sha.clone(),
                Delivered::Text(6, 2)
            )
            .await?
        );
        let mut claim = serde_json::json!({
            "filesInTree": 1, "eligible": 1, "read": 1, "unreadable": 0, "skipped": {}, "treeTruncated": false, "complete": true,
            "limits": [limit], "waived": "listed", "change": { "findings": 99, "added": 99 }
        });
        // One as a release of before NX-9 made it: silent of what the repository waives.
        if key == "change-0010" {
            let fields = claim.as_object_mut().ok_or("a coverage")?;
            fields.remove("waived");
        }
        let verdict = store
            .publish_scan(
                &scan,
                &lease,
                RULESET,
                found.map(|id| named(id, 1)).to_vec(),
                claim,
                go,
                CORRELATION,
            )
            .await
            .map_err(fail)?
            .map_err(fail)?;
        assert_eq!(verdict, Verdict::Go, "{key}");
    }
    let changes: Vec<(Option<String>, Change)> = store
        .activity(&alice.principal, &alice.workspace)
        .await
        .map_err(fail)?
        .map_err(fail)?
        .events
        .into_iter()
        .filter(|event| event.reason == "published" && event.decision == "allow")
        .filter_map(|event| event.change.map(|change| (event.commit, change)))
        .collect();
    let of = |findings, complete, added, gone, alike| Change {
        findings,
        complete,
        since: Some(COMMIT.to_owned()),
        added,
        gone,
        alike,
    };
    assert_eq!(
        changes
            .iter()
            .take(11)
            .map(|(_, change)| change.clone())
            .collect::<Vec<_>>(),
        [
            of(2, true, 1, 1, false), // The one before was silent of what the repository waives.
            of(2, true, 1, 1, false), // This one is.
            of(2, true, 1, 1, false), // The one before does not say what it asked.
            of(2, true, 1, 1, false), // Registries left a question unanswered.
            of(2, true, 1, 1, true),  // Neither asked for licences.
            of(2, true, 1, 1, false), // This one did not, and the one before did.
            of(2, true, 1, 1, false), // The one before left lookups unanswered.
            of(2, true, 0, 0, false), // This one did.
            of(2, true, 1, 1, true),
            of(2, true, 1, 1, false), // The one before did not read everything.
            of(2, false, 1, 1, false),
        ]
    );
    let (commit, first) = changes.last().ok_or("the first result")?;
    assert_eq!(
        (
            commit.as_deref(),
            first.since.as_deref(),
            first.added,
            first.gone,
            first.alike
        ),
        (Some(COMMIT), None, 0, 0, false),
        "the first has nothing before it"
    );
    // Two that are both silent of what the repository waives were held alike by the release that made them. They are told as
    // what they are, with the same numbers, and as alike to none.
    let mut owner = scratch.owner().await?;
    sqlx::query("UPDATE nv_code_scans SET coverage = coverage - 'waived'")
        .execute(&mut owner)
        .await?;
    owner.close().await?;
    let silent = store
        .activity(&alice.principal, &alice.workspace)
        .await
        .map_err(fail)?
        .map_err(fail)?;
    let silent: Vec<Change> = silent
        .events
        .into_iter()
        .filter(|event| event.reason == "published" && event.decision == "allow")
        .filter_map(|event| event.change)
        .collect();
    let unlike = changes.into_iter().map(|(_, change)| Change {
        alike: false,
        ..change
    });
    assert_eq!(silent, unlike.collect::<Vec<_>>());
    scratch.drop().await
}

/// Activity is bounded: a workspace with nothing recorded reads empty, one
/// with exactly the bound reads all of it, and one past it reads the newest
/// up to the bound and says older events were left out. Another workspace's
/// rows never appear.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn activity_reads_the_newest_events_up_to_its_bound() -> Outcome {
    let mut scratch = Scratch::new().await?;
    let store = writer(&mut scratch).await?;
    let mut owner = scratch.owner().await?;
    let quiet = account(&mut owner).await?;
    let full = account(&mut owner).await?;
    let over = account(&mut owner).await?;
    for (workspace, count) in [
        (&full.workspace, MAX_EVENTS),
        (&over.workspace, MAX_EVENTS + 1),
    ] {
        sqlx::query(
            "INSERT INTO nv_asset_audit(audit_id, workspace_id, at, stage, decision, reason, correlation_id)
             SELECT gen_random_uuid(), $1::uuid, now() - make_interval(secs => g), 'connect', 'record', 'verified', 'bound-' || g
               FROM generate_series(1, $2::bigint) g",
        )
        .bind(workspace)
        .bind(count)
        .execute(&mut owner)
        .await?;
    }
    owner.close().await?;
    let read = |account: &Account| {
        let store = store.clone();
        let (principal, workspace) = (account.principal.clone(), account.workspace.clone());
        async move {
            store
                .activity(&principal, &workspace)
                .await
                .map_err(|error| format!("{error:?}"))?
                .map_err(|refusal| format!("{refusal:?}"))
        }
    };
    let none = read(&quiet).await?;
    assert!(
        none.events.is_empty() && !none.truncated,
        "nothing recorded reads empty"
    );
    let exact = read(&full).await?;
    assert_eq!(
        exact.events.len(),
        usize::try_from(MAX_EVENTS)?,
        "exactly the bound is read whole"
    );
    assert!(!exact.truncated, "exactly the bound leaves nothing out");
    let past = read(&over).await?;
    assert_eq!(
        past.events.len(),
        usize::try_from(MAX_EVENTS)?,
        "past the bound reads the bound"
    );
    assert!(
        past.truncated,
        "past the bound says older events were left out"
    );
    assert!(
        past.events.iter().all(|event| event.actor == actor::SERVICE
            && event.asset_id.is_none()
            && event.full_name.is_none()),
        "rows with no principal and no asset are the service's and name nothing"
    );
    assert!(
        past.events
            .iter()
            .zip(past.events.iter().skip(1))
            .all(|(newer, older)| newer.at >= older.at),
        "newest first"
    );
    scratch.drop().await
}

/// What is recorded is followed from a cursor and none of it is lost: not
/// what is more than one answer holds, and not what commits after something
/// recorded later. It is the workspace's own owner's to follow.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn activity_followed_from_a_cursor_loses_nothing() -> Outcome {
    let mut scratch = Scratch::new().await?;
    let store = writer(&mut scratch).await?;
    let (mut owner, mut slow) = (scratch.owner().await?, scratch.owner().await?);
    let alice = account(&mut owner).await?;
    let stranger = account(&mut owner).await?;
    let record = "INSERT INTO nv_asset_audit(audit_id, workspace_id, at, stage, decision, reason, correlation_id)
                  VALUES (gen_random_uuid(), $1::uuid, clock_timestamp(), 'connect', 'record', 'verified', 'follow') RETURNING audit_id::text";
    let since = |cursor: String, who: &Account| {
        let (store, p, w) = (
            store.clone(),
            who.principal.clone(),
            alice.workspace.clone(),
        );
        async move {
            let after = Cursor::parse(&cursor).ok_or("a cursor the store reads back")?;
            store.activity_since(&p, &w, after).await.map_err(fail)
        }
    };
    let ids = |events: &[Event]| {
        events
            .iter()
            .map(|event| event.event_id.clone())
            .collect::<Vec<_>>()
    };

    // An hour ago, five more than one answer holds.
    sqlx::query(
        "INSERT INTO nv_asset_audit(audit_id, workspace_id, at, stage, decision, reason, correlation_id)
         SELECT gen_random_uuid(), $1::uuid, now() - interval '1 hour' + g * interval '1 second', 'connect', 'record', 'verified', 'old-' || g
           FROM generate_series(1, $2::bigint) g",
    )
    .bind(&alice.workspace)
    .bind(MAX_EVENTS + 5)
    .execute(&mut owner)
    .await?;
    let start = "0_00000000-0000-0000-0000-000000000000".to_owned();
    let first = since(start.clone(), &alice).await?.map_err(fail)?;
    assert_eq!(
        (first.events.len(), first.truncated),
        (usize::try_from(MAX_EVENTS)?, true)
    );
    assert!(
        first
            .cursor
            .ends_with(&ids(&first.events).pop().unwrap_or_default()),
        "it goes on from the last it gave"
    );
    let rest = since(first.cursor.clone(), &alice).await?.map_err(fail)?;
    assert_eq!((rest.events.len(), rest.truncated), (5, false));
    assert!(
        first
            .events
            .iter()
            .chain(&rest.events)
            .zip(first.events.iter().chain(&rest.events).skip(1))
            .all(|(older, newer)| older.at < newer.at),
        "the oldest first, each once"
    );
    let quiet = since(rest.cursor.clone(), &alice).await?.map_err(fail)?;
    assert!(quiet.events.is_empty() && !quiet.truncated);

    // The newest page says where to follow from; an older one does not.
    let newest = store
        .activity(&alice.principal, &alice.workspace)
        .await
        .map_err(fail)?
        .map_err(fail)?;
    let older = store
        .activity_page(
            &alice.principal,
            &alice.workspace,
            Page {
                before: newest.next_cursor.as_deref().and_then(Cursor::parse),
                ..Page::default()
            },
        )
        .await
        .map_err(fail)?
        .map_err(fail)?;
    assert_eq!((older.events.len(), older.live_cursor), (5, None));
    let live = newest.live_cursor.ok_or("where to follow from")?;

    // One is recorded and does not commit; another, later, does. What is given is what has committed, and
    // the cursor stays where the first can still be seen from.
    sqlx::raw_sql("BEGIN").execute(&mut slow).await?;
    let late: String = sqlx::query_scalar(record)
        .bind(&alice.workspace)
        .fetch_one(&mut slow)
        .await?;
    let soon: String = sqlx::query_scalar(record)
        .bind(&alice.workspace)
        .fetch_one(&mut owner)
        .await?;
    let one = since(live, &alice).await?.map_err(fail)?;
    assert_eq!(ids(&one.events), [soon.as_str()]);
    sqlx::raw_sql("COMMIT").execute(&mut slow).await?;
    let both = since(one.cursor, &alice).await?.map_err(fail)?;
    assert_eq!(
        ids(&both.events),
        [late.as_str(), soon.as_str()],
        "the one that came late, and the young one again"
    );

    // More at once than one answer holds, all of it young: the answer says so, and the cursor waits.
    sqlx::query(
        "INSERT INTO nv_asset_audit(audit_id, workspace_id, at, stage, decision, reason, correlation_id)
         SELECT gen_random_uuid(), $1::uuid, clock_timestamp(), 'connect', 'record', 'verified', 'burst-' || g FROM generate_series(1, $2::bigint) g",
    )
    .bind(&alice.workspace)
    .bind(MAX_EVENTS)
    .execute(&mut owner)
    .await?;
    let burst = since(both.cursor.clone(), &alice).await?.map_err(fail)?;
    assert_eq!(
        (burst.events.len(), burst.truncated, &burst.cursor),
        (usize::try_from(MAX_EVENTS)?, true, &both.cursor),
        "nothing left out is stepped over"
    );
    sqlx::query("UPDATE nv_asset_audit SET at = at - interval '10 seconds' WHERE workspace_id = $1::uuid AND at > now() - interval '1 minute'")
        .bind(&alice.workspace)
        .execute(&mut owner)
        .await?;
    let mut cursor = first.cursor;
    let mut given = Vec::new();
    loop {
        let page = since(cursor, &alice).await?.map_err(fail)?;
        given.extend(ids(&page.events));
        cursor = page.cursor;
        if !page.truncated {
            break;
        }
    }
    given.sort();
    given.dedup();
    assert_eq!(
        given.len(),
        usize::try_from(MAX_EVENTS)? + 2 + 5,
        "all of it, once it has settled"
    );

    assert_eq!(
        since(start, &stranger).await?.err(),
        Some(Refused::NotOwner),
        "another account follows nothing of this workspace"
    );
    slow.close().await?;
    owner.close().await?;
    scratch.drop().await
}

/// A record is given however long its transaction took to end: the store gives
/// one up after three seconds, and the server may still be committing it. And a
/// cursor of a clock that has been set back since loses nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_record_that_commits_late_is_given_all_the_same() -> Outcome {
    let mut scratch = Scratch::new().await?;
    let address = scratch.role(&WRITES).await?;
    let store = AssetStore::connect_lazy_in(&address, "public", Limits::DEFAULT).map_err(fail)?;
    let mut owner = scratch.owner().await?;
    let alice = account(&mut owner).await?;
    let record = "INSERT INTO nv_asset_audit(audit_id, workspace_id, at, stage, decision, reason, correlation_id)
                  VALUES (gen_random_uuid(), $1::uuid, now(), 'connect', 'record', 'verified', 'late')";
    let since = async |cursor: &str| {
        let after = Cursor::parse(cursor).ok_or("a cursor the store reads back")?;
        store
            .activity_since(&alice.principal, &alice.workspace, after)
            .await
            .map_err(fail)?
            .map_err(fail)
    };
    let mut own = sqlx::PgConnection::connect(&address).await?;
    sqlx::raw_sql("BEGIN; SELECT set_config('nv.asset_scope', 'system', true)")
        .execute(&mut own)
        .await?;
    sqlx::query(record)
        .bind(&alice.workspace)
        .execute(&mut own)
        .await?;
    // Past the time after which nothing is expected any more, and the rest of its second.
    tokio::time::sleep(Duration::from_millis(6100)).await;
    let newest = store
        .activity(&alice.principal, &alice.workspace)
        .await
        .map_err(fail)?
        .map_err(fail)?;
    assert!(newest.events.is_empty(), "it is not recorded yet");
    let live = newest.live_cursor.ok_or("where to follow from")?;
    let quiet = since(&live).await?;
    assert_eq!(quiet.events, []);
    // The writer may be at work for somebody else: of when it began the second is told, and no more.
    for cursor in [&live, &quiet.cursor] {
        let whole = |micros: &str| micros.ends_with("000000");
        assert!(cursor.split('_').next().is_some_and(whole), "{cursor}");
    }
    sqlx::raw_sql("COMMIT").execute(&mut own).await?;
    assert_eq!(since(&live).await?.events.len(), 1);
    let given = since(&quiet.cursor).await?;
    assert_eq!(given.events.len(), 1, "and neither cursor was past it");
    assert!(
        since(&given.cursor).await?.events.is_empty(),
        "it has settled, and is given once"
    );

    // An hour ahead: what is recorded now comes before such a cursor.
    let ahead: i64 = sqlx::query_scalar(
        "SELECT (extract(epoch FROM now() + interval '1 hour') * 1000000)::int8",
    )
    .fetch_one(&mut owner)
    .await?;
    sqlx::query(record)
        .bind(&alice.workspace)
        .execute(&mut owner)
        .await?;
    let back = since(&format!("{ahead}_00000000-0000-0000-0000-000000000000")).await?;
    assert_eq!(back.events.len(), 1);
    assert!(
        Cursor::parse(&back.cursor).is_some_and(|cursor| cursor.micros < ahead),
        "and it goes on from the clock there is"
    );
    own.close().await?;
    owner.close().await?;
    scratch.drop().await
}

/// An answer GitHub gave before an event never undoes what the event took
/// away: a removal that only revokes moves the connection's revision too, and
/// a connect callback records over the revision it read before asking.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_stale_answer_never_restores_what_an_event_took_away() -> Outcome {
    let mut scratch = Scratch::new().await?;
    let store = writer(&mut scratch).await?;
    let mut owner = scratch.owner().await?;
    let alice = account(&mut owner).await?;
    owner.close().await?;
    let issuer = issuer_id(APP);
    let listed = || {
        seen(
            ConnectionState::Verified,
            "verified",
            READ_ONLY,
            Some(&[101, 102]),
        )
    };
    let connection = bind_now(
        &store,
        &alice.principal,
        &alice.workspace,
        &issuer,
        listed(),
    )
    .await
    .map_err(fail)?
    .map_err(fail)?;
    let repositories = store
        .overview(&alice.principal, &alice.workspace)
        .await
        .map_err(fail)?
        .map_err(fail)?
        .repositories;
    let removed = repositories
        .iter()
        .find(|one| one.full_name.ends_with("101"))
        .ok_or("repository 101")?
        .asset_id
        .clone();
    store
        .select(&alice.principal, &alice.workspace, &removed, CORRELATION)
        .await
        .map_err(fail)?
        .map_err(fail)?;
    let event = |delivery: &'static str, change: ProviderEvent| {
        let (store, issuer) = (store.clone(), issuer.clone());
        async move {
            store
                .apply_event(
                    delivery,
                    &issuer,
                    "installation_repositories",
                    "removed",
                    Some(INSTALLATION),
                    &"0".repeat(64),
                    effect(ConnectionState::Verified, &change),
                    CORRELATION,
                )
                .await
                .map_err(fail)
        }
    };

    // A verification read the revision and asked GitHub; the removal lands first.
    let read = revision(&store, &alice, &connection).await?;
    event(
        "delivery-removed",
        ProviderEvent::RepositoriesRemoved(vec![101]),
    )
    .await?;
    assert_eq!(
        store
            .record_verification(None, &connection, read, &issuer, listed(), CORRELATION)
            .await,
        Ok(Err(Refused::Changed)),
        "a removal moves the revision"
    );
    let after = store
        .overview(&alice.principal, &alice.workspace)
        .await
        .map_err(fail)?
        .map_err(fail)?;
    let shown = after
        .repositories
        .iter()
        .find(|one| one.asset_id == removed)
        .ok_or("still listed here")?;
    assert_ne!(shown.presence, "listed", "the removal stands");
    assert!(
        matches!(
            store
                .select(&alice.principal, &alice.workspace, &removed, CORRELATION)
                .await,
            Ok(Err(_))
        ),
        "and the repository cannot be selected again"
    );

    // A connect callback read what stood and asked GitHub; the suspension lands first.
    let expected = store
        .binding_revision(&alice.principal, &alice.workspace, &issuer, INSTALLATION)
        .await
        .map_err(fail)?
        .map_err(fail)?;
    assert!(expected.is_some());
    event("delivery-suspended", ProviderEvent::InstallationSuspended).await?;
    assert_eq!(
        store
            .bind(
                &alice.principal,
                &alice.workspace,
                &issuer,
                expected,
                listed(),
                CORRELATION
            )
            .await,
        Ok(Err(Refused::Changed))
    );
    let facts = store
        .connection(&alice.principal, &alice.workspace, &connection)
        .await
        .map_err(fail)?
        .map_err(fail)?;
    assert_ne!(
        facts.state,
        ConnectionState::Verified,
        "the suspension stands"
    );
    // A callback that found nothing does not record over a connection made meanwhile.
    assert_eq!(
        store
            .bind(
                &alice.principal,
                &alice.workspace,
                &issuer,
                None,
                listed(),
                CORRELATION
            )
            .await,
        Ok(Err(Refused::Changed))
    );
    // Each refusal stands in the audit, though nothing else it began does.
    let mut owner = scratch.owner().await?;
    let denied: Vec<(String, i64)> = sqlx::query_as(
        "SELECT stage, count(*) FROM nv_asset_audit
          WHERE workspace_id = $1::uuid AND decision = 'deny' AND reason = 'connection_changed'
          GROUP BY stage ORDER BY stage",
    )
    .bind(&alice.workspace)
    .fetch_all(&mut owner)
    .await?;
    owner.close().await?;
    assert_eq!(
        denied,
        vec![("connect".to_owned(), 2), ("verify".to_owned(), 1)]
    );
    scratch.drop().await
}

/// Binds as the control plane does: the revision standing for the
/// installation read first, then GitHub's answer recorded over it.
async fn bind_now(
    store: &AssetStore,
    principal: &str,
    workspace: &str,
    issuer: &str,
    seen: Observation,
) -> Result<Result<String, Refused>, StoreError> {
    match store
        .binding_revision(principal, workspace, issuer, seen.installation_id)
        .await?
    {
        Ok(expected) => {
            store
                .bind(principal, workspace, issuer, expected, seen, CORRELATION)
                .await
        }
        Err(refusal) => Ok(Err(refusal)),
    }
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
        bind_now(
            &store,
            &alice.principal,
            &alice.workspace,
            &issuer,
            bound(account),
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
    let connection = bind_now(
        &store,
        &alice.principal,
        &alice.workspace,
        &issuer,
        seen(
            ConnectionState::Verified,
            "verified",
            READ_ONLY,
            Some(&[101]),
        ),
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

/// The harness creates databases and roles on the service it is given: one
/// not on this machine is refused before anything is made there. (Row
/// security between workspaces, on every table, is in `scan_races.rs`.)
#[test]
fn the_harness_refuses_a_service_off_this_machine() {
    use std::str::FromStr;
    let held = |address: &str| {
        sqlx::postgres::PgConnectOptions::from_str(address)
            .is_ok_and(|service| common::on_this_machine(&service).is_ok())
    };
    for local in [
        "postgresql://postgres@127.0.0.1:54329/postgres",
        "postgresql://postgres@localhost/postgres",
        "postgresql://postgres@[::1]:5432/postgres",
        "postgresql://postgres@localhost/postgres?host=/var/run/postgresql",
    ] {
        assert!(held(local), "{local} is on this machine");
    }
    for remote in [
        "postgresql://owner@ep-example-123.eu-central-1.aws.neon.tech/neondb?sslmode=require",
        "postgresql://postgres@10.0.0.5:5432/postgres",
        "postgresql://postgres@db.internal/postgres",
    ] {
        assert!(!held(remote), "{remote} is refused");
    }
}
